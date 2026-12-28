/**
 * 3-phase fail-closed Express 5 Station middleware & challenge/audit endpoints.
 *
 * Phase 1 (RAM-only, 0 DB writes, 0 uses burned):
 *   Validate outer envelope, CA CRL, leaf x5c certs (strictly 1 cert),
 *   tenant binding (`sheriff_kid -> owner_account_id`), Badge CRL, Badge scope/window,
 *   and unexpired RAM challenge nonce.
 * Phase 2 (RAM-only, 0 DB writes, 0 uses burned):
 *   Verify PoP transcript, derive directional `(K_req, K_res)`, decrypt `Enc(K_req)`
 *   with `transcriptJws` as AAD, assert `SHA-256(plaintext) === body_sha256`,
 *   run optional `preCommitVerify` (reusing Phase 1 `caCrl`/`minCrlNumber`/`now`),
 *   and immediately consume the challenge nonce from RAM.
 * Phase 3 (serialized + SQLite WAL `BEGIN IMMEDIATE`):
 *   Assert `use_count < max_uses`, persist CRL watermarks, append hash-chained
 *   Station-signed `UseReceipt`, then execute handler and return `Enc(K_res)`.
 */

import express from "express";
import type { Request, RequestHandler, Response, Router } from "express";
import {
  DEFAULT_BADGE_CRL_MAX_JWS_LENGTH,
  DEFAULT_MAX_JWS_LENGTH,
  DEPUTY_ERROR_CODES,
  DEPUTY_PROTOCOL_VERSION,
  DeputyError,
  JWS_TYPES,
  base64ToBytes,
  base64UrlToBytes,
  bytesToBase64,
  bytesToBase64Url,
  constantTimeEqualString,
  encryptSessionResponse,
  issueAuditChallenge,
  issueChallenge,
  peekJwsHeader,
  sha256Base64Url,
  utf8Encode,
  verifyAndDecryptPopRequest,
  verifyBadge,
  verifyBadgeCrl,
  verifyCaCrl,
  verifyCertificate,
  verifyJws,
} from "@deputy-protocol/core";
import type { Bytes, VerifiedBadge, VerifiedCrl } from "@deputy-protocol/core";
import { ChallengeCache } from "./challenge-cache.ts";
import type { ChallengeCacheOptions } from "./challenge-cache.ts";
import { StationError, StationStore } from "./store.ts";

const FORBIDDEN_CODES = new Set<string>([
  DEPUTY_ERROR_CODES.CERT_REVOKED,
  DEPUTY_ERROR_CODES.BADGE_REVOKED,
  DEPUTY_ERROR_CODES.BADGE_EXPIRED,
  DEPUTY_ERROR_CODES.BADGE_NOT_YET_VALID,
  DEPUTY_ERROR_CODES.BADGE_AUD_MISMATCH,
  DEPUTY_ERROR_CODES.BADGE_ACTION_DENIED,
  DEPUTY_ERROR_CODES.INVALID_ROLE_PROFILE,
  DEPUTY_ERROR_CODES.CRL_EXPIRED,
  DEPUTY_ERROR_CODES.CRL_ROLLBACK,
  DEPUTY_ERROR_CODES.BCRL_EXPIRED,
  DEPUTY_ERROR_CODES.BCRL_ROLLBACK,
  DEPUTY_ERROR_CODES.INVALID_BCRL,
]);

export interface StationConfig {
  readonly stationAud: string;
  readonly stationKid: string;
  readonly stationPrivateKey: CryptoKey;
  readonly stationCertRawDer: Uint8Array;
  readonly rootCertPem: string;
  readonly pinnedRootFingerprint: string;
  readonly store: StationStore;
  readonly getCaCrlPem: () => string | undefined | Promise<string | undefined>;
  readonly getBadgeCrlJws: (
    sheriffKid: string,
  ) => string | undefined | Promise<string | undefined>;
  readonly challengeCacheOptions?: ChallengeCacheOptions;
  readonly auditChallengeCacheOptions?: ChallengeCacheOptions;
  readonly maxJsonBodyBytes?: string | number;
  readonly now?: () => Date;
}

export interface PreCommitContext {
  readonly ownerAccountId: string;
  readonly sheriffKid: string;
  readonly deputyKid: string;
  readonly badge: VerifiedBadge;
  readonly action: string;
  readonly plaintext: Bytes;
  readonly caCrl: VerifiedCrl;
  readonly minCrlNumber: number;
  readonly now: Date;
}

export interface ProtectOptions<TVerified> {
  readonly preCommitVerify: (
    ctx: PreCommitContext,
  ) => TVerified | Promise<TVerified>;
}

export interface AuthorizedRequestContext<TVerified = undefined> {
  readonly ownerAccountId: string;
  readonly sheriffKid: string;
  readonly deputyKid: string;
  readonly badge: VerifiedBadge;
  readonly action: string;
  readonly useCount: number;
  readonly maxUses: number;
  readonly plaintext: Bytes;
  readonly receiptJws: string;
  readonly receiptHash: string;
  readonly receiptSeq: number;
  readonly verified: TVerified;
}

export type StationActionHandler<TVerified = undefined> = (
  ctx: AuthorizedRequestContext<TVerified>,
) => unknown | Promise<unknown>;

export interface StationInstance {
  readonly store: StationStore;
  readonly challengeCache: ChallengeCache;
  readonly auditChallengeCache: ChallengeCache;
  readonly router: Router;
  protect: {
    (action: string, handler: StationActionHandler<undefined>): RequestHandler;
    <TVerified>(
      action: string,
      handler: StationActionHandler<TVerified>,
      options: ProtectOptions<TVerified>,
    ): RequestHandler;
  };
}

function mapErrorToHttp(err: unknown): { status: number; code: string; message: string } {
  if (err instanceof StationError) {
    return { status: err.status, code: err.code, message: err.message };
  }
  if (err instanceof DeputyError) {
    const status = FORBIDDEN_CODES.has(err.code) ? 403 : 401;
    return { status, code: err.code, message: err.message };
  }
  return { status: 500, code: "INTERNAL_ERROR", message: "Internal station error" };
}

function sendError(res: Response, err: unknown): void {
  const mapped = mapErrorToHttp(err);
  res.status(mapped.status).json({ error: mapped.code, message: mapped.message });
}

function extractSingleLeafCertDer(jws: string, label: string, maxLength: number): Uint8Array {
  const header = peekJwsHeader(jws, { maxLength });
  if (!header.x5c || header.x5c.length !== 1) {
    throw new StationError(
      "INVALID_CERT",
      401,
      `${label} must include exactly one leaf certificate in x5c`,
    );
  }
  return base64ToBytes(header.x5c[0]!);
}

function parseOuterRequestBody(body: unknown): {
  nonce: string;
  badgeJws: string;
  transcriptJws: string;
  encryptedBody: { iv: Bytes; ciphertext: Bytes };
} {
  if (typeof body !== "object" || body === null || Array.isArray(body)) {
    throw new StationError("INVALID_REQUEST", 400, "Request body must be a JSON object");
  }
  const rec = body as Record<string, unknown>;
  if (
    typeof rec.nonce !== "string" ||
    rec.nonce.length === 0 ||
    typeof rec.badgeJws !== "string" ||
    rec.badgeJws.length === 0 ||
    typeof rec.transcriptJws !== "string" ||
    rec.transcriptJws.length === 0
  ) {
    throw new StationError(
      "INVALID_REQUEST",
      400,
      "Request must include non-empty nonce, badgeJws, and transcriptJws",
    );
  }
  const enc = rec.encryptedBody;
  if (typeof enc !== "object" || enc === null || Array.isArray(enc)) {
    throw new StationError("INVALID_REQUEST", 400, "Missing encryptedBody object");
  }
  const encRec = enc as Record<string, unknown>;
  if (typeof encRec.iv !== "string" || typeof encRec.ciphertext !== "string") {
    throw new StationError(
      "INVALID_REQUEST",
      400,
      "encryptedBody must include base64url iv and ciphertext",
    );
  }
  try {
    return {
      nonce: rec.nonce,
      badgeJws: rec.badgeJws,
      transcriptJws: rec.transcriptJws,
      encryptedBody: {
        iv: base64UrlToBytes(encRec.iv),
        ciphertext: base64UrlToBytes(encRec.ciphertext),
      },
    };
  } catch {
    throw new StationError("INVALID_REQUEST", 400, "Invalid base64url in encryptedBody");
  }
}

export function createStation(config: StationConfig): StationInstance {
  const popCache = new ChallengeCache(config.challengeCacheOptions);
  const auditCache = new ChallengeCache(
    config.auditChallengeCacheOptions ?? config.challengeCacheOptions,
  );
  const stationCertDerB64 = bytesToBase64(config.stationCertRawDer);
  const getNow = config.now ?? (() => new Date());
  const popChallengeTtlSeconds = Math.floor(popCache.ttlMs / 1000);
  const auditChallengeTtlSeconds = Math.floor(auditCache.ttlMs / 1000);

  const loadVerifiedCaCrl = async (
    now: Date,
  ): Promise<{ caCrl: VerifiedCrl; minCrlNumber: number }> => {
    const caCrlPem = await config.getCaCrlPem();
    if (!caCrlPem) {
      throw new StationError("INVALID_CRL", 403, "Station ca.crl is unavailable");
    }
    const minCrlNumber = config.store.getCrlWatermark("ca");
    const caCrl = await verifyCaCrl({
      crl: caCrlPem,
      rootCert: config.rootCertPem,
      expectedRootFingerprint: config.pinnedRootFingerprint,
      minCrlNumber,
      now,
    });
    return { caCrl, minCrlNumber };
  };

  const jsonParser = express.json({ limit: config.maxJsonBodyBytes ?? "256kb" });
  const router = express.Router();
  router.use(jsonParser);

  // Issue PoP challenge (S_eph_priv stays strictly in bounded RAM Map)
  router.post("/challenge", async (_req: Request, res: Response) => {
    try {
      const now = getNow();
      const issued = await issueChallenge({
        stationPrivateKey: config.stationPrivateKey,
        stationKid: config.stationKid,
        aud: config.stationAud,
        ttlSeconds: popChallengeTtlSeconds,
        now,
        x5c: [stationCertDerB64],
      });
      popCache.put(
        issued.nonce,
        {
          kind: "pop",
          ephemeralPrivateKey: issued.ephemeralPrivateKey,
          ephemeralPublicKey: issued.ephemeralPublicKey,
          expiresAtMs: issued.expiresAtMs,
        },
        now.getTime(),
      );
      res.status(200).json({
        challengeJws: issued.jws,
        nonce: issued.nonce,
        expiresAt: issued.claims.exp,
      });
    } catch (err) {
      sendError(res, err);
    }
  });

  // Issue dedicated audit challenge (typ: deputy-audit-challenge+jws)
  router.post("/audit/challenge", async (_req: Request, res: Response) => {
    try {
      const now = getNow();
      const issued = await issueAuditChallenge({
        stationPrivateKey: config.stationPrivateKey,
        stationKid: config.stationKid,
        ttlSeconds: auditChallengeTtlSeconds,
        now,
        x5c: [stationCertDerB64],
      });
      auditCache.put(
        issued.nonce,
        { kind: "audit", expiresAtMs: issued.expiresAtMs },
        now.getTime(),
      );
      res.status(200).json({
        challengeJws: issued.jws,
        nonce: issued.nonce,
        expiresAt: issued.claims.exp,
      });
    } catch (err) {
      sendError(res, err);
    }
  });

  // Authenticated Sheriff audit pull returning contiguous hash-chained receipts
  router.post("/audit/receipts", async (req: Request, res: Response) => {
    try {
      if (req.originalUrl.includes("?")) {
        throw new StationError(
          "INVALID_REQUEST",
          400,
          "Query strings are not allowed on Deputy endpoints",
        );
      }
      const now = getNow();
      const body = req.body as Record<string, unknown> | undefined;
      if (
        !body ||
        typeof body.nonce !== "string" ||
        typeof body.proofJws !== "string"
      ) {
        throw new StationError(
          "INVALID_REQUEST",
          400,
          "Audit pull requires nonce and proofJws",
        );
      }
      const afterSeq =
        body.afterSeq === undefined ? 0 : body.afterSeq;
      if (
        typeof afterSeq !== "number" ||
        !Number.isSafeInteger(afterSeq) ||
        afterSeq < 0
      ) {
        throw new StationError("INVALID_REQUEST", 400, "Invalid afterSeq");
      }

      const { caCrl, minCrlNumber } = await loadVerifiedCaCrl(now);
      const sheriffCertDer = extractSingleLeafCertDer(
        body.proofJws,
        "Audit proof",
        DEFAULT_MAX_JWS_LENGTH,
      );
      const sheriffCert = await verifyCertificate({
        cert: sheriffCertDer,
        rootCert: config.rootCertPem,
        expectedRootFingerprint: config.pinnedRootFingerprint,
        verifiedCrl: caCrl,
        minCrlNumber,
        expectedRole: "sheriff",
        expectedPurpose: "sign",
        now,
      });
      const enrolled = config.store.getSheriff(sheriffCert.kid);
      if (!enrolled) {
        throw new StationError("UNENROLLED_SHERIFF", 403, "Sheriff is not enrolled on this Station");
      }

      const cached = auditCache.peek(body.nonce, "audit", now.getTime());
      if (!cached) {
        throw new StationError("INVALID_CHALLENGE", 401, "Unknown or expired audit challenge");
      }

      const requestPath = req.originalUrl;
      const bodyDigest = await sha256Base64Url(
        utf8Encode(JSON.stringify({ nonce: body.nonce, afterSeq })),
      );
      const { payload } = await verifyJws(body.proofJws, sheriffCert.publicKey, {
        expectedTyp: JWS_TYPES.TRANSCRIPT,
        expectedKid: sheriffCert.kid,
      });
      const nowSec = Math.floor(now.getTime() / 1000);
      if (
        payload.v !== DEPUTY_PROTOCOL_VERSION ||
        payload.action !== "audit:pull" ||
        typeof payload.nonce !== "string" ||
        !constantTimeEqualString(payload.nonce, body.nonce) ||
        typeof payload.station_kid !== "string" ||
        !constantTimeEqualString(payload.station_kid, config.stationKid) ||
        payload.method !== req.method.toUpperCase() ||
        payload.path !== requestPath ||
        typeof payload.body_sha256 !== "string" ||
        !constantTimeEqualString(payload.body_sha256, bodyDigest) ||
        typeof payload.iat !== "number" ||
        !Number.isSafeInteger(payload.iat) ||
        payload.iat > nowSec + 30 ||
        payload.iat < nowSec - (auditChallengeTtlSeconds + 30)
      ) {
        throw new StationError("INVALID_TRANSCRIPT", 401, "Invalid audit pull proof");
      }

      if (!auditCache.consume(body.nonce, "audit", now.getTime())) {
        throw new StationError("INVALID_CHALLENGE", 401, "Audit challenge already used");
      }

      const rows = config.store.listReceipts({
        sheriffKid: sheriffCert.kid,
        afterSeq,
      });
      const head = config.store.getReceiptHead(sheriffCert.kid);
      res.status(200).json({
        receipts: rows.map((r) => r.receiptJws),
        headSeq: head.seq,
        headHash: head.hash,
      });
    } catch (err) {
      sendError(res, err);
    }
  });

  function protect(
    action: string,
    handler: StationActionHandler<undefined>,
  ): RequestHandler;
  function protect<TVerified>(
    action: string,
    handler: StationActionHandler<TVerified>,
    options: ProtectOptions<TVerified>,
  ): RequestHandler;
  function protect<TVerified = undefined>(
    action: string,
    handler: StationActionHandler<TVerified>,
    options?: ProtectOptions<TVerified>,
  ): RequestHandler {
    if (
      options !== undefined &&
      (typeof options !== "object" ||
        options === null ||
        typeof options.preCommitVerify !== "function")
    ) {
      throw new StationError(
        "INVALID_ARGUMENT",
        500,
        "protect options.preCommitVerify must be a function",
      );
    }
    const preCommitVerify = options?.preCommitVerify;
    const runProtected = async (req: Request, res: Response): Promise<void> => {
      try {
        if (req.originalUrl.includes("?")) {
          throw new StationError(
            "INVALID_REQUEST",
            400,
            "Query strings are not allowed on Deputy endpoints",
          );
        }
        const now = getNow();
        // Phase 1 (RAM-only, 0 DB writes, 0 uses burned)
        const outer = parseOuterRequestBody(req.body);
        const { caCrl, minCrlNumber } = await loadVerifiedCaCrl(now);

        const sheriffCertDer = extractSingleLeafCertDer(
          outer.badgeJws,
          "Badge",
          DEFAULT_MAX_JWS_LENGTH,
        );
        const sheriffCert = await verifyCertificate({
          cert: sheriffCertDer,
          rootCert: config.rootCertPem,
          expectedRootFingerprint: config.pinnedRootFingerprint,
          verifiedCrl: caCrl,
          minCrlNumber,
          expectedRole: "sheriff",
          expectedPurpose: "sign",
          now,
        });
        const enrolled = config.store.getSheriff(sheriffCert.kid);
        if (!enrolled) {
          throw new StationError(
            "UNENROLLED_SHERIFF",
            403,
            "Sheriff is not enrolled on this Station",
          );
        }

        const deputyCertDer = extractSingleLeafCertDer(
          outer.transcriptJws,
          "PoP transcript",
          DEFAULT_MAX_JWS_LENGTH,
        );
        const deputyCert = await verifyCertificate({
          cert: deputyCertDer,
          rootCert: config.rootCertPem,
          expectedRootFingerprint: config.pinnedRootFingerprint,
          verifiedCrl: caCrl,
          minCrlNumber,
          expectedRole: "deputy",
          expectedPurpose: "sign",
          now,
        });

        const bcrlJws = await config.getBadgeCrlJws(sheriffCert.kid);
        if (!bcrlJws) {
          throw new StationError(
            "INVALID_BCRL",
            403,
            "Sheriff Badge CRL is unavailable",
          );
        }
        // Always peek with 4 MiB BCRL limit
        peekJwsHeader(bcrlJws, { maxLength: DEFAULT_BADGE_CRL_MAX_JWS_LENGTH });
        const minVersion = config.store.getCrlWatermark(`bcrl:${sheriffCert.kid}`);
        const verifiedBcrl = await verifyBadgeCrl({
          bcrlJws,
          sheriffPublicKey: sheriffCert.publicKey,
          expectedSheriffKid: sheriffCert.kid,
          minVersion,
          now,
        });

        const verifiedBadge = await verifyBadge({
          badgeJws: outer.badgeJws,
          sheriffPublicKey: sheriffCert.publicKey,
          expectedSheriffKid: sheriffCert.kid,
          expectedDeputyKid: deputyCert.kid,
          expectedAud: config.stationAud,
          requiredAction: action,
          verifiedBcrl,
          now,
        });

        const cached = popCache.peek(outer.nonce, "pop", now.getTime());
        if (!cached?.ephemeralPrivateKey || !cached.ephemeralPublicKey) {
          throw new StationError(
            "INVALID_CHALLENGE",
            401,
            "Unknown or expired challenge nonce",
          );
        }

        // Phase 2 (RAM-only: verify PoP, decrypt with transcript AAD, check hash, consume nonce)
        const requestPath = req.originalUrl;
        const verifiedReq = await verifyAndDecryptPopRequest({
          transcriptJws: outer.transcriptJws,
          encryptedBody: outer.encryptedBody,
          deputySignPublicKey: deputyCert.publicKey,
          expectedDeputyKid: deputyCert.kid,
          expectedNonce: outer.nonce,
          expectedStationKid: config.stationKid,
          expectedBadgeJti: verifiedBadge.claims.jti,
          expectedMethod: req.method.toUpperCase(),
          expectedPath: requestPath,
          stationEphemeralPrivateKey: cached.ephemeralPrivateKey,
          stationEphemeralPublicKey: cached.ephemeralPublicKey,
          challengeExpiresAtMs: cached.expiresAtMs,
          challengeTtlSeconds: popChallengeTtlSeconds,
          now,
        });

        // Phase 2b (optional RAM-only pre-commit verification before consuming nonce or writing DB)
        let verified = undefined as TVerified;
        if (preCommitVerify !== undefined) {
          verified = await preCommitVerify({
            ownerAccountId: enrolled.ownerAccountId,
            sheriffKid: sheriffCert.kid,
            deputyKid: deputyCert.kid,
            badge: verifiedBadge,
            action,
            plaintext: verifiedReq.plaintext,
            caCrl,
            minCrlNumber,
            now,
          });
        }

        // Phase 2c: Immediately consume nonce to block replay racing ahead of Phase 3
        if (!popCache.consume(outer.nonce, "pop", now.getTime())) {
          throw new StationError(
            "INVALID_CHALLENGE",
            401,
            "Challenge nonce has already been consumed",
          );
        }

        // Phase 3 (atomic SQLite WAL BEGIN IMMEDIATE: quota, CRL watermarks, UseReceipt)
        const committed = await config.store.commitAuthorizedUse({
          stationPrivateKey: config.stationPrivateKey,
          stationKid: config.stationKid,
          stationCertDerB64,
          badgeJti: verifiedBadge.claims.jti,
          sheriffKid: sheriffCert.kid,
          deputyKid: deputyCert.kid,
          ownerAccountId: enrolled.ownerAccountId,
          maxUses: verifiedBadge.claims.max_uses,
          action,
          method: req.method.toUpperCase(),
          path: requestPath,
          bodySha256: verifiedReq.bodySha256,
          caCrlNumber: caCrl.crlNumber,
          bcrlVersion: verifiedBcrl.version,
          now,
        });

        const result = await handler({
          ownerAccountId: enrolled.ownerAccountId,
          sheriffKid: sheriffCert.kid,
          deputyKid: deputyCert.kid,
          badge: verifiedBadge,
          action,
          useCount: committed.useCount,
          maxUses: verifiedBadge.claims.max_uses,
          plaintext: verifiedReq.plaintext,
          receiptJws: committed.receipt.jws,
          receiptHash: committed.receipt.hash,
          receiptSeq: committed.receipt.claims.seq,
          verified,
        });

        const responseBytes = utf8Encode(JSON.stringify(result ?? {}));
        const encRes = await encryptSessionResponse(
          verifiedReq.resKey,
          responseBytes,
          outer.transcriptJws,
        );
        res.status(200).json({
          encryptedResponse: {
            iv: bytesToBase64Url(encRes.iv),
            ciphertext: bytesToBase64Url(encRes.ciphertext),
          },
          receiptJws: committed.receipt.jws,
        });
      } catch (err) {
        sendError(res, err);
      }
    };

    return (req: Request, res: Response) => {
      if (req.body !== undefined) {
        void runProtected(req, res);
        return;
      }
      jsonParser(req, res, (err?: unknown) => {
        if (err) {
          sendError(res, new StationError("INVALID_REQUEST", 400, "Malformed JSON request body"));
          return;
        }
        void runProtected(req, res);
      });
    };
  }

  return {
    store: config.store,
    challengeCache: popCache,
    auditChallengeCache: auditCache,
    router,
    protect,
  };
}
