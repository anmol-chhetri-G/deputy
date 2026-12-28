/**
 * Reference Deputy Station Express app (`@deputy-protocol/demo-station`).
 *
 * Demonstrates how any relying party wraps protected endpoints with
 * `@deputy-protocol/station-sdk`: Payroll, Healthcare Labs, and Legal Document Verification.
 * Every handler executes strictly scoped to `ctx.ownerAccountId` from SQLite
 * after Phases 1-3 succeed fail-closed.
 */

import express from "express";
import type { Express } from "express";
import {
  base64ToBytes,
  utf8Decode,
  verifyCertificate,
  verifyDocument,
} from "@deputy-protocol/core";
import { StationError, createStation } from "@deputy-protocol/station-sdk";
import type { StationConfig, StationInstance } from "@deputy-protocol/station-sdk";

export interface DemoStationConfig extends StationConfig {
  /** Optional synthetic tenant-scoped lab records for `/labs/read`. */
  readonly labRecords?: Readonly<Record<string, Readonly<Record<string, unknown>>>>;
}

export interface DemoStation {
  readonly app: Express;
  readonly station: StationInstance;
}

interface LegalVerifiedPayload {
  readonly signerKid: string;
  readonly docSha256: string;
  readonly action: string;
  readonly filename?: string;
  readonly mimeType?: string;
}

const DEFAULT_LAB_RECORDS: Readonly<Record<string, Readonly<Record<string, unknown>>>> = {
  "acct-alice": {
    "patient-101": { panel: "CBC", status: "normal", updatedAt: "2026-12-20" },
  },
};

function parseJsonBodyObject(bytes: Uint8Array): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(utf8Decode(bytes));
  } catch {
    throw new StationError("INVALID_PAYLOAD", 400, "Decrypted body must be valid JSON");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new StationError("INVALID_PAYLOAD", 400, "Decrypted body must be a JSON object");
  }
  return parsed as Record<string, unknown>;
}

export function createDemoStationApp(config: DemoStationConfig): DemoStation {
  const station = createStation(config);
  const labRecords = config.labRecords ?? DEFAULT_LAB_RECORDS;

  const app = express();
  app.disable("x-powered-by");

  app.get("/health", (_req, res) => {
    res.status(200).json({
      ok: true,
      stationAud: config.stationAud,
      protocolVersion: 1,
    });
  });

  app.use("/deputy", station.router);

  // 1. Payroll submission (scoped strictly to ctx.ownerAccountId)
  app.post(
    "/payroll/submit",
    station.protect("payroll:submit", (ctx) => {
      const body = parseJsonBodyObject(ctx.plaintext);
      const { employeeId, amount, period } = body;
      if (
        typeof employeeId !== "string" ||
        employeeId.length === 0 ||
        typeof amount !== "number" ||
        !Number.isFinite(amount) ||
        amount <= 0 ||
        typeof period !== "string" ||
        period.length === 0
      ) {
        throw new StationError(
          "INVALID_PAYLOAD",
          400,
          "Payroll body requires employeeId, positive finite amount, and period",
        );
      }
      return {
        status: "submitted",
        ownerAccountId: ctx.ownerAccountId,
        employeeId,
        amount,
        period,
        useCount: ctx.useCount,
        maxUses: ctx.maxUses,
        receiptSeq: ctx.receiptSeq,
        receiptHash: ctx.receiptHash,
      };
    }),
  );

  // 2. Healthcare lab read (tenant-isolated encrypted response)
  app.post(
    "/labs/read",
    station.protect("labs:read", (ctx) => {
      const body = parseJsonBodyObject(ctx.plaintext);
      const { patientId } = body;
      if (typeof patientId !== "string" || patientId.length === 0) {
        throw new StationError("INVALID_PAYLOAD", 400, "Labs body requires patientId");
      }
      const tenantLabs = labRecords[ctx.ownerAccountId];
      const record = tenantLabs?.[patientId];
      if (!record) {
        throw new StationError("NOT_FOUND", 404, "Lab record not found for tenant");
      }
      return {
        ownerAccountId: ctx.ownerAccountId,
        patientId,
        record,
        useCount: ctx.useCount,
        receiptSeq: ctx.receiptSeq,
      };
    }),
  );

  // 3. Legal detached document verification (all crypto checks run pre-commit)
  app.post(
    "/legal/verify",
    station.protect<LegalVerifiedPayload>(
      "doc:verify",
      (ctx) => ({
        verified: true,
        ownerAccountId: ctx.ownerAccountId,
        ...ctx.verified,
        receiptSeq: ctx.receiptSeq,
      }),
      {
        preCommitVerify: async (ctx) => {
          const body = parseJsonBodyObject(ctx.plaintext);
          const { docJws, documentBase64, deputyCertPem } = body;
          if (
            typeof docJws !== "string" ||
            docJws.length === 0 ||
            typeof documentBase64 !== "string" ||
            typeof deputyCertPem !== "string" ||
            deputyCertPem.length === 0
          ) {
            throw new StationError(
              "INVALID_PAYLOAD",
              400,
              "Legal verify body requires docJws, documentBase64, and deputyCertPem",
            );
          }

          let docBytes: Uint8Array;
          try {
            docBytes = base64ToBytes(documentBase64);
          } catch {
            throw new StationError(
              "INVALID_PAYLOAD",
              400,
              "documentBase64 must be valid base64",
            );
          }

          const signerCert = await verifyCertificate({
            cert: deputyCertPem,
            rootCert: config.rootCertPem,
            expectedRootFingerprint: config.pinnedRootFingerprint,
            verifiedCrl: ctx.caCrl,
            minCrlNumber: ctx.minCrlNumber,
            expectedRole: "deputy",
            expectedPurpose: "sign",
            now: ctx.now,
          });

          const verified = await verifyDocument({
            docJws,
            documentBytes: docBytes,
            deputySignPublicKey: signerCert.publicKey,
            expectedDeputyKid: signerCert.kid,
            expectedSheriffKid: ctx.sheriffKid,
            expectedBadgeJti: ctx.badge.claims.jti,
            authorizingBadge: ctx.badge,
          });
          return {
            signerKid: signerCert.kid,
            docSha256: verified.docSha256,
            action: verified.claims.action,
            ...(verified.claims.filename !== undefined
              ? { filename: verified.claims.filename }
              : {}),
            ...(verified.claims.mime_type !== undefined
              ? { mimeType: verified.claims.mime_type }
              : {}),
          };
        },
      },
    ),
  );

  return { app, station };
}
