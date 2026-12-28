/**
 * `node:sqlite` (`DatabaseSync`, WAL mode) store for `@deputy-protocol/station-sdk`.
 *
 * Persists:
 * - explicit tenant bindings (`sheriff_kid -> owner_account_id`)
 * - atomic Badge use quotas (`use_count <= max_uses`)
 * - monotonic CRL watermarks (`ca`, `bcrl:<sheriff_kid>`)
 * - Per-Sheriff Station-signed hash-chained `UseReceipt` audit logs
 *
 * Async WebCrypto signing (`issueUseReceipt`) is serialized via an in-process
 * promise queue and NEVER runs inside an open SQLite transaction lock.
 */

import { DatabaseSync } from "node:sqlite";
import { issueUseReceipt } from "@deputy-protocol/core";
import type { IssuedUseReceipt } from "@deputy-protocol/core";

export class StationError extends Error {
  readonly code: string;
  readonly status: number;

  constructor(code: string, status: number, message: string) {
    super(message);
    this.name = "StationError";
    this.code = code;
    this.status = status;
  }
}

export interface EnrolledSheriff {
  readonly sheriffKid: string;
  readonly ownerAccountId: string;
  readonly certPem: string;
  readonly enrolledAt: number;
}

export interface StoredReceiptRow {
  readonly seq: number;
  readonly sheriffKid: string;
  readonly badgeJti: string;
  readonly receiptHash: string;
  readonly receiptJws: string;
  readonly createdAt: number;
}

export interface CommitAuthorizedUseParams {
  readonly stationPrivateKey: CryptoKey;
  readonly stationKid: string;
  readonly stationCertDerB64?: string;
  readonly badgeJti: string;
  readonly sheriffKid: string;
  readonly deputyKid: string;
  readonly ownerAccountId: string;
  readonly maxUses: number;
  readonly action: string;
  readonly method: string;
  readonly path: string;
  readonly bodySha256: string;
  readonly caCrlNumber?: number;
  readonly bcrlVersion?: number;
  readonly now?: Date;
}

export interface CommittedUse {
  readonly useCount: number;
  readonly receipt: IssuedUseReceipt;
}

export class StationStore {
  readonly db: DatabaseSync;
  #commitQueue: Promise<void> = Promise.resolve();

  constructor(dbPath: string = ":memory:") {
    this.db = new DatabaseSync(dbPath);
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA foreign_keys = ON;
      PRAGMA busy_timeout = 5000;

      CREATE TABLE IF NOT EXISTS sheriffs (
        sheriff_kid TEXT PRIMARY KEY,
        owner_account_id TEXT NOT NULL,
        cert_pem TEXT NOT NULL,
        enrolled_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS badge_uses (
        jti TEXT PRIMARY KEY,
        sheriff_kid TEXT NOT NULL,
        max_uses INTEGER NOT NULL CHECK (max_uses >= 1),
        use_count INTEGER NOT NULL CHECK (use_count >= 0 AND use_count <= max_uses),
        updated_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS crl_watermarks (
        scope TEXT PRIMARY KEY,
        min_version INTEGER NOT NULL CHECK (min_version >= 0),
        updated_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS receipts (
        sheriff_kid TEXT NOT NULL,
        seq INTEGER NOT NULL,
        badge_jti TEXT NOT NULL,
        receipt_hash TEXT NOT NULL UNIQUE,
        receipt_jws TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        PRIMARY KEY (sheriff_kid, seq)
      );
    `);
  }

  withImmediateTx<T>(fn: () => T): T {
    this.db.exec("BEGIN IMMEDIATE;");
    try {
      const result = fn();
      this.db.exec("COMMIT;");
      return result;
    } catch (err) {
      try {
        this.db.exec("ROLLBACK;");
      } catch {
        // ignore rollback error if transaction was already closed by SQLite
      }
      throw err;
    }
  }

  enrollSheriff(params: {
    readonly sheriffKid: string;
    readonly ownerAccountId: string;
    readonly certPem: string;
    readonly now?: Date;
  }): void {
    if (!params.sheriffKid || !params.ownerAccountId || !params.certPem) {
      throw new StationError("INVALID_ARGUMENT", 400, "Invalid sheriff enrollment fields");
    }
    const ts = Math.floor((params.now ?? new Date()).getTime() / 1000);
    this.db
      .prepare(
        `INSERT INTO sheriffs (sheriff_kid, owner_account_id, cert_pem, enrolled_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(sheriff_kid) DO UPDATE SET
           owner_account_id = excluded.owner_account_id,
           cert_pem = excluded.cert_pem,
           enrolled_at = excluded.enrolled_at`,
      )
      .run(params.sheriffKid, params.ownerAccountId, params.certPem, ts);
  }

  getSheriff(sheriffKid: string): EnrolledSheriff | undefined {
    const row = this.db
      .prepare(
        `SELECT sheriff_kid, owner_account_id, cert_pem, enrolled_at
         FROM sheriffs WHERE sheriff_kid = ?`,
      )
      .get(sheriffKid) as
      | {
          sheriff_kid: string;
          owner_account_id: string;
          cert_pem: string;
          enrolled_at: number;
        }
      | undefined;
    if (!row) {
      return undefined;
    }
    return {
      sheriffKid: row.sheriff_kid,
      ownerAccountId: row.owner_account_id,
      certPem: row.cert_pem,
      enrolledAt: row.enrolled_at,
    };
  }

  getCrlWatermark(scope: string): number {
    const row = this.db
      .prepare("SELECT min_version FROM crl_watermarks WHERE scope = ?")
      .get(scope) as { min_version: number } | undefined;
    return row?.min_version ?? 0;
  }

  getBadgeUseCount(jti: string): number {
    const row = this.db
      .prepare("SELECT use_count FROM badge_uses WHERE jti = ?")
      .get(jti) as { use_count: number } | undefined;
    return row?.use_count ?? 0;
  }

  getReceiptHead(
    sheriffKid: string,
  ): { readonly seq: number; readonly hash: string | null } {
    if (!sheriffKid) {
      throw new StationError("INVALID_ARGUMENT", 400, "sheriffKid is required");
    }
    const row = this.db
      .prepare(
        "SELECT seq, receipt_hash FROM receipts WHERE sheriff_kid = ? ORDER BY seq DESC LIMIT 1",
      )
      .get(sheriffKid) as { seq: number; receipt_hash: string } | undefined;
    if (!row) {
      return { seq: 0, hash: null };
    }
    return { seq: row.seq, hash: row.receipt_hash };
  }

  listReceipts(options: {
    readonly sheriffKid: string;
    readonly afterSeq?: number;
    readonly limit?: number;
  }): StoredReceiptRow[] {
    if (!options.sheriffKid) {
      throw new StationError("INVALID_ARGUMENT", 400, "sheriffKid is required");
    }
    const afterSeq = options.afterSeq ?? 0;
    const limit = Math.min(Math.max(options.limit ?? 1000, 1), 10_000);
    const rows = this.db
      .prepare(
        `SELECT seq, sheriff_kid, badge_jti, receipt_hash, receipt_jws, created_at
         FROM receipts WHERE sheriff_kid = ? AND seq > ? ORDER BY seq ASC LIMIT ?`,
      )
      .all(options.sheriffKid, afterSeq, limit) as {
      seq: number;
      sheriff_kid: string;
      badge_jti: string;
      receipt_hash: string;
      receipt_jws: string;
      created_at: number;
    }[];
    return rows.map((r) => ({
      seq: r.seq,
      sheriffKid: r.sheriff_kid,
      badgeJti: r.badge_jti,
      receiptHash: r.receipt_hash,
      receiptJws: r.receipt_jws,
      createdAt: r.created_at,
    }));
  }

  /**
   * Phase 3 atomic commit:
   * serialized in-process so async receipt signing never holds a SQLite lock,
   * then re-checked and committed inside a synchronous `BEGIN IMMEDIATE` tx.
   */
  async commitAuthorizedUse(
    params: CommitAuthorizedUseParams,
  ): Promise<CommittedUse> {
    const rawCaCrlNumber = params.caCrlNumber;
    const rawBcrlVersion = params.bcrlVersion;
    const caCrlNumber = rawCaCrlNumber === 0 ? 0 : rawCaCrlNumber;
    const bcrlVersion = rawBcrlVersion === 0 ? 0 : rawBcrlVersion;
    if (
      caCrlNumber !== undefined &&
      (typeof caCrlNumber !== "number" ||
        !Number.isSafeInteger(caCrlNumber) ||
        caCrlNumber < 0)
    ) {
      throw new StationError(
        "INVALID_ARGUMENT",
        400,
        "caCrlNumber must be a non-negative safe integer",
      );
    }
    if (
      bcrlVersion !== undefined &&
      (typeof bcrlVersion !== "number" ||
        !Number.isSafeInteger(bcrlVersion) ||
        bcrlVersion < 0)
    ) {
      throw new StationError(
        "INVALID_ARGUMENT",
        400,
        "bcrlVersion must be a non-negative safe integer",
      );
    }

    let release!: () => void;
    const prev = this.#commitQueue;
    this.#commitQueue = new Promise<void>((resolve) => {
      release = resolve;
    });
    await prev;
    try {
      const now = params.now ?? new Date();
      const nowSec = Math.floor(now.getTime() / 1000);

      // Snapshot current quota and receipt head before async WebCrypto signing
      const existingUse = this.db
        .prepare("SELECT use_count, max_uses, sheriff_kid FROM badge_uses WHERE jti = ?")
        .get(params.badgeJti) as
        | { use_count: number; max_uses: number; sheriff_kid: string }
        | undefined;
      if (existingUse && existingUse.sheriff_kid !== params.sheriffKid) {
        throw new StationError(
          "INVALID_BADGE",
          403,
          "Badge JTI is already bound to a different Sheriff",
        );
      }
      const prevCount = existingUse?.use_count ?? 0;
      const effectiveMaxUses = existingUse?.max_uses ?? params.maxUses;
      if (prevCount >= effectiveMaxUses) {
        throw new StationError(
          "BADGE_QUOTA_EXHAUSTED",
          403,
          "Badge max_uses quota exhausted",
        );
      }
      const nextCount = prevCount + 1;

      const head = this.getReceiptHead(params.sheriffKid);
      const nextSeq = head.seq + 1;

      const receipt = await issueUseReceipt({
        stationPrivateKey: params.stationPrivateKey,
        stationKid: params.stationKid,
        seq: nextSeq,
        prevHash: head.hash,
        badgeJti: params.badgeJti,
        sheriffKid: params.sheriffKid,
        deputyKid: params.deputyKid,
        ownerAccountId: params.ownerAccountId,
        action: params.action,
        method: params.method,
        path: params.path,
        bodySha256: params.bodySha256,
        useCount: nextCount,
        now,
        x5c: params.stationCertDerB64 ? [params.stationCertDerB64] : undefined,
      });

      this.withImmediateTx(() => {
        // Re-verify invariants inside BEGIN IMMEDIATE against cross-process writes
        const row = this.db
          .prepare("SELECT use_count, max_uses, sheriff_kid FROM badge_uses WHERE jti = ?")
          .get(params.badgeJti) as
          | { use_count: number; max_uses: number; sheriff_kid: string }
          | undefined;
        const currentCount = row?.use_count ?? 0;
        const currentMax = row?.max_uses ?? params.maxUses;
        if (row && row.sheriff_kid !== params.sheriffKid) {
          throw new StationError("INVALID_BADGE", 403, "Badge JTI Sheriff mismatch");
        }
        if (currentCount !== prevCount || currentCount >= currentMax) {
          throw new StationError(
            "BADGE_QUOTA_EXHAUSTED",
            403,
            "Badge quota state changed concurrently",
          );
        }
        const currentHead = this.getReceiptHead(params.sheriffKid);
        if (currentHead.seq !== head.seq || currentHead.hash !== head.hash) {
          throw new StationError(
            "RECEIPT_CHAIN_CONFLICT",
            409,
            "Receipt chain head changed concurrently",
          );
        }
        if (caCrlNumber !== undefined) {
          const currentCa = this.getCrlWatermark("ca");
          if (caCrlNumber < currentCa) {
            throw new StationError(
              "CRL_ROLLBACK",
              403,
              `CA CRL number ${caCrlNumber} is older than required watermark ${currentCa}`,
            );
          }
        }
        if (bcrlVersion !== undefined) {
          const currentBcrl = this.getCrlWatermark(`bcrl:${params.sheriffKid}`);
          if (bcrlVersion < currentBcrl) {
            throw new StationError(
              "BCRL_ROLLBACK",
              403,
              `Badge CRL version ${bcrlVersion} is older than required watermark ${currentBcrl}`,
            );
          }
        }

        if (!row) {
          this.db
            .prepare(
              `INSERT INTO badge_uses (jti, sheriff_kid, max_uses, use_count, updated_at)
               VALUES (?, ?, ?, ?, ?)`,
            )
            .run(params.badgeJti, params.sheriffKid, params.maxUses, nextCount, nowSec);
        } else {
          this.db
            .prepare(
              "UPDATE badge_uses SET use_count = ?, updated_at = ? WHERE jti = ?",
            )
            .run(nextCount, nowSec, params.badgeJti);
        }

        if (caCrlNumber !== undefined) {
          this.upsertWatermark("ca", caCrlNumber, nowSec);
        }
        if (bcrlVersion !== undefined) {
          this.upsertWatermark(`bcrl:${params.sheriffKid}`, bcrlVersion, nowSec);
        }

        this.db
          .prepare(
            `INSERT INTO receipts (seq, sheriff_kid, badge_jti, receipt_hash, receipt_jws, created_at)
             VALUES (?, ?, ?, ?, ?, ?)`,
          )
          .run(
            receipt.claims.seq,
            params.sheriffKid,
            params.badgeJti,
            receipt.hash,
            receipt.jws,
            nowSec,
          );
      });

      return { useCount: nextCount, receipt };
    } finally {
      release();
    }
  }

  private upsertWatermark(scope: string, version: number, nowSec: number): void {
    this.db
      .prepare(
        `INSERT INTO crl_watermarks (scope, min_version, updated_at)
         VALUES (?, ?, ?)
         ON CONFLICT(scope) DO UPDATE SET
           min_version = MAX(min_version, excluded.min_version),
           updated_at = CASE
             WHEN excluded.min_version > min_version THEN excluded.updated_at
             ELSE updated_at
           END`,
      )
      .run(scope, version, nowSec);
  }

  close(): void {
    this.db.close();
  }
}
