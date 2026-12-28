import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import {
  bytesToBase64,
  computeReceiptHash,
  decryptKeystore,
  issueAuditChallenge,
  issueChallenge,
  issueUseReceipt,
  parseCertificate,
} from "@deputy-protocol/core";
import { StationStore } from "../../../packages/station-sdk/dist/index.js";
import { createDemoStationApp } from "../../demo-station/src/app.ts";

const execFileAsync = promisify(execFile);
const CLI_ENTRY = resolve("apps/cli/src/index.ts");

async function runCli(
  args: string[],
  env?: Record<string, string>,
): Promise<Record<string, unknown>> {
  const { stdout } = await execFileAsync(process.execPath, [CLI_ENTRY, ...args], {
    encoding: "utf8",
    env: { ...process.env, ...env },
  });
  return JSON.parse(stdout) as Record<string, unknown>;
}

describe("@deputy-protocol/cli end-to-end workflow against demo-station", () => {
  it("runs CA init/issue, badge issue/seal/unseal, BCRL, PoP request, doc sign/verify, file seal/unseal, audit pull, and key rotation", async () => {
    const dir = mkdtempSync(join(tmpdir(), "deputy-cli-"));
    const pkiDir = join(dir, "pki");
    const env = {
      DEPUTY_CA_PW: "ca-pass-123",
      DEPUTY_ACTOR_PW: "actor-pass-123",
    };

    try {
      // 1. CA init + issue role-minimal certs (check 0600 permissions!)
      const caInit = await runCli(
        ["ca", "init", "--cn", "Deputy Root", "--out", pkiDir, "--password-env", "DEPUTY_CA_PW"],
        env,
      );
      const rootPin = caInit.fingerprint as string;
      assert.match(rootPin, /^[0-9a-f]{64}$/);
      assert.equal(statSync(join(pkiDir, "ca.key.json")).mode & 0o777, 0o600);

      const sheriffIssued = await runCli(
        [
          "ca", "issue",
          "--ca-key", join(pkiDir, "ca.key.json"),
          "--ca-cert", join(pkiDir, "ca.pem"),
          "--ca-password-env", "DEPUTY_CA_PW",
          "--cn", "alice",
          "--role", "sheriff",
          "--out", pkiDir,
          "--password-env", "DEPUTY_ACTOR_PW",
        ],
        env,
      );
      await runCli(
        [
          "ca", "issue",
          "--ca-key", join(pkiDir, "ca.key.json"),
          "--ca-cert", join(pkiDir, "ca.pem"),
          "--ca-password-env", "DEPUTY_CA_PW",
          "--cn", "bob",
          "--role", "deputy",
          "--out", pkiDir,
          "--password-env", "DEPUTY_ACTOR_PW",
        ],
        env,
      );
      await runCli(
        [
          "ca", "issue",
          "--ca-key", join(pkiDir, "ca.key.json"),
          "--ca-cert", join(pkiDir, "ca.pem"),
          "--ca-password-env", "DEPUTY_CA_PW",
          "--cn", "demo.station.local",
          "--role", "station",
          "--out", pkiDir,
          "--password-env", "DEPUTY_ACTOR_PW",
        ],
        env,
      );
      assert.equal(statSync(join(pkiDir, "deputy-sign.key.json")).mode & 0o777, 0o600);
      assert.equal(statSync(join(pkiDir, "deputy-enc.key.json")).mode & 0o777, 0o600);

      // 2. Sheriff issues & seals Badge + BCRL; Deputy unseals
      const badgeIssued = await runCli(
        [
          "badge", "issue",
          "--key", join(pkiDir, "sheriff-sign.key.json"),
          "--cert", join(pkiDir, "sheriff-sign.pem"),
          "--password-env", "DEPUTY_ACTOR_PW",
          "--deputy-cert", join(pkiDir, "deputy-sign.pem"),
          "--root-cert", join(pkiDir, "ca.pem"),
          "--root-pin", rootPin,
          "--ca-crl", join(pkiDir, "ca.crl"),
          "--aud", "demo.station.local",
          "--action", "payroll:submit", "doc:sign",
          "--max-uses", "2",
          "--out", join(dir, "badge.jws"),
          "--seal-to", join(pkiDir, "deputy-enc.pem"),
          "--seal-out", join(dir, "badge.seal"),
        ],
        env,
      );
      await runCli(
        [
          "badge", "unseal",
          "--enc-key", join(pkiDir, "deputy-enc.key.json"),
          "--enc-cert", join(pkiDir, "deputy-enc.pem"),
          "--password-env", "DEPUTY_ACTOR_PW",
          "--in", join(dir, "badge.seal"),
          "--out", join(dir, "badge-unsealed.jws"),
          "--sender-kid", sheriffIssued.signKid as string,
        ],
        env,
      );
      assert.equal(
        readFileSync(join(dir, "badge-unsealed.jws"), "utf8"),
        readFileSync(join(dir, "badge.jws"), "utf8"),
      );

      await runCli(
        [
          "bcrl", "issue",
          "--key", join(pkiDir, "sheriff-sign.key.json"),
          "--cert", join(pkiDir, "sheriff-sign.pem"),
          "--password-env", "DEPUTY_ACTOR_PW",
          "--crl-version", "1",
          "--out", join(dir, `${sheriffIssued.signKid as string}.crl.jws`),
        ],
        env,
      );

      // 3. Boot live demo-station and send 2-round PoP request + audit pull via CLI
      const stationKey = await decryptKeystore(
        readFileSync(join(pkiDir, "station-sign.key.json"), "utf8"),
        env.DEPUTY_ACTOR_PW,
      );
      const stationCert = parseCertificate(readFileSync(join(pkiDir, "station-sign.pem"), "utf8"));
      const store = new StationStore(":memory:");
      store.enrollSheriff({
        sheriffKid: sheriffIssued.signKid as string,
        ownerAccountId: "acct-alice",
        certPem: readFileSync(join(pkiDir, "sheriff-sign.pem"), "utf8"),
      });
      const { app } = createDemoStationApp({
        stationAud: "demo.station.local",
        stationKid: stationKey.kid,
        stationPrivateKey: stationKey.privateKey,
        stationCertRawDer: new Uint8Array(stationCert.rawData),
        rootCertPem: readFileSync(join(pkiDir, "ca.pem"), "utf8"),
        pinnedRootFingerprint: rootPin,
        store,
        getCaCrlPem: () => readFileSync(join(pkiDir, "ca.crl"), "utf8"),
        getBadgeCrlJws: (kid) => readFileSync(join(dir, `${kid}.crl.jws`), "utf8"),
      });
      const server = app.listen(0, "127.0.0.1");
      await new Promise<void>((resolve) => server.once("listening", resolve));
      const { port } = server.address() as AddressInfo;
      const baseUrl = `http://127.0.0.1:${port}`;

      try {
        const reqOut = await runCli(
          [
            "request", "send",
            "--url", baseUrl,
            "--path", "/payroll/submit",
            "--badge", join(dir, "badge-unsealed.jws"),
            "--deputy-key", join(pkiDir, "deputy-sign.key.json"),
            "--deputy-cert", join(pkiDir, "deputy-sign.pem"),
            "--password-env", "DEPUTY_ACTOR_PW",
            "--root-cert", join(pkiDir, "ca.pem"),
            "--root-pin", rootPin,
            "--ca-crl", join(pkiDir, "ca.crl"),
            "--aud", "demo.station.local",
            "--body", '{"employeeId":"emp-1","amount":900,"period":"2026-W52"}',
          ],
          env,
        );
        assert.equal((reqOut.response as { status: string }).status, "submitted");
        assert.equal(reqOut.receiptVerified, true);
        assert.equal(reqOut.receiptSeq, 1);
        assert.match(reqOut.receiptHash as string, /^[A-Za-z0-9_-]{43}$/);

        const auditOut = await runCli(
          [
            "audit", "pull",
            "--url", baseUrl,
            "--key", join(pkiDir, "sheriff-sign.key.json"),
            "--cert", join(pkiDir, "sheriff-sign.pem"),
            "--password-env", "DEPUTY_ACTOR_PW",
            "--root-cert", join(pkiDir, "ca.pem"),
            "--root-pin", rootPin,
            "--ca-crl", join(pkiDir, "ca.crl"),
          ],
          env,
        );
        assert.equal(auditOut.verified, true);
        assert.equal(auditOut.headSeq, 1);

        // --min-crl-number on request send & audit pull (ca.crl has crlNumber=1)
        const reqMinEq = await runCli(
          [
            "request", "send",
            "--url", baseUrl,
            "--path", "/payroll/submit",
            "--badge", join(dir, "badge-unsealed.jws"),
            "--deputy-key", join(pkiDir, "deputy-sign.key.json"),
            "--deputy-cert", join(pkiDir, "deputy-sign.pem"),
            "--password-env", "DEPUTY_ACTOR_PW",
            "--root-cert", join(pkiDir, "ca.pem"),
            "--root-pin", rootPin,
            "--ca-crl", join(pkiDir, "ca.crl"),
            "--min-crl-number", "1",
            "--aud", "demo.station.local",
            "--body", '{"employeeId":"emp-2","amount":100,"period":"2026-W52"}',
          ],
          env,
        );
        assert.equal((reqMinEq.response as { status: string }).status, "submitted");

        await assert.rejects(
          () =>
            runCli(
              [
                "request", "send",
                "--url", baseUrl,
                "--path", "/payroll/submit",
                "--badge", join(dir, "badge-unsealed.jws"),
                "--deputy-key", join(pkiDir, "deputy-sign.key.json"),
                "--deputy-cert", join(pkiDir, "deputy-sign.pem"),
                "--password-env", "DEPUTY_ACTOR_PW",
                "--root-cert", join(pkiDir, "ca.pem"),
                "--root-pin", rootPin,
                "--ca-crl", join(pkiDir, "ca.crl"),
                "--min-crl-number", "2",
                "--aud", "demo.station.local",
                "--body", '{"employeeId":"emp-3","amount":100,"period":"2026-W52"}',
              ],
              env,
            ),
          /CA CRL number 1 is older than required watermark 2/,
        );

        const auditMinEq = await runCli(
          [
            "audit", "pull",
            "--url", baseUrl,
            "--key", join(pkiDir, "sheriff-sign.key.json"),
            "--cert", join(pkiDir, "sheriff-sign.pem"),
            "--password-env", "DEPUTY_ACTOR_PW",
            "--root-cert", join(pkiDir, "ca.pem"),
            "--root-pin", rootPin,
            "--ca-crl", join(pkiDir, "ca.crl"),
            "--min-crl-number", "1",
          ],
          env,
        );
        assert.equal(auditMinEq.verified, true);
        assert.equal(auditMinEq.headSeq, 2);

        await assert.rejects(
          () =>
            runCli(
              [
                "audit", "pull",
                "--url", baseUrl,
                "--key", join(pkiDir, "sheriff-sign.key.json"),
                "--cert", join(pkiDir, "sheriff-sign.pem"),
                "--password-env", "DEPUTY_ACTOR_PW",
                "--root-cert", join(pkiDir, "ca.pem"),
                "--root-pin", rootPin,
                "--ca-crl", join(pkiDir, "ca.crl"),
                "--min-crl-number", "2",
              ],
              env,
            ),
          /CA CRL number 1 is older than required watermark 2/,
        );

        for (const badMin of ["-1", "1.5", "2abc", "NaN", "not-a-number", "9007199254740992"]) {
          await assert.rejects(
            () =>
              runCli(
                [
                  "request", "send",
                  "--url", baseUrl,
                  "--path", "/payroll/submit",
                  "--badge", join(dir, "badge-unsealed.jws"),
                  "--deputy-key", join(pkiDir, "deputy-sign.key.json"),
                  "--deputy-cert", join(pkiDir, "deputy-sign.pem"),
                  "--password-env", "DEPUTY_ACTOR_PW",
                  "--root-cert", join(pkiDir, "ca.pem"),
                  "--root-pin", rootPin,
                  "--ca-crl", join(pkiDir, "ca.crl"),
                  "--min-crl-number", badMin,
                  "--aud", "demo.station.local",
                  "--body", '{"employeeId":"emp-3","amount":100,"period":"2026-W52"}',
                ],
                env,
              ),
            /min-crl-number must be a non-negative safe integer/,
          );
          await assert.rejects(
            () =>
              runCli(
                [
                  "audit", "pull",
                  "--url", baseUrl,
                  "--key", join(pkiDir, "sheriff-sign.key.json"),
                  "--cert", join(pkiDir, "sheriff-sign.pem"),
                  "--password-env", "DEPUTY_ACTOR_PW",
                  "--root-cert", join(pkiDir, "ca.pem"),
                  "--root-pin", rootPin,
                  "--ca-crl", join(pkiDir, "ca.crl"),
                  "--min-crl-number", badMin,
                ],
                env,
              ),
            /min-crl-number must be a non-negative safe integer/,
          );
        }
      } finally {
        await new Promise<void>((resolve) => server.close(() => resolve()));
        store.close();
      }

      // 4. Detached document sign/verify + tampered doc rejected
      const docPath = join(dir, "memo.txt");
      writeFileSync(docPath, "Approved memo v1");
      await runCli(
        [
          "doc", "sign",
          "--key", join(pkiDir, "deputy-sign.key.json"),
          "--cert", join(pkiDir, "deputy-sign.pem"),
          "--password-env", "DEPUTY_ACTOR_PW",
          "--sheriff-kid", sheriffIssued.signKid as string,
          "--badge-jti", badgeIssued.jti as string,
          "--action", "doc:sign",
          "--in", docPath,
          "--out", join(dir, "memo.sig"),
          "--mime-type", "text/plain",
        ],
        env,
      );
      const docOk = await runCli([
        "doc", "verify",
        "--sig", join(dir, "memo.sig"),
        "--in", docPath,
        "--deputy-cert", join(pkiDir, "deputy-sign.pem"),
        "--root-cert", join(pkiDir, "ca.pem"),
        "--root-pin", rootPin,
        "--ca-crl", join(pkiDir, "ca.crl"),
        "--action", "doc:sign",
      ]);
      assert.equal(docOk.verified, true);

      const docMinEq = await runCli([
        "doc", "verify",
        "--sig", join(dir, "memo.sig"),
        "--in", docPath,
        "--deputy-cert", join(pkiDir, "deputy-sign.pem"),
        "--root-cert", join(pkiDir, "ca.pem"),
        "--root-pin", rootPin,
        "--ca-crl", join(pkiDir, "ca.crl"),
        "--min-crl-number", "1",
        "--action", "doc:sign",
      ]);
      assert.equal(docMinEq.verified, true);

      await assert.rejects(
        () =>
          runCli([
            "doc", "verify",
            "--sig", join(dir, "memo.sig"),
            "--in", docPath,
            "--deputy-cert", join(pkiDir, "deputy-sign.pem"),
            "--root-cert", join(pkiDir, "ca.pem"),
            "--root-pin", rootPin,
            "--ca-crl", join(pkiDir, "ca.crl"),
            "--min-crl-number", "2",
            "--action", "doc:sign",
          ]),
        /CA CRL number 1 is older than required watermark 2/,
      );

      for (const badMin of ["-1", "1.5", "2abc", "NaN", "not-a-number", "9007199254740992"]) {
        await assert.rejects(
          () =>
            runCli([
              "doc", "verify",
              "--sig", join(dir, "memo.sig"),
              "--in", docPath,
              "--deputy-cert", join(pkiDir, "deputy-sign.pem"),
              "--root-cert", join(pkiDir, "ca.pem"),
              "--root-pin", rootPin,
              "--ca-crl", join(pkiDir, "ca.crl"),
              "--min-crl-number", badMin,
              "--action", "doc:sign",
            ]),
          /min-crl-number must be a non-negative safe integer/,
        );
      }

      writeFileSync(docPath, "Approved memo v2");
      await assert.rejects(() =>
        runCli([
          "doc", "verify",
          "--sig", join(dir, "memo.sig"),
          "--in", docPath,
          "--deputy-cert", join(pkiDir, "deputy-sign.pem"),
          "--root-cert", join(pkiDir, "ca.pem"),
          "--root-pin", rootPin,
          "--ca-crl", join(pkiDir, "ca.crl"),
        ]),
      );

      // 5. Hybrid file seal/unseal
      const secretPath = join(dir, "secret.bin");
      writeFileSync(secretPath, "binary-payload-123");
      await runCli([
        "file", "seal",
        "--to", join(pkiDir, "deputy-enc.pem"),
        "--root-cert", join(pkiDir, "ca.pem"),
        "--root-pin", rootPin,
        "--ca-crl", join(pkiDir, "ca.crl"),
        "--in", secretPath,
        "--out", join(dir, "secret.seal"),
      ]);
      await runCli(
        [
          "file", "unseal",
          "--enc-key", join(pkiDir, "deputy-enc.key.json"),
          "--enc-cert", join(pkiDir, "deputy-enc.pem"),
          "--password-env", "DEPUTY_ACTOR_PW",
          "--in", join(dir, "secret.seal"),
          "--out", join(dir, "secret.out"),
        ],
        env,
      );
      assert.equal(readFileSync(join(dir, "secret.out"), "utf8"), "binary-payload-123");

      // 6. Key rotation updates ca.crl to #2
      const rotOut = await runCli(
        [
          "ca", "rotate",
          "--ca-key", join(pkiDir, "ca.key.json"),
          "--ca-cert", join(pkiDir, "ca.pem"),
          "--ca-password-env", "DEPUTY_CA_PW",
          "--old-cert", join(pkiDir, "deputy-sign.pem"),
          "--out", join(dir, "rotated"),
          "--password-env", "DEPUTY_ACTOR_PW",
          "--crl-number", "2",
          "--prev-crl", join(pkiDir, "ca.crl"),
        ],
        env,
      );
      assert.equal(rotOut.crlNumber, 2);
      assert.equal(rotOut.role, "deputy");
      assert.equal(rotOut.purpose, "sign");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("fails closed when --prev-crl or --prev-bcrl is missing or empty", async () => {
    const dir = mkdtempSync(join(tmpdir(), "deputy-cli-prev-"));
    const pkiDir = join(dir, "pki");
    const missingPrev = join(dir, "does-not-exist.crl");
    const env = {
      DEPUTY_CA_PW: "ca-pass-123",
      DEPUTY_ACTOR_PW: "actor-pass-123",
    };

    try {
      await runCli(
        ["ca", "init", "--cn", "Deputy Root", "--out", pkiDir, "--password-env", "DEPUTY_CA_PW"],
        env,
      );
      await runCli(
        [
          "ca", "issue",
          "--ca-key", join(pkiDir, "ca.key.json"),
          "--ca-cert", join(pkiDir, "ca.pem"),
          "--ca-password-env", "DEPUTY_CA_PW",
          "--cn", "alice",
          "--role", "sheriff",
          "--out", pkiDir,
          "--password-env", "DEPUTY_ACTOR_PW",
        ],
        env,
      );
      const deputyIssued = await runCli(
        [
          "ca", "issue",
          "--ca-key", join(pkiDir, "ca.key.json"),
          "--ca-cert", join(pkiDir, "ca.pem"),
          "--ca-password-env", "DEPUTY_CA_PW",
          "--cn", "bob",
          "--role", "deputy",
          "--out", pkiDir,
          "--password-env", "DEPUTY_ACTOR_PW",
        ],
        env,
      );
      const serial = deputyIssued.signSerial as string;

      // Missing and empty --prev-crl on ca revoke must fail closed without writing output
      for (const [label, badPrev] of [
        ["missing", missingPrev],
        ["empty", ""],
      ] as const) {
        const outFile = join(dir, `revoke-${label}.crl`);
        await assert.rejects(
          () =>
            runCli(
              [
                "ca", "revoke",
                "--ca-key", join(pkiDir, "ca.key.json"),
                "--ca-cert", join(pkiDir, "ca.pem"),
                "--ca-password-env", "DEPUTY_CA_PW",
                "--serial", serial,
                "--crl-number", "2",
                "--prev-crl", badPrev,
                "--out", outFile,
              ],
              env,
            ),
          /ENOENT/,
        );
        assert.equal(existsSync(outFile), false);
      }

      // Missing and empty --prev-crl on ca rotate must fail closed without writing output
      for (const [label, badPrev] of [
        ["missing", missingPrev],
        ["empty", ""],
      ] as const) {
        const outDir = join(dir, `rotate-${label}`);
        await assert.rejects(
          () =>
            runCli(
              [
                "ca", "rotate",
                "--ca-key", join(pkiDir, "ca.key.json"),
                "--ca-cert", join(pkiDir, "ca.pem"),
                "--ca-password-env", "DEPUTY_CA_PW",
                "--old-cert", join(pkiDir, "deputy-sign.pem"),
                "--out", outDir,
                "--password-env", "DEPUTY_ACTOR_PW",
                "--crl-number", "2",
                "--prev-crl", badPrev,
              ],
              env,
            ),
          /ENOENT/,
        );
        assert.equal(existsSync(outDir), false);
      }

      // Missing and empty --prev-bcrl on bcrl issue must fail closed without writing output
      for (const [label, badPrev] of [
        ["missing", missingPrev],
        ["empty", ""],
      ] as const) {
        const outFile = join(dir, `bcrl-${label}.jws`);
        await assert.rejects(
          () =>
            runCli(
              [
                "bcrl", "issue",
                "--key", join(pkiDir, "sheriff-sign.key.json"),
                "--cert", join(pkiDir, "sheriff-sign.pem"),
                "--password-env", "DEPUTY_ACTOR_PW",
                "--crl-version", "2",
                "--prev-bcrl", badPrev,
                "--out", outFile,
              ],
              env,
            ),
          /ENOENT/,
        );
        assert.equal(existsSync(outFile), false);
      }

      // Existing 0-byte and whitespace-only --prev-bcrl files must also fail closed
      const emptyBcrlFile = join(dir, "empty.crl.jws");
      const whitespaceBcrlFile = join(dir, "whitespace.crl.jws");
      writeFileSync(emptyBcrlFile, "");
      writeFileSync(whitespaceBcrlFile, "   \n\t  ");
      for (const [label, badFile] of [
        ["zero-byte", emptyBcrlFile],
        ["whitespace", whitespaceBcrlFile],
      ] as const) {
        const outFile = join(dir, `bcrl-${label}.jws`);
        await assert.rejects(
          () =>
            runCli(
              [
                "bcrl", "issue",
                "--key", join(pkiDir, "sheriff-sign.key.json"),
                "--cert", join(pkiDir, "sheriff-sign.pem"),
                "--password-env", "DEPUTY_ACTOR_PW",
                "--crl-version", "2",
                "--prev-bcrl", badFile,
                "--revoke", "badge-new",
                "--out", outFile,
              ],
              env,
            ),
          /JWS|compact|non-empty/i,
        );
        assert.equal(existsSync(outFile), false);
      }

      // P4: ca revoke --crl-number 2 without --prev-crl must fail closed without writing output
      const revokeNoPrevOut = join(dir, "revoke-noprev.crl");
      await assert.rejects(
        () =>
          runCli(
            [
              "ca", "revoke",
              "--ca-key", join(pkiDir, "ca.key.json"),
              "--ca-cert", join(pkiDir, "ca.pem"),
              "--ca-password-env", "DEPUTY_CA_PW",
              "--serial", serial,
              "--crl-number", "2",
              "--out", revokeNoPrevOut,
            ],
            env,
          ),
        /previousCrl is required/,
      );
      assert.equal(existsSync(revokeNoPrevOut), false);

      // Happy paths: omitting optional flag or passing an existing file still works
      const revokeOkOut = join(dir, "revoke-ok.crl");
      const revokeOk = await runCli(
        [
          "ca", "revoke",
          "--ca-key", join(pkiDir, "ca.key.json"),
          "--ca-cert", join(pkiDir, "ca.pem"),
          "--ca-password-env", "DEPUTY_CA_PW",
          "--serial", serial,
          "--crl-number", "2",
          "--prev-crl", join(pkiDir, "ca.crl"),
          "--out", revokeOkOut,
        ],
        env,
      );
      assert.equal(revokeOk.crlNumber, 2);
      assert.equal(existsSync(revokeOkOut), true);

      const bcrlV1Out = join(dir, "bcrl-v1.jws");
      const bcrlV2Out = join(dir, "bcrl-v2.jws");
      const bcrlV1 = await runCli(
        [
          "bcrl", "issue",
          "--key", join(pkiDir, "sheriff-sign.key.json"),
          "--cert", join(pkiDir, "sheriff-sign.pem"),
          "--password-env", "DEPUTY_ACTOR_PW",
          "--crl-version", "1",
          "--revoke", "badge-1",
          "--out", bcrlV1Out,
        ],
        env,
      );
      assert.equal(bcrlV1.revokedCount, 1);
      const bcrlV2 = await runCli(
        [
          "bcrl", "issue",
          "--key", join(pkiDir, "sheriff-sign.key.json"),
          "--cert", join(pkiDir, "sheriff-sign.pem"),
          "--password-env", "DEPUTY_ACTOR_PW",
          "--crl-version", "2",
          "--prev-bcrl", bcrlV1Out,
          "--revoke", "badge-2",
          "--out", bcrlV2Out,
        ],
        env,
      );
      assert.equal(bcrlV2.version, 2);
      assert.equal(bcrlV2.revokedCount, 2);

      // N4: --crl-version 2 without --prev-bcrl fails closed without writing output
      const bcrlV2NoPrevOut = join(dir, "bcrl-v2-noprev.jws");
      await assert.rejects(
        () =>
          runCli(
            [
              "bcrl", "issue",
              "--key", join(pkiDir, "sheriff-sign.key.json"),
              "--cert", join(pkiDir, "sheriff-sign.pem"),
              "--password-env", "DEPUTY_ACTOR_PW",
              "--crl-version", "2",
              "--out", bcrlV2NoPrevOut,
            ],
            env,
          ),
        /previousBcrl is required/,
      );
      assert.equal(existsSync(bcrlV2NoPrevOut), false);

      // N5: --min-version pass (1), rollback fail (2), and strict invalid value rejection
      const bcrlV2MinOkOut = join(dir, "bcrl-v2-min1.jws");
      const bcrlV2MinOk = await runCli(
        [
          "bcrl", "issue",
          "--key", join(pkiDir, "sheriff-sign.key.json"),
          "--cert", join(pkiDir, "sheriff-sign.pem"),
          "--password-env", "DEPUTY_ACTOR_PW",
          "--crl-version", "2",
          "--prev-bcrl", bcrlV1Out,
          "--min-version", "1",
          "--revoke", "badge-2",
          "--out", bcrlV2MinOkOut,
        ],
        env,
      );
      assert.equal(bcrlV2MinOk.version, 2);
      assert.equal(bcrlV2MinOk.revokedCount, 2);

      const bcrlV2RollbackOut = join(dir, "bcrl-v2-rollback.jws");
      await assert.rejects(
        () =>
          runCli(
            [
              "bcrl", "issue",
              "--key", join(pkiDir, "sheriff-sign.key.json"),
              "--cert", join(pkiDir, "sheriff-sign.pem"),
              "--password-env", "DEPUTY_ACTOR_PW",
              "--crl-version", "2",
              "--prev-bcrl", bcrlV1Out,
              "--min-version", "2",
              "--out", bcrlV2RollbackOut,
            ],
            env,
          ),
        /older than required watermark 2/,
      );
      assert.equal(existsSync(bcrlV2RollbackOut), false);

      for (const badMin of ["-1", "1.5", "2abc", "NaN", "9007199254740992"]) {
        const badOut = join(dir, `bcrl-badmin-${badMin}.jws`);
        await assert.rejects(
          () =>
            runCli(
              [
                "bcrl", "issue",
                "--key", join(pkiDir, "sheriff-sign.key.json"),
                "--cert", join(pkiDir, "sheriff-sign.pem"),
                "--password-env", "DEPUTY_ACTOR_PW",
                "--crl-version", "1",
                "--min-version", badMin,
                "--out", badOut,
              ],
              env,
            ),
          /min-version must be a non-negative safe integer/,
        );
        assert.equal(existsSync(badOut), false);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("validates audit pull flags, incremental anchors, nonce binding, sheriff binding, and head consistency", async () => {
    const dir = mkdtempSync(join(tmpdir(), "deputy-cli-audit-"));
    const pkiDir = join(dir, "pki");
    const env = {
      DEPUTY_CA_PW: "ca-pass-123",
      DEPUTY_ACTOR_PW: "actor-pass-123",
    };

    try {
      const caInit = await runCli(
        ["ca", "init", "--cn", "Deputy Root", "--out", pkiDir, "--password-env", "DEPUTY_CA_PW"],
        env,
      );
      const rootPin = caInit.fingerprint as string;
      const alice = await runCli(
        [
          "ca", "issue",
          "--ca-key", join(pkiDir, "ca.key.json"),
          "--ca-cert", join(pkiDir, "ca.pem"),
          "--ca-password-env", "DEPUTY_CA_PW",
          "--cn", "alice",
          "--role", "sheriff",
          "--out", pkiDir,
          "--password-env", "DEPUTY_ACTOR_PW",
        ],
        env,
      );
      const bobDir = join(dir, "bob");
      const bob = await runCli(
        [
          "ca", "issue",
          "--ca-key", join(pkiDir, "ca.key.json"),
          "--ca-cert", join(pkiDir, "ca.pem"),
          "--ca-password-env", "DEPUTY_CA_PW",
          "--cn", "bob-sheriff",
          "--role", "sheriff",
          "--out", bobDir,
          "--password-env", "DEPUTY_ACTOR_PW",
        ],
        env,
      );
      await runCli(
        [
          "ca", "issue",
          "--ca-key", join(pkiDir, "ca.key.json"),
          "--ca-cert", join(pkiDir, "ca.pem"),
          "--ca-password-env", "DEPUTY_CA_PW",
          "--cn", "charlie",
          "--role", "deputy",
          "--out", pkiDir,
          "--password-env", "DEPUTY_ACTOR_PW",
        ],
        env,
      );
      await runCli(
        [
          "ca", "issue",
          "--ca-key", join(pkiDir, "ca.key.json"),
          "--ca-cert", join(pkiDir, "ca.pem"),
          "--ca-password-env", "DEPUTY_CA_PW",
          "--cn", "demo.station.local",
          "--role", "station",
          "--out", pkiDir,
          "--password-env", "DEPUTY_ACTOR_PW",
        ],
        env,
      );
      const badgeIssued = await runCli(
        [
          "badge", "issue",
          "--key", join(pkiDir, "sheriff-sign.key.json"),
          "--cert", join(pkiDir, "sheriff-sign.pem"),
          "--password-env", "DEPUTY_ACTOR_PW",
          "--deputy-cert", join(pkiDir, "deputy-sign.pem"),
          "--root-cert", join(pkiDir, "ca.pem"),
          "--root-pin", rootPin,
          "--ca-crl", join(pkiDir, "ca.crl"),
          "--aud", "demo.station.local",
          "--action", "payroll:submit",
          "--max-uses", "2",
          "--out", join(dir, "badge.jws"),
        ],
        env,
      );
      await runCli(
        [
          "bcrl", "issue",
          "--key", join(pkiDir, "sheriff-sign.key.json"),
          "--cert", join(pkiDir, "sheriff-sign.pem"),
          "--password-env", "DEPUTY_ACTOR_PW",
          "--crl-version", "1",
          "--out", join(dir, `${alice.signKid as string}.crl.jws`),
        ],
        env,
      );

      const baseAuditArgs = (url: string, extra: string[] = []) => [
        "audit", "pull",
        "--url", url,
        "--key", join(pkiDir, "sheriff-sign.key.json"),
        "--cert", join(pkiDir, "sheriff-sign.pem"),
        "--password-env", "DEPUTY_ACTOR_PW",
        "--root-cert", join(pkiDir, "ca.pem"),
        "--root-pin", rootPin,
        "--ca-crl", join(pkiDir, "ca.crl"),
        ...extra,
      ];

      // Flag validation (fails before contacting station)
      const dummyUrl = "http://127.0.0.1:1";
      const fakeHash = "A".repeat(43);
      await assert.rejects(
        () => runCli(baseAuditArgs(dummyUrl, ["--pinned-seq", "1"]), env),
        /--pinned-seq and --pinned-hash must be provided together/,
      );
      await assert.rejects(
        () => runCli(baseAuditArgs(dummyUrl, ["--pinned-hash", fakeHash]), env),
        /--pinned-seq and --pinned-hash must be provided together/,
      );
      await assert.rejects(
        () => runCli(baseAuditArgs(dummyUrl, ["--pinned-seq", "1", "--pinned-hash", ""]), env),
        /--pinned-hash must be non-empty/,
      );
      for (const badSeq of ["0", "1abc", "1.5"]) {
        await assert.rejects(
          () =>
            runCli(
              baseAuditArgs(dummyUrl, ["--pinned-seq", badSeq, "--pinned-hash", fakeHash]),
              env,
            ),
          /pinned-seq must be a positive safe integer/,
        );
      }
      for (const badAfter of ["-1", "1.5"]) {
        await assert.rejects(
          () => runCli(baseAuditArgs(dummyUrl, ["--after-seq", badAfter]), env),
          /after-seq must be a non-negative safe integer/,
        );
      }
      await assert.rejects(
        () => runCli(baseAuditArgs(dummyUrl, ["--after-seq", "1"]), env),
        /--after-hash is required when --after-seq > 0/,
      );
      await assert.rejects(
        () => runCli(baseAuditArgs(dummyUrl, ["--after-seq", "0", "--after-hash", fakeHash]), env),
        /--after-hash cannot be used when --after-seq is 0/,
      );

      // Real demo-station: empty pull + incremental pull (afterSeq 1, then caught-up afterSeq 2)
      const stationKey = await decryptKeystore(
        readFileSync(join(pkiDir, "station-sign.key.json"), "utf8"),
        env.DEPUTY_ACTOR_PW,
      );
      const stationCert = parseCertificate(readFileSync(join(pkiDir, "station-sign.pem"), "utf8"));
      const stationCertB64 = bytesToBase64(new Uint8Array(stationCert.rawData));
      const store = new StationStore(":memory:");
      store.enrollSheriff({
        sheriffKid: alice.signKid as string,
        ownerAccountId: "acct-alice",
        certPem: readFileSync(join(pkiDir, "sheriff-sign.pem"), "utf8"),
      });
      const { app } = createDemoStationApp({
        stationAud: "demo.station.local",
        stationKid: stationKey.kid,
        stationPrivateKey: stationKey.privateKey,
        stationCertRawDer: new Uint8Array(stationCert.rawData),
        rootCertPem: readFileSync(join(pkiDir, "ca.pem"), "utf8"),
        pinnedRootFingerprint: rootPin,
        store,
        getCaCrlPem: () => readFileSync(join(pkiDir, "ca.crl"), "utf8"),
        getBadgeCrlJws: (kid) => readFileSync(join(dir, `${kid}.crl.jws`), "utf8"),
      });
      const server = app.listen(0, "127.0.0.1");
      await new Promise<void>((resolve) => server.once("listening", resolve));
      const baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

      let seq1ReceiptJws: string;
      let seq1Hash: string;
      let seq2Hash: string;
      try {
        const emptyPull = await runCli(baseAuditArgs(baseUrl), env);
        assert.deepEqual(emptyPull, {
          verified: true,
          count: 0,
          headSeq: 0,
          headHash: null,
        });

        const req1 = await runCli(
          [
            "request", "send",
            "--url", baseUrl,
            "--path", "/payroll/submit",
            "--badge", join(dir, "badge.jws"),
            "--deputy-key", join(pkiDir, "deputy-sign.key.json"),
            "--deputy-cert", join(pkiDir, "deputy-sign.pem"),
            "--password-env", "DEPUTY_ACTOR_PW",
            "--root-cert", join(pkiDir, "ca.pem"),
            "--root-pin", rootPin,
            "--ca-crl", join(pkiDir, "ca.crl"),
            "--aud", "demo.station.local",
            "--body", '{"employeeId":"emp-1","amount":100,"period":"2026-W52"}',
          ],
          env,
        );
        const req2 = await runCli(
          [
            "request", "send",
            "--url", baseUrl,
            "--path", "/payroll/submit",
            "--badge", join(dir, "badge.jws"),
            "--deputy-key", join(pkiDir, "deputy-sign.key.json"),
            "--deputy-cert", join(pkiDir, "deputy-sign.pem"),
            "--password-env", "DEPUTY_ACTOR_PW",
            "--root-cert", join(pkiDir, "ca.pem"),
            "--root-pin", rootPin,
            "--ca-crl", join(pkiDir, "ca.crl"),
            "--aud", "demo.station.local",
            "--body", '{"employeeId":"emp-2","amount":200,"period":"2026-W52"}',
          ],
          env,
        );
        seq1ReceiptJws = req1.receiptJws as string;
        seq1Hash = await computeReceiptHash(seq1ReceiptJws);
        seq2Hash = await computeReceiptHash(req2.receiptJws as string);

        const fullPull = await runCli(baseAuditArgs(baseUrl), env);
        assert.deepEqual(fullPull, {
          verified: true,
          count: 2,
          headSeq: 2,
          headHash: seq2Hash,
        });

        const deltaPull = await runCli(
          baseAuditArgs(baseUrl, ["--after-seq", "1", "--after-hash", seq1Hash]),
          env,
        );
        assert.deepEqual(deltaPull, {
          verified: true,
          count: 1,
          headSeq: 2,
          headHash: seq2Hash,
        });

        const caughtUpPull = await runCli(
          baseAuditArgs(baseUrl, [
            "--after-seq", "2",
            "--after-hash", seq2Hash,
            "--pinned-seq", "2",
            "--pinned-hash", seq2Hash,
          ]),
          env,
        );
        assert.deepEqual(caughtUpPull, {
          verified: true,
          count: 0,
          headSeq: 2,
          headHash: seq2Hash,
        });
      } finally {
        await new Promise<void>((resolve) => server.close(() => resolve()));
        store.close();
      }

      // Stub server tests: tampered outer nonce, cross-Sheriff chain, mismatched headSeq/headHash
      const bobReceipt = await issueUseReceipt({
        stationPrivateKey: stationKey.privateKey,
        stationKid: stationKey.kid,
        seq: 1,
        prevHash: null,
        badgeJti: badgeIssued.jti as string,
        sheriffKid: bob.signKid as string,
        deputyKid: "deputy-kid-placeholder",
        ownerAccountId: "acct-bob",
        action: "payroll:submit",
        method: "POST",
        path: "/payroll/submit",
        bodySha256: fakeHash,
        useCount: 1,
        x5c: [stationCertB64],
      });

      type StubMode = "tampered-nonce" | "wrong-sheriff" | "bad-head-seq" | "bad-head-hash";
      let mode: StubMode = "tampered-nonce";
      let receiptsHit = false;
      const stub = createServer(async (req, res) => {
        res.setHeader("content-type", "application/json");
        if (req.url === "/deputy/audit/challenge") {
          const ch = await issueAuditChallenge({
            stationPrivateKey: stationKey.privateKey,
            stationKid: stationKey.kid,
            ttlSeconds: 60,
            x5c: [stationCertB64],
          });
          res.end(
            JSON.stringify({
              challengeJws: ch.jws,
              nonce: mode === "tampered-nonce" ? "tampered-nonce" : ch.nonce,
            }),
          );
          return;
        }
        if (req.url === "/deputy/audit/receipts") {
          receiptsHit = true;
          if (mode === "wrong-sheriff") {
            res.end(
              JSON.stringify({
                receipts: [bobReceipt.jws],
                headSeq: 1,
                headHash: bobReceipt.hash,
              }),
            );
            return;
          }
          if (mode === "bad-head-seq") {
            res.end(
              JSON.stringify({
                receipts: [seq1ReceiptJws],
                headSeq: 99,
                headHash: seq1Hash,
              }),
            );
            return;
          }
          res.end(
            JSON.stringify({
              receipts: [seq1ReceiptJws],
              headSeq: 1,
              headHash: fakeHash,
            }),
          );
          return;
        }
        res.statusCode = 404;
        res.end("{}");
      });
      stub.listen(0, "127.0.0.1");
      await new Promise<void>((resolve) => stub.once("listening", resolve));
      const stubUrl = `http://127.0.0.1:${(stub.address() as AddressInfo).port}`;

      try {
        mode = "tampered-nonce";
        receiptsHit = false;
        await assert.rejects(
          () => runCli(baseAuditArgs(stubUrl), env),
          /nonce mismatch/,
        );
        assert.equal(receiptsHit, false);

        mode = "wrong-sheriff";
        await assert.rejects(
          () => runCli(baseAuditArgs(stubUrl), env),
          /sheriff_kid does not match expected Sheriff/,
        );

        mode = "bad-head-seq";
        await assert.rejects(
          () => runCli(baseAuditArgs(stubUrl), env),
          /Audit response head mismatch/,
        );

        mode = "bad-head-hash";
        await assert.rejects(
          () => runCli(baseAuditArgs(stubUrl), env),
          /Audit response head mismatch/,
        );
      } finally {
        await new Promise<void>((resolve) => stub.close(() => resolve()));
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("enforces CLI-2, CLI-3, --body-file, parseStrictInt, and audit pull hash/range guards", async () => {
    const dir = mkdtempSync(join(tmpdir(), "deputy-cli-hardening-"));
    const pkiDir = join(dir, "pki");
    const env = {
      DEPUTY_CA_PW: "ca-pass-123",
      DEPUTY_ACTOR_PW: "actor-pass-123",
    };

    try {
      const caInit = await runCli(
        ["ca", "init", "--cn", "Deputy Root", "--out", pkiDir, "--password-env", "DEPUTY_CA_PW"],
        env,
      );
      const rootPin = caInit.fingerprint as string;
      const wrongPin = "0".repeat(64);
      const fakeHash = "A".repeat(43);

      const sheriffIssued = await runCli(
        [
          "ca", "issue",
          "--ca-key", join(pkiDir, "ca.key.json"),
          "--ca-cert", join(pkiDir, "ca.pem"),
          "--ca-password-env", "DEPUTY_CA_PW",
          "--cn", "alice",
          "--role", "sheriff",
          "--out", pkiDir,
          "--password-env", "DEPUTY_ACTOR_PW",
        ],
        env,
      );
      const deputyIssued = await runCli(
        [
          "ca", "issue",
          "--ca-key", join(pkiDir, "ca.key.json"),
          "--ca-cert", join(pkiDir, "ca.pem"),
          "--ca-password-env", "DEPUTY_CA_PW",
          "--cn", "bob",
          "--role", "deputy",
          "--out", pkiDir,
          "--password-env", "DEPUTY_ACTOR_PW",
        ],
        env,
      );
      await runCli(
        [
          "ca", "issue",
          "--ca-key", join(pkiDir, "ca.key.json"),
          "--ca-cert", join(pkiDir, "ca.pem"),
          "--ca-password-env", "DEPUTY_CA_PW",
          "--cn", "demo.station.local",
          "--role", "station",
          "--out", pkiDir,
          "--password-env", "DEPUTY_ACTOR_PW",
        ],
        env,
      );

      // 1. parseStrictInt rejects trailing garbage / decimals across --max-uses, --crl-number, --min-crl-number
      for (const badInt of ["2abc", "1.5"]) {
        const badBadgeOut = join(dir, `badge-bad-${badInt}.jws`);
        await assert.rejects(
          () =>
            runCli(
              [
                "badge", "issue",
                "--key", join(pkiDir, "sheriff-sign.key.json"),
                "--cert", join(pkiDir, "sheriff-sign.pem"),
                "--password-env", "DEPUTY_ACTOR_PW",
                "--deputy-cert", join(pkiDir, "deputy-sign.pem"),
                "--root-cert", join(pkiDir, "ca.pem"),
                "--root-pin", rootPin,
                "--ca-crl", join(pkiDir, "ca.crl"),
                "--aud", "demo.station.local",
                "--action", "payroll:submit",
                "--max-uses", badInt,
                "--out", badBadgeOut,
              ],
              env,
            ),
          /max-uses must be a positive safe integer/,
        );
        assert.equal(existsSync(badBadgeOut), false);

        const badCrlOut = join(dir, `crl-bad-${badInt}.crl`);
        await assert.rejects(
          () =>
            runCli(
              [
                "ca", "revoke",
                "--ca-key", join(pkiDir, "ca.key.json"),
                "--ca-cert", join(pkiDir, "ca.pem"),
                "--ca-password-env", "DEPUTY_CA_PW",
                "--serial", deputyIssued.encSerial as string,
                "--crl-number", badInt,
                "--prev-crl", join(pkiDir, "ca.crl"),
                "--out", badCrlOut,
              ],
              env,
            ),
          /crl-number must be a positive safe integer/,
        );
        assert.equal(existsSync(badCrlOut), false);

        const badSealOut = join(dir, `seal-bad-${badInt}.seal`);
        const dummyIn = join(dir, "dummy.bin");
        writeFileSync(dummyIn, "payload");
        await assert.rejects(
          () =>
            runCli([
              "file", "seal",
              "--to", join(pkiDir, "deputy-enc.pem"),
              "--root-cert", join(pkiDir, "ca.pem"),
              "--root-pin", rootPin,
              "--ca-crl", join(pkiDir, "ca.crl"),
              "--min-crl-number", badInt,
              "--in", dummyIn,
              "--out", badSealOut,
            ]),
          /min-crl-number must be a non-negative safe integer/,
        );
        assert.equal(existsSync(badSealOut), false);
      }

      // 2. CLI-2: unpaired --seal-to, wrong --root-pin, and revoked certs write zero output
      const unpairedBadgeOut = join(dir, "unpaired-badge.jws");
      await assert.rejects(
        () =>
          runCli(
            [
              "badge", "issue",
              "--key", join(pkiDir, "sheriff-sign.key.json"),
              "--cert", join(pkiDir, "sheriff-sign.pem"),
              "--password-env", "DEPUTY_ACTOR_PW",
              "--deputy-cert", join(pkiDir, "deputy-sign.pem"),
              "--root-cert", join(pkiDir, "ca.pem"),
              "--root-pin", rootPin,
              "--ca-crl", join(pkiDir, "ca.crl"),
              "--aud", "demo.station.local",
              "--action", "payroll:submit",
              "--max-uses", "2",
              "--seal-to", join(pkiDir, "deputy-enc.pem"),
              "--out", unpairedBadgeOut,
            ],
            env,
          ),
        /--seal-to and --seal-out must be provided together/,
      );
      assert.equal(existsSync(unpairedBadgeOut), false);

      const wrongPinBadgeOut = join(dir, "wrong-pin-badge.jws");
      await assert.rejects(
        () =>
          runCli(
            [
              "badge", "issue",
              "--key", join(pkiDir, "sheriff-sign.key.json"),
              "--cert", join(pkiDir, "sheriff-sign.pem"),
              "--password-env", "DEPUTY_ACTOR_PW",
              "--deputy-cert", join(pkiDir, "deputy-sign.pem"),
              "--root-cert", join(pkiDir, "ca.pem"),
              "--root-pin", wrongPin,
              "--ca-crl", join(pkiDir, "ca.crl"),
              "--aud", "demo.station.local",
              "--action", "payroll:submit",
              "--max-uses", "2",
              "--out", wrongPinBadgeOut,
            ],
            env,
          ),
        /pin|fingerprint|UNTRUSTED_ROOT/i,
      );
      assert.equal(existsSync(wrongPinBadgeOut), false);

      const secretIn = join(dir, "secret.txt");
      writeFileSync(secretIn, "top-secret");
      const wrongPinSealOut = join(dir, "wrong-pin.seal");
      await assert.rejects(
        () =>
          runCli([
            "file", "seal",
            "--to", join(pkiDir, "deputy-enc.pem"),
            "--root-cert", join(pkiDir, "ca.pem"),
            "--root-pin", wrongPin,
            "--ca-crl", join(pkiDir, "ca.crl"),
            "--in", secretIn,
            "--out", wrongPinSealOut,
          ]),
        /pin|fingerprint|UNTRUSTED_ROOT/i,
      );
      assert.equal(existsSync(wrongPinSealOut), false);

      // Issue valid badge before revocations
      const badgePath = join(dir, "badge.jws");
      const badgeIssued = await runCli(
        [
          "badge", "issue",
          "--key", join(pkiDir, "sheriff-sign.key.json"),
          "--cert", join(pkiDir, "sheriff-sign.pem"),
          "--password-env", "DEPUTY_ACTOR_PW",
          "--deputy-cert", join(pkiDir, "deputy-sign.pem"),
          "--root-cert", join(pkiDir, "ca.pem"),
          "--root-pin", rootPin,
          "--ca-crl", join(pkiDir, "ca.crl"),
          "--aud", "demo.station.local",
          "--action", "payroll:submit",
          "--max-uses", "3",
          "--out", badgePath,
        ],
        env,
      );
      const badge2Path = join(dir, "badge2.jws");
      await runCli(
        [
          "badge", "issue",
          "--key", join(pkiDir, "sheriff-sign.key.json"),
          "--cert", join(pkiDir, "sheriff-sign.pem"),
          "--password-env", "DEPUTY_ACTOR_PW",
          "--deputy-cert", join(pkiDir, "deputy-sign.pem"),
          "--root-cert", join(pkiDir, "ca.pem"),
          "--root-pin", rootPin,
          "--ca-crl", join(pkiDir, "ca.crl"),
          "--aud", "demo.station.local",
          "--action", "payroll:submit",
          "--max-uses", "2",
          "--out", badge2Path,
        ],
        env,
      );

      // Revoke deputy enc cert (ca.crl #2) -> badge --seal-to and file seal reject with no output
      const caCrl2Path = join(dir, "ca-crl-2.crl");
      await runCli(
        [
          "ca", "revoke",
          "--ca-key", join(pkiDir, "ca.key.json"),
          "--ca-cert", join(pkiDir, "ca.pem"),
          "--ca-password-env", "DEPUTY_CA_PW",
          "--serial", deputyIssued.encSerial as string,
          "--crl-number", "2",
          "--prev-crl", join(pkiDir, "ca.crl"),
          "--out", caCrl2Path,
        ],
        env,
      );
      const revokedSealBadgeOut = join(dir, "revoked-seal-badge.jws");
      const revokedSealOut = join(dir, "revoked-badge.seal");
      await assert.rejects(
        () =>
          runCli(
            [
              "badge", "issue",
              "--key", join(pkiDir, "sheriff-sign.key.json"),
              "--cert", join(pkiDir, "sheriff-sign.pem"),
              "--password-env", "DEPUTY_ACTOR_PW",
              "--deputy-cert", join(pkiDir, "deputy-sign.pem"),
              "--root-cert", join(pkiDir, "ca.pem"),
              "--root-pin", rootPin,
              "--ca-crl", caCrl2Path,
              "--aud", "demo.station.local",
              "--action", "payroll:submit",
              "--max-uses", "1",
              "--seal-to", join(pkiDir, "deputy-enc.pem"),
              "--seal-out", revokedSealOut,
              "--out", revokedSealBadgeOut,
            ],
            env,
          ),
        /revoked/i,
      );
      assert.equal(existsSync(revokedSealBadgeOut), false);
      assert.equal(existsSync(revokedSealOut), false);

      const revokedFileSealOut = join(dir, "revoked-file.seal");
      await assert.rejects(
        () =>
          runCli([
            "file", "seal",
            "--to", join(pkiDir, "deputy-enc.pem"),
            "--root-cert", join(pkiDir, "ca.pem"),
            "--root-pin", rootPin,
            "--ca-crl", caCrl2Path,
            "--in", secretIn,
            "--out", revokedFileSealOut,
          ]),
        /revoked/i,
      );
      assert.equal(existsSync(revokedFileSealOut), false);

      // 3. audit pull hash format & pinnedSeq < afterSeq guards
      const dummyUrl = "http://127.0.0.1:1";
      const baseAudit = (extra: string[]) => [
        "audit", "pull",
        "--url", dummyUrl,
        "--key", join(pkiDir, "sheriff-sign.key.json"),
        "--cert", join(pkiDir, "sheriff-sign.pem"),
        "--password-env", "DEPUTY_ACTOR_PW",
        "--root-cert", join(pkiDir, "ca.pem"),
        "--root-pin", rootPin,
        "--ca-crl", join(pkiDir, "ca.crl"),
        ...extra,
      ];
      await assert.rejects(
        () => runCli(baseAudit(["--after-seq", "1", "--after-hash", "not-43-chars"]), env),
        /43-char base64url/,
      );
      await assert.rejects(
        () =>
          runCli(
            baseAudit(["--pinned-seq", "1", "--pinned-hash", "not-43-chars"]),
            env,
          ),
        /43-char base64url/,
      );
      await assert.rejects(
        () =>
          runCli(
            baseAudit([
              "--after-seq", "2",
              "--after-hash", fakeHash,
              "--pinned-seq", "1",
              "--pinned-hash", fakeHash,
            ]),
            env,
          ),
        /--pinned-seq cannot be less than --after-seq/,
      );

      // 4. Live demo-station: --body / --body-file XOR, --body-file happy path, BCRL & CA revocations
      const bcrlV1Path = join(dir, "bcrl-v1.jws");
      await runCli(
        [
          "bcrl", "issue",
          "--key", join(pkiDir, "sheriff-sign.key.json"),
          "--cert", join(pkiDir, "sheriff-sign.pem"),
          "--password-env", "DEPUTY_ACTOR_PW",
          "--crl-version", "1",
          "--out", bcrlV1Path,
        ],
        env,
      );
      const bcrlV2Path = join(dir, "bcrl-v2.jws");
      await runCli(
        [
          "bcrl", "issue",
          "--key", join(pkiDir, "sheriff-sign.key.json"),
          "--cert", join(pkiDir, "sheriff-sign.pem"),
          "--password-env", "DEPUTY_ACTOR_PW",
          "--crl-version", "2",
          "--prev-bcrl", bcrlV1Path,
          "--revoke", badgeIssued.jti as string,
          "--out", bcrlV2Path,
        ],
        env,
      );
      const caCrl3Path = join(dir, "ca-crl-3.crl");
      await runCli(
        [
          "ca", "revoke",
          "--ca-key", join(pkiDir, "ca.key.json"),
          "--ca-cert", join(pkiDir, "ca.pem"),
          "--ca-password-env", "DEPUTY_CA_PW",
          "--serial", deputyIssued.signSerial as string,
          "--crl-number", "3",
          "--prev-crl", caCrl2Path,
          "--out", caCrl3Path,
        ],
        env,
      );

      const stationKey = await decryptKeystore(
        readFileSync(join(pkiDir, "station-sign.key.json"), "utf8"),
        env.DEPUTY_ACTOR_PW,
      );
      const sheriffKey = await decryptKeystore(
        readFileSync(join(pkiDir, "sheriff-sign.key.json"), "utf8"),
        env.DEPUTY_ACTOR_PW,
      );
      const stationCert = parseCertificate(readFileSync(join(pkiDir, "station-sign.pem"), "utf8"));
      const stationCertB64 = bytesToBase64(new Uint8Array(stationCert.rawData));
      const store = new StationStore(":memory:");
      store.enrollSheriff({
        sheriffKid: sheriffIssued.signKid as string,
        ownerAccountId: "acct-alice",
        certPem: readFileSync(join(pkiDir, "sheriff-sign.pem"), "utf8"),
      });

      let activeCaCrlPath = join(pkiDir, "ca.crl");
      let activeBcrlPath = bcrlV1Path;
      const { app } = createDemoStationApp({
        stationAud: "demo.station.local",
        stationKid: stationKey.kid,
        stationPrivateKey: stationKey.privateKey,
        stationCertRawDer: new Uint8Array(stationCert.rawData),
        rootCertPem: readFileSync(join(pkiDir, "ca.pem"), "utf8"),
        pinnedRootFingerprint: rootPin,
        store,
        getCaCrlPem: () => readFileSync(activeCaCrlPath, "utf8"),
        getBadgeCrlJws: () => readFileSync(activeBcrlPath, "utf8"),
      });
      const server = app.listen(0, "127.0.0.1");
      await new Promise<void>((resolve) => server.once("listening", resolve));
      const baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

      const bodyFilePath = join(dir, "body.json");
      const bodyJson = '{"employeeId":"emp-9","amount":450,"period":"2026-W52"}';
      writeFileSync(bodyFilePath, bodyJson);

      const baseSend = (url: string, opts: { badge?: string; rootPin?: string; caCrl?: string; extra?: string[] } = {}) => [
        "request", "send",
        "--url", url,
        "--path", "/payroll/submit",
        "--badge", opts.badge ?? badgePath,
        "--deputy-key", join(pkiDir, "deputy-sign.key.json"),
        "--deputy-cert", join(pkiDir, "deputy-sign.pem"),
        "--password-env", "DEPUTY_ACTOR_PW",
        "--root-cert", join(pkiDir, "ca.pem"),
        "--root-pin", opts.rootPin ?? rootPin,
        "--ca-crl", opts.caCrl ?? join(pkiDir, "ca.crl"),
        "--aud", "demo.station.local",
        ...(opts.extra ?? []),
      ];

      try {
        await assert.rejects(
          () => runCli(baseSend(baseUrl), env),
          /Provide exactly one of --body or --body-file/,
        );
        await assert.rejects(
          () =>
            runCli(
              baseSend(baseUrl, { extra: ["--body", bodyJson, "--body-file", bodyFilePath] }),
              env,
            ),
          /Provide exactly one of --body or --body-file/,
        );

        const bodyFileOut = await runCli(
          baseSend(baseUrl, { extra: ["--body-file", bodyFilePath] }),
          env,
        );
        assert.equal((bodyFileOut.response as { status: string }).status, "submitted");
        assert.equal(bodyFileOut.receiptVerified, true);
        assert.equal(bodyFileOut.receiptSeq, 1);
        assert.match(bodyFileOut.receiptHash as string, /^[A-Za-z0-9_-]{43}$/);

        // BCRL revocation blocks request send with 403 BADGE_REVOKED
        activeBcrlPath = bcrlV2Path;
        await assert.rejects(
          () => runCli(baseSend(baseUrl, { extra: ["--body-file", bodyFilePath] }), env),
          /BADGE_REVOKED/,
        );

        // CA revocation blocks request send with 403 CERT_REVOKED
        activeCaCrlPath = caCrl3Path;
        await assert.rejects(
          () =>
            runCli(
              baseSend(baseUrl, {
                badge: badge2Path,
                caCrl: caCrl3Path,
                extra: ["--body-file", bodyFilePath],
              }),
              env,
            ),
          /CERT_REVOKED/,
        );
      } finally {
        await new Promise<void>((resolve) => server.close(() => resolve()));
        store.close();
      }

      // 5. Stub server tests: wrong root pin, tampered ch.nonce, wrong-signer & mismatched receiptJws
      type ReqStubMode = "wrong-pin" | "tampered-nonce" | "wrong-signer-receipt" | "wrong-claim-receipt";
      let stubMode: ReqStubMode = "wrong-pin";
      let protectedHit = false;
      const forgedSignerReceipt = await issueUseReceipt({
        stationPrivateKey: sheriffKey.privateKey,
        stationKid: sheriffKey.kid,
        seq: 1,
        prevHash: null,
        badgeJti: badgeIssued.jti as string,
        sheriffKid: sheriffIssued.signKid as string,
        deputyKid: deputyIssued.signKid as string,
        ownerAccountId: "acct-alice",
        action: "payroll:submit",
        method: "POST",
        path: "/payroll/submit",
        bodySha256: fakeHash,
        useCount: 1,
      });
      const mismatchedClaimReceipt = await issueUseReceipt({
        stationPrivateKey: stationKey.privateKey,
        stationKid: stationKey.kid,
        seq: 1,
        prevHash: null,
        badgeJti: badgeIssued.jti as string,
        sheriffKid: sheriffIssued.signKid as string,
        deputyKid: deputyIssued.signKid as string,
        ownerAccountId: "acct-alice",
        action: "payroll:submit",
        method: "POST",
        path: "/wrong-path",
        bodySha256: fakeHash,
        useCount: 1,
        x5c: [stationCertB64],
      });

      const stub = createServer(async (req, res) => {
        res.setHeader("content-type", "application/json");
        if (req.url === "/deputy/challenge") {
          const ch = await issueChallenge({
            stationPrivateKey: stationKey.privateKey,
            stationKid: stationKey.kid,
            aud: "demo.station.local",
            ttlSeconds: 60,
            x5c: [stationCertB64],
          });
          res.end(
            JSON.stringify({
              challengeJws: ch.jws,
              nonce: stubMode === "tampered-nonce" ? "tampered-nonce" : ch.nonce,
            }),
          );
          return;
        }
        if (req.url === "/payroll/submit") {
          protectedHit = true;
          const receiptJws =
            stubMode === "wrong-signer-receipt"
              ? forgedSignerReceipt.jws
              : mismatchedClaimReceipt.jws;
          res.end(
            JSON.stringify({
              encryptedResponse: { iv: "AAAAAAAAAAAAAAAA", ciphertext: "AAAAAAAAAAAAAAAAAAAAAA" },
              receiptJws,
            }),
          );
          return;
        }
        res.statusCode = 404;
        res.end("{}");
      });
      stub.listen(0, "127.0.0.1");
      await new Promise<void>((resolve) => stub.once("listening", resolve));
      const stubUrl = `http://127.0.0.1:${(stub.address() as AddressInfo).port}`;

      try {
        stubMode = "wrong-pin";
        protectedHit = false;
        await assert.rejects(
          () =>
            runCli(
              baseSend(stubUrl, { rootPin: wrongPin, extra: ["--body-file", bodyFilePath] }),
              env,
            ),
          /pin|fingerprint|UNTRUSTED_ROOT/i,
        );
        assert.equal(protectedHit, false);

        stubMode = "tampered-nonce";
        protectedHit = false;
        await assert.rejects(
          () => runCli(baseSend(stubUrl, { extra: ["--body-file", bodyFilePath] }), env),
          /nonce mismatch/,
        );
        assert.equal(protectedHit, false);

        stubMode = "wrong-signer-receipt";
        await assert.rejects(
          () => runCli(baseSend(stubUrl, { extra: ["--body-file", bodyFilePath] }), env),
          /kid|KID_MISMATCH|signature/i,
        );

        stubMode = "wrong-claim-receipt";
        await assert.rejects(
          () => runCli(baseSend(stubUrl, { extra: ["--body-file", bodyFilePath] }), env),
          /receipt claims do not match/,
        );
      } finally {
        await new Promise<void>((resolve) => stub.close(() => resolve()));
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
