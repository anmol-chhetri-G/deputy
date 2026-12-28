/**
 * Standalone runner for `@deputy-protocol/demo-station`.
 * Reads static `ca.crl` and `<DEPUTY_BCRL_DIR>/<sheriffKid>.crl.jws` on each
 * request so revocations take effect immediately without restarting the server.
 */

import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { decryptKeystore, parseCertificate } from "@deputy-protocol/core";
import { StationStore } from "@deputy-protocol/station-sdk";
import { createDemoStationApp } from "./app.ts";

const SAFE_KID_RE = /^[A-Za-z0-9_-]{1,128}$/;

function requireEnv(name: string): string {
  const value = process.env[name];
  if (!value) {
    throw new Error(`Missing required environment variable: ${name}`);
  }
  return value;
}

function readOptionalFile(path: string): string | undefined {
  return existsSync(path) ? readFileSync(path, "utf8") : undefined;
}

async function main(): Promise<void> {
  const port = Number.parseInt(process.env.PORT ?? "3000", 10);
  if (!Number.isSafeInteger(port) || port < 1 || port > 65_535) {
    throw new Error(`Invalid PORT: ${process.env.PORT}`);
  }

  const stationAud = requireEnv("DEPUTY_STATION_AUD");
  const rootCertPem = readFileSync(requireEnv("DEPUTY_ROOT_CERT"), "utf8");
  const pinnedRootFingerprint = requireEnv("DEPUTY_ROOT_FINGERPRINT");
  const stationKeyJson = readFileSync(requireEnv("DEPUTY_STATION_KEY"), "utf8");
  const stationKeyPassword = requireEnv("DEPUTY_STATION_KEY_PASSWORD");
  const stationCertPem = readFileSync(requireEnv("DEPUTY_STATION_CERT"), "utf8");
  const caCrlPath = requireEnv("DEPUTY_CA_CRL");
  const bcrlDir = requireEnv("DEPUTY_BCRL_DIR");
  const dbPath = process.env.DEPUTY_DB_PATH ?? "station.db";

  const stationKey = await decryptKeystore(stationKeyJson, stationKeyPassword);
  if (stationKey.role !== "station" || stationKey.purpose !== "sign") {
    throw new Error("Station keystore must have role='station' and purpose='sign'");
  }
  const stationCert = parseCertificate(stationCertPem);

  const store = new StationStore(dbPath);
  const enrolledJson = process.env.DEPUTY_ENROLLED_SHERIFFS_JSON;
  if (enrolledJson) {
    const entries = JSON.parse(enrolledJson) as {
      sheriffKid: string;
      ownerAccountId: string;
      certPath: string;
    }[];
    for (const entry of entries) {
      store.enrollSheriff({
        sheriffKid: entry.sheriffKid,
        ownerAccountId: entry.ownerAccountId,
        certPem: readFileSync(entry.certPath, "utf8"),
      });
    }
  }

  const { app } = createDemoStationApp({
    stationAud,
    stationKid: stationKey.kid,
    stationPrivateKey: stationKey.privateKey,
    stationCertRawDer: new Uint8Array(stationCert.rawData),
    rootCertPem,
    pinnedRootFingerprint,
    store,
    getCaCrlPem: () => readOptionalFile(caCrlPath),
    getBadgeCrlJws: (sheriffKid) => {
      if (!SAFE_KID_RE.test(sheriffKid)) {
        return undefined;
      }
      return readOptionalFile(join(bcrlDir, `${sheriffKid}.crl.jws`));
    },
  });

  app.listen(port, "127.0.0.1", () => {
    console.log(`Deputy demo-station (${stationAud}) listening on http://127.0.0.1:${port}`);
  });
}

void main().catch((err: unknown) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
