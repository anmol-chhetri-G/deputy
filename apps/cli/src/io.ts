/**
 * Secure filesystem & password helpers for `@deputy/cli`.
 * Private keystores are written atomically with mode `0600`.
 */

import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";
import {
  bytesToBase64,
  parseCertificate,
  randomBytes,
  bytesToHex,
} from "@deputy/core";

function writeAtomic(filePath: string, content: string | Uint8Array, mode: number): void {
  const dir = dirname(filePath);
  mkdirSync(dir, { recursive: true });
  const tmpPath = join(dir, `.tmp-${bytesToHex(randomBytes(8))}`);
  writeFileSync(tmpPath, content, { mode });
  chmodSync(tmpPath, mode);
  renameSync(tmpPath, filePath);
}

export function writeSecretFileAtomic(filePath: string, content: string): void {
  writeAtomic(filePath, content, 0o600);
}

export function writePublicFileAtomic(
  filePath: string,
  content: string | Uint8Array,
): void {
  writeAtomic(filePath, content, 0o644);
}

export function readOptionalText(filePath: string | undefined): string | undefined {
  if (!filePath || !existsSync(filePath)) {
    return undefined;
  }
  return readFileSync(filePath, "utf8");
}

export function readPassword(opts: {
  readonly password?: string;
  readonly passwordEnv?: string;
}): string {
  if (opts.passwordEnv) {
    const val = process.env[opts.passwordEnv];
    if (!val) {
      throw new Error(`Environment variable '${opts.passwordEnv}' is missing or empty`);
    }
    return val;
  }
  if (opts.password) {
    return opts.password;
  }
  throw new Error("Provide --password-env <VAR> (preferred) or --password <value>");
}

export function certPemToDerB64(pem: string): string {
  const cert = parseCertificate(pem);
  return bytesToBase64(new Uint8Array(cert.rawData));
}
