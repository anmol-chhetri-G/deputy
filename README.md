# Deputy

**Scoped, expiring, revocable cryptographic delegation with live proof of possession.**

Deputy replaces password sharing and bearer-cookie handoffs with cryptographically signed **Badges**—narrow capabilities bound to a delegate's key, restricted to specific actions and a single target server, and verified fail-closed on every request.

> **Status:** Tier 1 (Core Protocol) and Tier 2 (Station SDK, Reference Station, & CLI) complete; Tier 3 extensions planned. Components marked **(Planned)** are deferred.

---

## The Problem

You hand a contractor your session cookie to submit Friday's payroll. It ends up in a Slack thread or CI log. Now anyone who copies it holds full access to your account, can run any action indefinitely, and every request looks like you made it.

| Property | Shared Password / Cookie / Bearer Token | Deputy Badge |
| :--- | :--- | :--- |
| **Authority** | Full account (ambient) | Exact `actions` only |
| **If leaked or intercepted** | Anyone holding it can use it | Sealed to the Deputy; unusable without its private signing key |
| **Target server** | Often reusable across endpoints | Bound to one `aud` (Station) |
| **Lifetime & quota** | Until manually changed | Hard `nbf`/`exp` window + atomic `max_uses` |
| **Revocation** | Rotate credentials & disrupt everyone else | Recall one Badge via signed CRL |
| **Audit trail** | "Your account did it" | Hash-chained, Station-signed receipt per use |

### The Deputy Model

Deputy replaces ambient authority with **capability-based delegation** modeled around five explicit roles:

| Role | Responsibility |
| :--- | :--- |
| **Registry CA** | Offline trust anchor. Issues role-minimal X.509 v3 identity certificates and publishes `ca.crl` to revoke compromised identities. |
| **Sheriff** | Resource owner. Mints scoped Badges, publishes signed Badge revocation lists (`sheriff-badges.crl.jws`), and audits Station-signed usage receipts. |
| **Deputy** | Delegate. Unseals Badges, proves live possession of its private signing key on every request, and signs scoped documents. |
| **Station** | Relying party (Policy Enforcement Point). Verifies every request fail-closed in memory before touching state, enforces quotas atomically, and signs a hash-chained receipt for every executed action. |
| **Badge** | A signed capability specifying exact `actions`, a single `aud` (Station), validity window (`nbf`/`exp`), `max_uses`, and the Deputy's bound signing key. |

> *The Sheriff issues a Badge and seals it for the Deputy. The Deputy presents it at the Station with live proof of possession. The Sheriff can recall it at any time.*

---

## Architecture

Solid components represent the active build target (**Tier 1 & Tier 2**). Dashed components are **(Planned)** clients and alternate Stations that reuse the exact same core protocol without changes.

```mermaid
flowchart TB
  CA["Registry CA<br/>Offline X.509 Root + ca.crl"]

  subgraph Core ["Active Protocol and Reference Build"]
    S["Sheriff CLI<br/>Badges · Badge CRL · Audits"]
    D["Deputy CLI<br/>Unseals · Signs PoP and Docs"]
    ST["Station<br/>@deputy-protocol/station-sdk + Demo App<br/>60s RAM Map · node:sqlite WAL"]
  end

  subgraph PlannedClients ["Planned Clients - Deputy Role"]
    EXT["Browser Extension"]
    SIDE["AI Agent Sidecar"]
  end

  subgraph PlannedStations ["Planned Alternate Stations - Station Role"]
    GW["OAuth API Gateway<br/>wraps upstream APIs"]
    MCP["MCP Proxy<br/>gates tool calls"]
  end

  CA -- "1 sign cert" --> S
  CA -- "sign + enc certs" --> D
  CA -- "sign cert + root pin + static ca.crl" --> ST

  S -- "Sealed Badge (.seal, OOB)" --> D
  D -- "Badge + PoP + Enc(K_req)" --> ST
  ST -- "Challenge + S_eph_pub, 200 Enc(K_res), 401/403" --> D
  S -- "static sheriff-badges.crl.jws" --> ST
  ST -- "Receipts (auth pull)" --> S

  EXT -. "same PoP protocol" .-> ST
  SIDE -. "same PoP protocol" .-> ST
  D -. "same PoP protocol" .-> GW
  D -. "same PoP protocol" .-> MCP

  style EXT stroke-dasharray:6 4
  style SIDE stroke-dasharray:6 4
  style GW stroke-dasharray:6 4
  style MCP stroke-dasharray:6 4
```

### Trust Model & Boundaries

- **Single Enforcement Boundary:** Cryptography proves *who* authorized *what*, but only the server holding the protected resource (the **Station**) can enforce it.
- **Role-Minimal X.509 Profile:** Sheriffs and Stations hold **1 signing keypair and certificate** (ECDSA P-256, `digitalSignature`). Only Deputies hold **2 separate keypairs and certificates**: ECDSA P-256 for signing and ECDH P-256 (`keyAgreement`) for unsealing Badges. Keys are never reused across purposes.
- **Explicit Tenant Binding:** A CA certificate proves identity, not account ownership. Each Station maps enrolled `sheriff_kid -> owner_account_id` in SQLite so one certified user can never delegate access to another user's resources.
- **Dual-Layer Revocation:** `ca.crl` (X.509 RFC 5280, monotonic `cRLNumber`) revokes compromised identities globally; `sheriff-badges.crl.jws` (Sheriff-signed JWS, monotonic `version`) revokes individual Badges.
- **No Hosted Relay:** Sealed Badges (`.seal` JSON) travel over any out-of-band channel because they are encrypted to the Deputy's key. CRLs are static signed files served over HTTP or read from disk.

---

## Protocol Flow

```mermaid
sequenceDiagram
  autonumber
  actor S as Sheriff
  actor D as Deputy
  participant ST as Station

  S->>D: Sealed Badge (.seal, out of band)
  D->>ST: Request challenge
  ST-->>D: Signed challenge + S_eph_pub (60s RAM Map)
  Note over D: Verify Station cert & challenge<br/>Derive K_req, K_res · Sign PoP transcript
  D->>ST: Badge + PoP + Enc(K_req, body)
  Note over ST: Phase 1–2 (RAM): verify certs, static CRLs,<br/>scope, ±30s skew, PoP, decrypt & drop nonce
  alt Verification or decryption fails
    ST-->>D: 401/403 (0 uses counted, 0 DB writes)
  else All checks pass
    Note over ST: Phase 3 (SQLite WAL): increment use_count,<br/>persist CRL watermarks, append UseReceipt
    ST-->>D: 200 Enc(K_res, response)
  end
  S->>ST: Audit (audit-challenge auth pull)
  ST-->>S: Hash-chained UseReceipts
  Note over S,ST: Revocation uses static signed files<br/>(ca.crl · sheriff-badges.crl.jws)
```

1. **Setup & Enrollment:** Each actor generates its role-minimal keypair(s) locally and encrypts private keys at rest in a password-protected `.key.json` keystore. The offline Registry CA issues X.509 v3 certificates, and the Station pins the CA root fingerprint and enrolls `sheriff_kid -> owner_account_id`.
2. **Issue & Seal (Sheriff → Deputy):** The Sheriff signs a Badge (`JWS ES256`, `typ: deputy-badge+jws`) and seals it to the Deputy's ECDH public key using ephemeral ECDH + HKDF-SHA256 + AES-256-GCM with envelope metadata bound in AAD.
3. **Challenge & Present (Deputy → Station):**
   - The Station issues a signed, single-use challenge (`typ: deputy-challenge+jws`) and an ephemeral ECDH public key (`S_eph_pub`), holding `nonce -> non-extractable S_eph_priv` in a **bounded in-memory RAM Map (`60s` TTL, zero disk writes)**.
   - The Deputy verifies the Station's certificate and challenge signature, generates its own ephemeral key (`D_eph_pub`), derives directional session keys (`K_req`, `K_res`), encrypts the request body as `Enc(K_req)`, and signs a **request-bound PoP transcript** (`typ: deputy-transcript+jws`) covering the challenge nonce, both ephemeral keys, pinned Station identity, HTTP method, path, and `SHA-256` of the plaintext body.
4. **Verify, Decrypt, Commit (Station — Fail-Closed in 3 Phases):** Any failure in Phase 1 or Phase 2 returns `HTTP 401/403` immediately with **zero quota burned** and **zero database writes**:
   - **Phase 1 (RAM-only):** Confirm challenge exists in RAM and is unexpired; verify X.509 chains terminate at the pinned CA root and are absent from static `ca.crl`; resolve `owner_account_id`; verify Badge JWS, static `sheriff-badges.crl.jws`, exact `action`, single `aud`, validity window (`±30s` skew), and Deputy PoP signature.
   - **Phase 2 (RAM-only):** Derive `(K_req, K_res)`, decrypt the request body with `transcriptJws` as AAD, assert `SHA-256(plaintext) === body_sha256`, and immediately delete the challenge from RAM.
   - **Phase 3 (Atomic `node:sqlite` WAL `BEGIN IMMEDIATE`):** Assert `use_count < max_uses` and increment atomically, persist CA and Badge CRL monotonic high-water marks, and append a Station-signed, hash-chained `UseReceipt`.
5. **Execute & Reply:** The Station runs the handler scoped strictly to `owner_account_id` and encrypts the response body as `Enc(K_res)`.
6. **Audit, Recall & Rotate:**
   - **Audit:** The Sheriff authenticates via a dedicated audit challenge (`typ: deputy-audit-challenge+jws`) to pull receipts, verify Station signatures and `prev_hash` links, and compare against its locally pinned head hash to detect log truncation.
   - **Recall:** The Sheriff publishes a fresh full-snapshot `sheriff-badges.crl.jws` with a strictly higher `version` and short `expires_at`.
   - **Rotate:** Actors generate fresh keypairs, obtain replacement X.509 certificates from the CA, and revoke the superseded certificate serial in `ca.crl`.

---

## Cryptographic Design

All cryptographic primitives use the native **Web Crypto API** (`globalThis.crypto.subtle`) on **Node.js 24+ (tested on Node 26 Active LTS)**. No cipher or signature algorithm is implemented by hand; `@peculiar/x509` is used strictly for RFC 5280 X.509/CRL encoding.

| Purpose | Mechanism | Rationale |
| :--- | :--- | :--- |
| **Digital Signatures** | ECDSA P-256 + SHA-256 (FIPS 186-5) | Compact keys and signatures; native in WebCrypto. |
| **Token & Message Format** | Compact JWS ES256 (RFC 7515) with strict `alg` & `typ` allowlists | WebCrypto outputs IEEE P1363 signatures matching JWS ES256 directly; avoids hand-rolled JSON canonicalization. |
| **Hybrid Sealing & Files** | Ephemeral ECDH P-256 + HKDF-SHA256 + AES-256-GCM + AAD | Fast authenticated confidentiality for Badges and arbitrary files without asymmetric size/speed limits. |
| **Session Confidentiality** | Per-session ephemeral ECDH + HKDF → directional `K_req` / `K_res` | Forward secrecy for both request bodies and sensitive responses while preventing cross-direction reflection. |
| **Certificates & CA CRL** | X.509 v3 & RFC 5280 CRL via `@peculiar/x509` | Standard certificates and revocation lists inspectable with `openssl`. |
| **Key Storage at Rest** | Encrypted `.key.json` (PBKDF2-HMAC-SHA256, 600k iterations → AES-256-GCM over raw PKCS#8 bytes, metadata in AAD) | Private keys never touch disk in plaintext; avoids legacy ASN.1 container complexity while keeping strong password-derived AEAD protection. |
| **State & Replay Guard** | Bounded RAM `Map` (`60s` TTL) + built-in `node:sqlite` (`DatabaseSync`, WAL mode) | Zero native C++ compilation step, RAM-only ephemeral keys, and atomic quota commits. |

**Domain Separation:** Every JWS enforces a strict `typ` header (`deputy-badge+jws`, `deputy-bcrl+jws`, `deputy-challenge+jws`, `deputy-audit-challenge+jws`, `deputy-transcript+jws`, `deputy-receipt+jws`, `deputy-doc+jws`), and HKDF `info` strings carry explicit context labels (`DEPUTY:v1:SEAL`, `DEPUTY:v1:REQ`, `DEPUTY:v1:RES`).

---

## Implementation Plan & Roadmap

The repository is structured as a `pnpm` monorepo targeting **Node.js 24+ / 26**. Packages compile to `dist/*.js` + `dist/*.d.ts` via `pnpm build` (run automatically by `pnpm test:all` and CI) so consumers can install `@deputy-protocol/core`, `@deputy-protocol/station-sdk`, and `@deputy-protocol/cli` directly.

### Tier 1: Core Protocol Library (`packages/core`)
- [x] Monorepo scaffold, strict `tsconfig.json` (`erasableSyntaxOnly`), smoke tests, and GitHub Actions CI
- [x] Core types and native WebCrypto primitives (`crypto.ts`, `types.ts`)
- [x] Strict JWS ES256 signer/verifier with `typ` domain separation (`jws.ts`)
- [x] Encrypted `.key.json` keystore (`keystore.ts`)
- [x] Offline Registry CA, role-minimal X.509 certificates, `ca.crl`, and key rotation (`pki.ts`)
- [x] Badges, hybrid `.seal` / file encryption, 2-round PoP sessions, Badge CRL, Use Log, and detached document signing
- [x] Dedicated security test suite covering artifact tampering, impersonation, revocation, replay, MITM, and quota-burn DoS

### Tier 2: Reference Station & CLI (`packages/station-sdk`, `apps/*`)
- [x] `@deputy-protocol/station-sdk`: 3-phase fail-closed Express middleware, bounded RAM challenge map, `node:sqlite` WAL store
- [x] `apps/demo-station`: Reference endpoints (Payroll, Healthcare Labs, Legal Document Verification)
- [x] `apps/cli`: Unified `deputy` CLI for CA, Sheriff, Deputy, key rotation, document signing, and receipt auditing

### Tier 3: Planned Extensions (Deferred)
- [ ] Browser Extension (Manifest V3) approval UI and non-extractable IndexedDB key vault
- [ ] Local Signing Sidecar & MCP Proxy for bounded AI agent tool execution
- [ ] OAuth API Gateway wrapping third-party APIs behind a Deputy Station

---

## Repository Layout

```text
deputy/
├── packages/
│   ├── core/            # Pure WebCrypto protocol library (@deputy-protocol/core)
│   └── station-sdk/     # Fail-closed Express verifier & node:sqlite store (@deputy-protocol/station-sdk)
├── apps/
│   ├── cli/             # `deputy` CLI for CA, Sheriff, and Deputy workflows
│   └── demo-station/    # Reference Station server demonstrating real-world use cases
├── tests/
│   ├── security/        # Automated attack and artifact-tampering verification suite
│   └── integration/     # End-to-end multi-user protocol scenarios
├── docs/                # Architecture diagrams and design documentation
└── .github/workflows/   # CI (Node 24/26 build, test, pack) & tag-triggered Release workflow
```

---

### Using `@deputy-protocol/station-sdk` (`v0.1.0`) in Your Express 5 App

Install from npm alongside `express` (`@deputy-protocol/core` is pulled in automatically):

```bash
npm install @deputy-protocol/station-sdk express@^5.1.0
# Optional CLI:
npm install -g @deputy-protocol/cli   # or run on demand with: npx @deputy-protocol/cli
```

*(Offline / pinned tarballs with `SHA256SUMS.txt` are also available on [GitHub Releases](https://github.com/anmol-chhetri-G/deputy/releases).)*

Mount `station.router` under `/deputy`, enroll each Sheriff's `sheriff_kid -> owner_account_id` mapping, and wrap protected routes with `station.protect("<action>", handler)`. See [`apps/demo-station/src/server.ts`](apps/demo-station/src/server.ts) and [`apps/demo-station/src/app.ts`](apps/demo-station/src/app.ts) for a complete runnable example.

```ts
import express from "express";
import { readFileSync } from "node:fs";
import { decryptKeystore, parseCertificate, utf8Decode } from "@deputy-protocol/core";
import { StationStore, createStation } from "@deputy-protocol/station-sdk";

const stationKey = await decryptKeystore(
  readFileSync("./station-sign.key.json", "utf8"),
  process.env.DEPUTY_STATION_KEY_PASSWORD!,
);
const stationCert = parseCertificate(readFileSync("./station-sign.pem", "utf8"));

const store = new StationStore("./station.db");
store.enrollSheriff({
  sheriffKid: "<sheriff-sign-kid>",
  ownerAccountId: "acct-alice",
  certPem: readFileSync("./sheriff-sign.pem", "utf8"),
});

const station = createStation({
  stationAud: "my-api",
  stationKid: stationKey.kid,
  stationPrivateKey: stationKey.privateKey,
  stationCertRawDer: new Uint8Array(stationCert.rawData),
  rootCertPem: readFileSync("./ca.pem", "utf8"),
  pinnedRootFingerprint: "<ca-sha256-hex-fingerprint>",
  store,
  getCaCrlPem: () => readFileSync("./ca.crl", "utf8"),
  getBadgeCrlJws: (sheriffKid) => readFileSync(`./bcrl/${sheriffKid}.crl.jws`, "utf8"),
});

const app = express();
app.use("/deputy", station.router);

app.post(
  "/orders/create",
  station.protect("orders:create", (ctx) => {
    const body = JSON.parse(utf8Decode(ctx.plaintext));
    // ctx.ownerAccountId comes from SQLite, never from the request body
    return {
      ok: true,
      ownerAccountId: ctx.ownerAccountId,
      body,
      useCount: ctx.useCount,
      receiptSeq: ctx.receiptSeq,
    };
  }),
);

app.listen(3000, "127.0.0.1");
```

*(For extra crypto validation before quota is burned or a receipt is written — e.g., detached document verification — pass `{ preCommitVerify: async (ctx) => ... }` as the 3rd argument to `station.protect`.)*

### CLI Quickstart (`deputy`)

After running `pnpm build` in this repo (or install globally via `npm install -g @deputy-protocol/cli` for `deputy`, or run `npx @deputy-protocol/cli`):

```bash
# 1. Initialize offline Registry CA and issue identities
node apps/cli/dist/index.js ca init --cn "Demo Root CA" --out ./pki/ca --password-env CA_PW
node apps/cli/dist/index.js ca issue --ca-key ./pki/ca/ca.key.json --ca-cert ./pki/ca/ca.pem \
  --ca-password-env CA_PW --cn "demo.station.local" --role station --out ./pki/station --password-env STATION_PW
node apps/cli/dist/index.js ca issue --ca-key ./pki/ca/ca.key.json --ca-cert ./pki/ca/ca.pem \
  --ca-password-env CA_PW --cn "Alice Sheriff" --role sheriff --out ./pki/sheriff --password-env SHERIFF_PW
node apps/cli/dist/index.js ca issue --ca-key ./pki/ca/ca.key.json --ca-cert ./pki/ca/ca.pem \
  --ca-password-env CA_PW --cn "Bot Deputy" --role deputy --out ./pki/deputy --password-env DEPUTY_PW

# 2. Publish initial empty Badge CRL (version 1) for the Sheriff
node apps/cli/dist/index.js bcrl issue --key ./pki/sheriff/sheriff-sign.key.json \
  --cert ./pki/sheriff/sheriff-sign.pem --password-env SHERIFF_PW \
  --crl-version 1 --out "./pki/bcrl/${SHERIFF_KID}.crl.jws"

# 3. Issue + seal a scoped Badge, then unseal as the Deputy
node apps/cli/dist/index.js badge issue --key ./pki/sheriff/sheriff-sign.key.json \
  --cert ./pki/sheriff/sheriff-sign.pem --password-env SHERIFF_PW \
  --deputy-cert ./pki/deputy/deputy-sign.pem \
  --root-cert ./pki/ca/ca.pem --root-pin "$ROOT_PIN" --ca-crl ./pki/ca/ca.crl \
  --aud demo-station --action payroll:submit --max-uses 2 --ttl-seconds 3600 \
  --out ./badge.jws --seal-to ./pki/deputy/deputy-enc.pem --seal-out ./badge.seal

node apps/cli/dist/index.js badge unseal --enc-key ./pki/deputy/deputy-enc.key.json \
  --enc-cert ./pki/deputy/deputy-enc.pem --password-env DEPUTY_PW \
  --in ./badge.seal --out ./badge-unsealed.jws --sender-kid "$SHERIFF_KID"

# 4. Execute a PoP request (verifies Station cert, challenge, and signed receipt)
node apps/cli/dist/index.js request send --url http://127.0.0.1:3000 --path /payroll/submit \
  --badge ./badge-unsealed.jws --deputy-key ./pki/deputy/deputy-sign.key.json \
  --deputy-cert ./pki/deputy/deputy-sign.pem --password-env DEPUTY_PW \
  --root-cert ./pki/ca/ca.pem --root-pin "$ROOT_PIN" --ca-crl ./pki/ca/ca.crl \
  --aud demo-station --body '{"employeeId":"emp-42","amount":1250,"period":"2026-12"}'

# 5. Pull and verify the hash-chained receipt log
node apps/cli/dist/index.js audit pull --url http://127.0.0.1:3000 \
  --key ./pki/sheriff/sheriff-sign.key.json --cert ./pki/sheriff/sheriff-sign.pem \
  --password-env SHERIFF_PW --root-cert ./pki/ca/ca.pem --root-pin "$ROOT_PIN" --ca-crl ./pki/ca/ca.crl
```

*(Other available commands: `ca revoke`, `ca rotate`, `bcrl issue --revoke`, `doc sign`, `doc verify`, `file seal`, `file unseal`, and `--body-file` on `request send`.)*

---

## Development Setup

### Prerequisites
- **Node.js 24+** (developed and tested on **Node 26 Active LTS**)
- **pnpm**

### Commands
```bash
git clone https://github.com/anmol-chhetri-G/deputy.git
cd deputy
pnpm install
pnpm build            # compile core, station-sdk, and cli to dist/
pnpm typecheck        # strict tsc --noEmit (includes type-safety.test-d.ts)
pnpm test             # package unit tests (core + station-sdk)
pnpm test:apps        # demo-station and CLI end-to-end tests
pnpm test:security    # GoogleTest-style negative fail-case suite
pnpm test:integration # full Tier 1 protocol lifecycle test
pnpm test:all         # build + typecheck + all test suites
```

---

## Security Boundaries & Known Limitations

- **Server-side enforcement:** Deputy cannot safely wrap unmodified third-party cookie websites from the browser alone; enforcement requires either a native Station or an intermediate API Gateway.
- **Endpoint signing oracle:** Malware running as the user while a keystore is unlocked can request signatures; short Badge lifetimes and narrow scopes limit blast radius.
- **Revocation latency:** Offline verification trades off against instant revocation; short CRL lifetimes narrow the window.
- **Clock synchronization:** Sheriff, Deputy, and Station require roughly synchronized clocks (`±30s` Badge skew tolerance).
- **No key escrow:** Losing a `.key.json` file or its password requires rotating and re-issuing the identity by design.

---

## Standards & License

Built on **RFC 5280** (X.509/CRL), **RFC 7515** (JWS), **RFC 5869** (HKDF), **RFC 7638** (JWK Thumbprints), **RFC 9180** (HPKE design reference), **RFC 9449** (DPoP), **NIST FIPS 186-5**, **SP 800-38D**, **SP 800-56A**, and the **W3C Web Cryptography API**.

Licensed under the **Apache License 2.0**. See [`LICENSE`](LICENSE) for details.
