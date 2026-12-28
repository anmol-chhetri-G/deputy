# `@deputy-protocol/core`

Pure WebCrypto core library for the **Deputy** protocol — scoped, expiring, revocable cryptographic delegation with live proof of possession.

## Install

```bash
npm install @deputy-protocol/core
```

Requires **Node.js 24+** (or a WebCrypto-compatible runtime). `@peculiar/x509` and `reflect-metadata` are used strictly for RFC 5280 X.509/CRL encoding.

## What's Included

- **WebCrypto primitives (`crypto.ts`, `types.ts`):** ECDSA/ECDH P-256, HKDF-SHA256, AES-256-GCM, RFC 7638 JWK thumbprints, strict base64/base64url/UTF-8 helpers.
- **Strict JWS ES256 (`jws.ts`):** Compact JWS signer/verifier with `alg: "ES256"`, required `typ` domain separation, and duplicate-key/header-injection rejection.
- **Encrypted keystore (`keystore.ts`):** `.key.json` (PBKDF2-HMAC-SHA256 600k iterations + AES-256-GCM with metadata in AAD).
- **Offline Registry CA & PKI (`pki.ts`):** Role-minimal X.509 v3 certificates, monotonic `ca.crl` (`cRLNumber`), and key rotation.
- **Hybrid sealing (`seal.ts`):** Ephemeral ECDH P-256 + HKDF-SHA256 + AES-256-GCM `.seal` envelopes for Badges and arbitrary files.
- **Badges & Badge CRL (`badge.ts`, `bcrl.ts`):** Scoped capabilities bound to a Deputy signing key, single `aud`, validity window, `max_uses`, and monotonic revocation lists.
- **2-round PoP sessions (`session.ts`):** Signed ephemeral challenges, request-bound transcripts, and directional `(K_req, K_res)` session encryption.
- **Audit receipts & detached docs (`receipts.ts`, `docs.ts`):** Hash-chained `UseReceipt` verification and detached document signing.

## Full Documentation

See the [Deputy repository README](https://github.com/anmol-chhetri-G/deputy#readme) for architecture diagrams, protocol flow, and security boundaries.

## License

Apache-2.0 — see [`LICENSE`](./LICENSE).
