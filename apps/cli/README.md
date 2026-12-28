# `@deputy-protocol/cli`

Unified `deputy` CLI covering offline Registry CA management, Badge issuing/sealing/unsealing, Badge CRL revocation, 2-round PoP HTTP requests, hybrid `.seal` file encryption, detached document signing, and hash-chained receipt auditing.

## Install & Run

Requires **Node.js 24+**.

```bash
# Run on demand
npx @deputy-protocol/cli --version

# Or install globally for the `deputy` command
npm install -g @deputy-protocol/cli
deputy --help
```

## Command Groups

- `deputy ca init | issue | revoke | rotate` — offline Registry CA, role-minimal X.509 v3 certs, `ca.crl`, and key rotation
- `deputy badge issue | unseal` — issue and optionally `.seal` scoped Badges (verifies CA CRL & certs)
- `deputy bcrl issue` — publish monotonic full-snapshot Badge CRLs (`--revoke`, `--prev-bcrl`)
- `deputy request send` — execute 2-round PoP requests (`--body` or `--body-file`) and verify Station receipts
- `deputy audit pull` — authenticate as Sheriff and verify hash-chained receipts against pinned head
- `deputy doc sign | verify` — detached document signing and verification
- `deputy file seal | unseal` — hybrid `.seal` file encryption

## Full Documentation

See the [Deputy CLI Quickstart & README](https://github.com/anmol-chhetri-G/deputy#readme).

## License

Apache-2.0 — see [`LICENSE`](./LICENSE).
