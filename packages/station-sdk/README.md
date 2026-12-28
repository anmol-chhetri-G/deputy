# `@deputy-protocol/station-sdk`

Fail-closed 3-phase **Express 5** middleware, bounded RAM challenge cache, and `node:sqlite` WAL store for **Deputy** Stations.

## Install

```bash
npm install @deputy-protocol/station-sdk express@^5.1.0
```

Requires **Node.js 24+** (`node:sqlite`). `@deputy-protocol/core` is installed automatically as a dependency.

## Quick Start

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
    return { ok: true, ownerAccountId: ctx.ownerAccountId, body, receiptSeq: ctx.receiptSeq };
  }),
);

app.listen(3000, "127.0.0.1");
```

Pass `{ preCommitVerify: async (ctx) => ... }` as the 3rd argument to `station.protect` for additional cryptographic validation before quota is burned or receipts are written.

## Full Documentation

See the [Deputy repository README](https://github.com/anmol-chhetri-G/deputy#readme) and [`apps/demo-station`](https://github.com/anmol-chhetri-G/deputy/tree/main/apps/demo-station) for complete Payroll, Healthcare Labs, and Legal Document Verification examples.

## License

Apache-2.0 — see [`LICENSE`](./LICENSE).
