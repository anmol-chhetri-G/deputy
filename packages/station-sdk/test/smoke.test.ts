import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { getProtocolVersion } from "../src/index.ts";

describe("toolchain smoke (station-sdk)", () => {
  it("imports @deputy/core via workspace .ts symlink and runs node:sqlite", () => {
    assert.equal(getProtocolVersion(), 1);

    const db = new DatabaseSync(":memory:");
    db.exec("CREATE TABLE t (id INTEGER PRIMARY KEY, n INTEGER NOT NULL);");
    db.prepare("INSERT INTO t (id, n) VALUES (?, ?)").run(1, 42);
    const row = db.prepare("SELECT n FROM t WHERE id = ?").get(1) as { n: number };
    assert.equal(row.n, 42);
    db.close();
  });
});
