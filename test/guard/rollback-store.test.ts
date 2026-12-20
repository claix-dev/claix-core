import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import {
  AmbiguousRollbackId,
  clearRollbacks,
  findRollback,
  formatRollbackTable,
  listRollbacks,
  pruneRollbacks,
  readRollbackSql,
  removeRollback,
  saveRollback,
} from "../../src/guard/rollback/store.ts";
import { stampArtifact } from "../../src/guard/rollback/meta.ts";

test("rollback store saves gzip SQL, lists, shows, prunes and clears", () => {
  const root = mkdtempSync(path.join(tmpdir(), "claix-rb-"));
  try {
    const first = saveRollback({
      root,
      decisionId: "dec-aaaa1111-bbbb-cccc-dddd-eeeeeeeeeeee",
      capturedAt: "2020-01-01T11:30:45.000Z",
      operation: "update",
      table: "public.orders",
      dialect: "postgres",
      artifact: { sql: "UPDATE public.orders SET amount = 1 WHERE id = 2;", scope: "rows", rowCount: 1 },
    });
    const second = saveRollback({
      root,
      decisionId: "dec-bbbb2222-bbbb-cccc-dddd-eeeeeeeeeeee",
      capturedAt: "2020-01-01T11:42:10.000Z",
      operation: "delete",
      table: "public.users",
      dialect: "postgres",
      artifact: { sql: "INSERT INTO public.users(id) VALUES (1);", scope: "rows", rowCount: 3 },
    });
    assert.equal(first.id.length, 8);
    assert.match(first.relativePath, /^2020-01-01\/113045_update_public_orders_/);
    assert.equal(listRollbacks(root).length, 2);
    assert.equal(listRollbacks(root, { table: "users", last: 10 }).length, 1);
    const found = findRollback(root, second.id);
    assert.ok(found);
    assert.equal(readRollbackSql(root, found), "INSERT INTO public.users(id) VALUES (1);");
    assert.match(formatRollbackTable([found]), /DELETE/);
    assert.equal(removeRollback(root, first.id), true);
    assert.equal(listRollbacks(root).length, 1);
    assert.equal(pruneRollbacks(root, { olderThan: "1s" }), 1);
    assert.equal(listRollbacks(root).length, 0);

    saveRollback({
      root,
      decisionId: "dec-cccc3333",
      capturedAt: new Date().toISOString(),
      operation: "insert",
      table: "public.orders",
      dialect: "mysql",
      artifact: { sql: "DELETE FROM orders WHERE id = 9;", scope: "rows", rowCount: 1 },
    });
    assert.equal(clearRollbacks(root), 1);
    assert.equal(listRollbacks(root).length, 0);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("rollback store keys by full decision_id, stamps metadata and writes atomically", () => {
  const root = mkdtempSync(path.join(tmpdir(), "claix-rb-meta-"));
  try {
    const decisionId = "11111111-2222-3333-4444-555555555555";
    const artifact = stampArtifact({
      sql: "-- CLAIX SURGICAL ROLLBACK SCRIPT\n-- Decision ID: x\nBEGIN;\nCOMMIT;\n",
      scope: "rows_only",
      rowCount: 1,
      probes: {
        dialect: "sqlite",
        schema: "main",
        table: "items",
        columns: ["id", "name"],
        pk: ["id"],
        rows: [{ key: ["i:2"], before: ["i:2", "t:62"], after: null }],
      },
    }, {
      statementHash: "abc123",
      expectedRowCount: 1,
      pksHash: "pkhash",
      tenant: "acme",
      actor: "agent-1",
      scope: "rows_only",
    });
    const record = saveRollback({
      root,
      decisionId,
      capturedAt: "2020-01-02T03:04:05.000Z",
      operation: "delete",
      table: "main.items",
      dialect: "sqlite",
      artifact,
      statementHash: "abc123",
      expectedRowCount: 1,
      pksHash: "pkhash",
      tenant: "acme",
      actor: "agent-1",
    });
    assert.equal(record.decisionId, decisionId);
    assert.equal(record.statementHash, "abc123");
    assert.equal(record.expectedRowCount, 1);
    assert.equal(record.pksHash, "pkhash");
    assert.equal(record.tenant, "acme");
    assert.equal(record.actor, "agent-1");
    assert.equal(record.scope, "rows_only");
    assert.equal(record.probes?.rows[0].key[0], "i:2");
    const found = findRollback(root, decisionId.slice(0, 12));
    assert.equal(found?.decisionId, decisionId);
    const sql = readRollbackSql(root, record);
    assert.match(sql, /Statement Hash: abc123/);
    assert.match(sql, /Expected Row Count: 1/);
    assert.match(sql, /PKs Hash: pkhash/);
    assert.match(sql, /Tenant: acme/);
    assert.match(sql, /Actor: agent-1/);
    assert.match(sql, /rows_only/);
    const day = path.join(root, "2020-01-02");
    assert.equal(readdirSync(day).some((name) => name.includes(".tmp.")), false);

    saveRollback({
      root,
      decisionId: "11111111-9999-3333-4444-555555555555",
      capturedAt: "2020-01-02T03:04:06.000Z",
      operation: "delete",
      table: "main.items",
      dialect: "sqlite",
      artifact: { sql: "SELECT 1;", scope: "rows", rowCount: 1 },
    });
    assert.throws(() => findRollback(root, "11111111"), AmbiguousRollbackId);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("rollback store deletes the gzip file when the index insert fails", () => {
  const root = mkdtempSync(path.join(tmpdir(), "claix-rb-orphan-"));
  try {
    mkdirSync(path.join(root, "index.sqlite"));
    assert.throws(() => saveRollback({
      root,
      decisionId: "orphan-decision",
      capturedAt: "2020-01-03T01:02:03.000Z",
      operation: "delete",
      table: "main.items",
      dialect: "sqlite",
      artifact: { sql: "SELECT 1;", scope: "rows", rowCount: 1 },
    }));
    const day = path.join(root, "2020-01-03");
    if (existsSync(day)) {
      assert.deepEqual(readdirSync(day).filter((name) => name.endsWith(".sql.gz")), []);
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
