import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import {
  clearRollbacks,
  findRollback,
  formatRollbackTable,
  listRollbacks,
  pruneRollbacks,
  readRollbackSql,
  removeRollback,
  saveRollback,
} from "../../src/guard/rollback/store.ts";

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
