import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";
import { findRollback, listRollbacks, readRollbackSql, resolveRollbackRoot } from "../../src/guard/rollback/store.ts";
import { API_KEY, testApp } from "../helpers.ts";

function seed(file: string) {
  const db = new DatabaseSync(file);
  db.exec(`
    create table items (id integer primary key, name text not null, qty integer not null);
    insert into items values (1, 'a', 10), (2, 'b', 20);
  `);
  db.close();
}

function configDir(): string {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-rb-approve-"));
  mkdirSync(path.join(dir, "guards"), { recursive: true });
  writeFileSync(path.join(dir, "guards", "items-update.yaml"), `
operation: update
rollback: true
rules:
  - id: rename
    title: Updates that rename an item need a person
    applies_to: items
    effect: allow
    allow_when: { op: lit, type: boolean, value: true }
    deny_message: Updates are permitted.
    needs_approval_when:
      op: eq
      left: { op: col, row: new, column: name }
      right: { op: lit, type: text, value: cancelled }
    needs_approval_message: A person must approve renaming an item to cancelled.
`);
  return dir;
}

test("needs_approval redeem captures rollback on the fresh preflight", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-rb-approve-db-"));
  const file = path.join(dir, "app.sqlite");
  seed(file);
  const { call, approve, dataDir } = testApp({
    CLAIX_DB_ENGINE: "sqlite",
    CLAIX_DB_PATH: file,
  }, configDir());

  const sql = "update items set name = 'cancelled' where id = 2";
  const pending = await call("POST", "/check-sql", { sql });
  assert.equal(pending.body.code, "needs_approval", pending.body.reason);
  assert.equal(pending.body.allowed, false);
  assert.equal(pending.body.rollback, undefined);

  const db = new DatabaseSync(file);
  db.exec("update items set qty = 99 where id = 2");
  db.close();

  await approve(pending.body.decision_id);
  const redeemed = await call("POST", "/check-sql", { sql, decision_id: pending.body.decision_id });
  assert.equal(redeemed.status, 200, JSON.stringify(redeemed.body));
  assert.equal(redeemed.body.allowed, true, redeemed.body.reason);
  assert.equal(redeemed.body.code, "allowed");
  assert.equal(redeemed.body.rollback?.status, "ready");
  assert.equal(redeemed.body.rollback?.stored, true);

  const root = resolveRollbackRoot(dataDir, ".claix/rollbacks");
  const records = listRollbacks(root);
  assert.equal(records.length, 1);
  const record = findRollback(root, redeemed.body.decision_id);
  assert.ok(record);
  assert.equal(record!.decisionId, redeemed.body.decision_id);
  assert.ok(record!.probes);
  assert.equal(record!.probes!.rows.length, 1);
  const before = record!.probes!.rows[0].before;
  assert.ok(before);
  assert.equal(before![2], "i:99");
  const artifact = await readRollbackSql(root, record!);
  assert.match(artifact, new RegExp(`Decision ID: ${redeemed.body.decision_id}`));
  assert.match(artifact, /Statement Hash:/);
  // Inverse UPDATE restores only the SET column. The fresh qty stays in probes.
  assert.match(artifact, /UPDATE OR ABORT "items" SET "name"/);
  assert.doesNotMatch(artifact, /SET "name" = .*, "qty"/);
  assert.equal(API_KEY.length > 0, true);
});
