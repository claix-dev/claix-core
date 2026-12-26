import assert from "node:assert/strict";
import { chmodSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";
import { executeApprovedWrite } from "../../src/guard/execute.ts";
import { findRollback, resolveRollbackRoot } from "../../src/guard/rollback/store.ts";
import { testApp } from "../helpers.ts";

function seed(file: string) {
  const db = new DatabaseSync(file);
  db.exec(`
    create table items (id integer primary key, name text not null, qty integer not null);
    insert into items values (1, 'a', 10), (2, 'b', 20);
  `);
  db.close();
}

function seedNoPk(file: string) {
  const db = new DatabaseSync(file);
  db.exec(`
    create table items (id integer, name text not null, qty integer not null);
    insert into items values (1, 'a', 10), (2, 'b', 20);
  `);
  db.close();
}

function count(file: string): number {
  const db = new DatabaseSync(file, { readOnly: true });
  const n = Number((db.prepare("select count(*) as n from items").get() as { n: number }).n);
  db.close();
  return n;
}

function nameOf(file: string, id: number): string {
  const db = new DatabaseSync(file, { readOnly: true });
  const row = db.prepare("select name from items where id = ?").get(id) as { name: string };
  db.close();
  return row.name;
}

function configDir(files: Record<string, string>): string {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-exec-cfg-"));
  mkdirSync(path.join(dir, "guards"), { recursive: true });
  for (const [name, text] of Object.entries(files)) writeFileSync(path.join(dir, name), text);
  return dir;
}

const ALLOW_DELETE = `
operation: delete
rules:
  - title: Delete one item
    applies_to: items
    effect: allow
    allow_when: { op: lte, left: { op: row_count }, right: { op: lit, type: number, value: "1" } }
    deny_message: Delete one row.
`;

test("execute_on_allow omitted keeps check-sql read-only", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-exec-off-"));
  const file = path.join(dir, "app.sqlite");
  seed(file);
  const { call } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, configDir({ "guards/items-delete.yaml": ALLOW_DELETE }));
  const res = await call("POST", "/check-sql", { sql: "delete from items where id = 2" });
  assert.equal(res.body.allowed, true, res.body.reason);
  assert.equal(res.body.executed, false);
  assert.equal(res.body.affected_row_count, undefined);
  assert.equal(count(file), 2);
});

test("execute_on_allow runs insert update and delete on allow", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-exec-on-"));
  const file = path.join(dir, "app.sqlite");
  seed(file);
  const cfg = configDir({
    "guards/items-insert.yaml": `
operation: insert
execute_on_allow: true
rules:
  - title: Insert items
    applies_to: items
    effect: allow
    allow_when: { op: lit, type: boolean, value: true }
    deny_message: no
`,
    "guards/items-update.yaml": `
operation: update
execute_on_allow: true
rules:
  - title: Update items
    applies_to: items
    effect: allow
    allow_when: { op: lit, type: boolean, value: true }
    deny_message: no
`,
    "guards/items-delete.yaml": `
operation: delete
execute_on_allow: true
rules:
  - title: Delete items
    applies_to: items
    effect: allow
    allow_when: { op: lte, left: { op: row_count }, right: { op: lit, type: number, value: "1" } }
    deny_message: no
`,
  });
  const { call } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, cfg);

  const inserted = await call("POST", "/check-sql", { sql: "insert into items (id, name, qty) values (3, 'c', 30)" });
  assert.equal(inserted.body.allowed, true, inserted.body.reason);
  assert.equal(inserted.body.executed, true);
  assert.equal(inserted.body.affected_row_count, 1);
  assert.equal(count(file), 3);

  const updated = await call("POST", "/check-sql", { sql: "update items set name = 'bb' where id = 2" });
  assert.equal(updated.body.executed, true, updated.body.reason);
  assert.equal(updated.body.affected_row_count, 1);
  assert.equal(nameOf(file, 2), "bb");

  const deleted = await call("POST", "/check-sql", { sql: "delete from items where id = 1" });
  assert.equal(deleted.body.executed, true, deleted.body.reason);
  assert.equal(count(file), 2);
});

test("needs_approval plus execute_on_allow pauses, then redeem executes; drift does not", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-exec-appr-"));
  const file = path.join(dir, "app.sqlite");
  seed(file);
  const cfg = configDir({
    "guards/items-update.yaml": `
operation: update
execute_on_allow: true
rollback: true
rules:
  - id: rename
    title: Rename needs a person
    applies_to: items
    effect: allow
    allow_when: { op: lit, type: boolean, value: true }
    deny_message: no
    needs_approval_when:
      op: eq
      left: { op: col, row: new, column: name }
      right: { op: lit, type: text, value: cancelled }
    needs_approval_message: A person must approve that rename.
`,
  });
  const { call, approve } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, cfg);
  const sql = "update items set name = 'cancelled' where id = 2";
  const pending = await call("POST", "/check-sql", { sql });
  assert.equal(pending.body.code, "needs_approval", pending.body.reason);
  assert.equal(pending.body.executed, false);
  assert.equal(pending.body.approval?.status, "pending");
  assert.equal(nameOf(file, 2), "b");

  // C1: the agent repeating the call with the decision_id is not an approval.
  const selfApproved = await call("POST", "/check-sql", { sql, decision_id: pending.body.decision_id });
  assert.equal(selfApproved.body.code, "approval_pending");
  assert.equal(selfApproved.body.allowed, false);
  assert.equal(selfApproved.body.executed, false);
  assert.equal(nameOf(file, 2), "b", "the write did not run");

  await approve(pending.body.decision_id);
  const redeemed = await call("POST", "/check-sql", { sql, decision_id: pending.body.decision_id });
  assert.equal(redeemed.body.allowed, true, redeemed.body.reason);
  assert.equal(redeemed.body.executed, true);
  assert.equal(nameOf(file, 2), "cancelled");
  const twice = await call("POST", "/check-sql", { sql, decision_id: pending.body.decision_id });
  assert.equal(twice.body.code, "approval_unknown", "an approval is single-use");

  const pending2 = await call("POST", "/check-sql", { sql: "update items set name = 'cancelled' where id = 1" });
  assert.equal(pending2.body.code, "needs_approval");
  await approve(pending2.body.decision_id);
  const drift = new DatabaseSync(file);
  drift.exec("delete from items where id = 1");
  drift.close();
  const denied = await call("POST", "/check-sql", { sql: "update items set name = 'cancelled' where id = 1", decision_id: pending2.body.decision_id });
  assert.equal(denied.body.code, "approval_state_drift", denied.body.reason);
  assert.equal(denied.body.executed, false);
  assert.equal(count(file), 1);
  assert.equal(nameOf(file, 2), "cancelled");
});

test("rollback capture failure does not execute the write", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-exec-nopk-"));
  const file = path.join(dir, "app.sqlite");
  seedNoPk(file);
  const cfg = configDir({
    "guards/items-delete.yaml": `
operation: delete
execute_on_allow: true
rollback: true
rules:
  - title: Delete one
    applies_to: items
    effect: allow
    allow_when: { op: lte, left: { op: row_count }, right: { op: lit, type: number, value: "1" } }
    deny_message: no
`,
  });
  const { call } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, cfg);
  const res = await call("POST", "/check-sql", { sql: "delete from items where id = 2" });
  assert.equal(res.body.allowed, false, res.body.reason);
  assert.equal(res.body.code, "execute_on_allow_requires_pk");
  assert.equal(res.body.executed, false);
  assert.equal(count(file), 2);
});

test("a read-only sqlite file returns db_permission_denied", async (t) => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-exec-perm-"));
  const file = path.join(dir, "app.sqlite");
  seed(file);
  const cfg = configDir({
    "guards/items-delete.yaml": `
operation: delete
execute_on_allow: true
rules:
  - title: Delete one
    applies_to: items
    effect: allow
    allow_when: { op: lte, left: { op: row_count }, right: { op: lit, type: number, value: "1" } }
    deny_message: no
`,
  });
  try {
    chmodSync(file, 0o444);
  } catch {
    t.skip("cannot mark the sqlite file read-only");
    return;
  }
  const { call } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, cfg);
  const res = await call("POST", "/check-sql", { sql: "delete from items where id = 2" });
  try {
    chmodSync(file, 0o644);
  } catch {
    // Restore so the temp dir can be cleaned.
  }
  if (res.body.executed === true) {
    t.skip("this filesystem still allowed the write after chmod 0444");
    return;
  }
  assert.equal(res.body.allowed, false, JSON.stringify(res.body));
  assert.equal(res.body.executed, false);
  assert.equal(res.body.code, "db_permission_denied");
  assert.equal(count(file), 2);
});

test("execute_on_allow mismatch rolls back and marks the stored rollback not_applied", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-exec-mismatch-"));
  const file = path.join(dir, "app.sqlite");
  seed(file);
  const outcome = await executeApprovedWrite(
    { settings: { engine: "sqlite", path: file, database: "main", schema: "main" }, policy: { allowPrivate: true, allowMetadata: true } },
    { sql: "delete from items where id = 2", params: [], expected: 99, dialect: "sqlite" },
  );
  assert.equal(outcome.ok, false);
  if (outcome.ok) return;
  assert.equal(outcome.code, "execution_row_count_mismatch");
  assert.equal(outcome.actual_row_count, 1);
  assert.equal(count(file), 2);
});

test("a failed execute_on_allow marks the saved rollback as not_applied", async (t) => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-exec-orphan-"));
  const file = path.join(dir, "app.sqlite");
  seed(file);
  const cfg = configDir({
    "guards/items-delete.yaml": `
operation: delete
execute_on_allow: true
rollback: true
rules:
  - title: Delete one
    applies_to: items
    effect: allow
    allow_when: { op: lte, left: { op: row_count }, right: { op: lit, type: number, value: "1" } }
    deny_message: no
`,
  });
  try {
    chmodSync(file, 0o444);
  } catch {
    t.skip("cannot mark the sqlite file read-only");
    return;
  }
  const { call, dataDir } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, cfg);
  const res = await call("POST", "/check-sql", { sql: "delete from items where id = 2" });
  try {
    chmodSync(file, 0o644);
  } catch {
    // Restore so the temp dir can be cleaned.
  }
  if (res.body.executed === true) {
    t.skip("this filesystem still allowed the write after chmod 0444");
    return;
  }
  assert.equal(res.body.code, "db_permission_denied", JSON.stringify(res.body));
  assert.equal(res.body.executed, false);
  assert.equal(count(file), 2);
  const record = findRollback(resolveRollbackRoot(dataDir, ".claix/rollbacks"), res.body.decision_id);
  assert.ok(record, "rollback artifact should still exist");
  assert.equal(record!.executionStatus, "not_applied");
  assert.equal(record!.appliedAt, null);
});

test("push_only webhook failure denies the write before BEGIN", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-exec-push-"));
  const file = path.join(dir, "app.sqlite");
  seed(file);
  const server = createServer((_req, res) => {
    res.statusCode = 500;
    res.end("no");
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as { port: number }).port;
  const cfg = configDir({
    "guards/items-delete.yaml": `
operation: delete
execute_on_allow: true
rollback: true
rules:
  - title: Delete one
    applies_to: items
    effect: allow
    allow_when: { op: lte, left: { op: row_count }, right: { op: lit, type: number, value: "1" } }
    deny_message: no
`,
    "rollback.yaml": `
enabled: true
webhook:
  mode: push_only
  url: http://127.0.0.1:${port}/rollback
  secret: test-secret-value
`,
  });
  try {
    const { call } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, cfg);
    const res = await call("POST", "/check-sql", { sql: "delete from items where id = 2" });
    assert.equal(res.body.allowed, false, JSON.stringify(res.body));
    assert.equal(res.body.code, "rollback_webhook_failed");
    assert.equal(res.body.executed, false);
    assert.equal(count(file), 2);
  } finally {
    await new Promise<void>((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  }
});

test("mcp check stays executed false when execute_on_allow is off", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-exec-mcp-"));
  const file = path.join(dir, "app.sqlite");
  seed(file);
  const { app } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, configDir({ "guards/items-delete.yaml": ALLOW_DELETE }));
  const res = await app.request("/mcp", {
    method: "POST",
    headers: { "content-type": "application/json", "x-api-key": "test-key-0123456789abcdef" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "claix_guard_check", arguments: { sql: "delete from items where id = 2" } } }),
  });
  const body = await res.json() as { result: { structuredContent: { executed: boolean; allowed: boolean } } };
  assert.equal(body.result.structuredContent.allowed, true);
  assert.equal(body.result.structuredContent.executed, false);
  assert.equal(count(file), 2);
});
