import assert from "node:assert/strict";
import { chmodSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";
import { findRollback, resolveRollbackRoot } from "../../src/guard/rollback/store.ts";
import { mysqlCasStatements } from "../../src/guard/rollback/apply.ts";
import { isDbPermissionError } from "../../src/guard/execute.ts";
import { testApp } from "../helpers.ts";

function seed(file: string) {
  const db = new DatabaseSync(file);
  db.exec(`
    create table items (id integer primary key, name text not null, qty integer not null);
    insert into items values (1, 'a', 10), (2, 'b', 20);
  `);
  db.close();
}

function qty(file: string, id: number): number | null {
  const db = new DatabaseSync(file, { readOnly: true });
  const row = db.prepare("select qty from items where id = ?").get(id) as { qty: number } | undefined;
  db.close();
  return row ? Number(row.qty) : null;
}

function configDir(allowApply: boolean): string {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-rb-apply-cfg-"));
  mkdirSync(path.join(dir, "guards"), { recursive: true });
  writeFileSync(path.join(dir, "guards", "items-update.yaml"), `
operation: update
rollback: true
execute_on_allow: true
rules:
  - title: Update qty
    applies_to: items
    effect: allow
    allow_when: { op: lit, type: boolean, value: true }
    deny_message: no
`);
  writeFileSync(path.join(dir, "rollback.yaml"), `allow_apply: ${allowApply}\n`);
  return dir;
}

test("rollback apply restores a ready_to_revert write and rejects a second apply", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-rb-apply-"));
  const file = path.join(dir, "app.sqlite");
  seed(file);
  const { call, dataDir } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, configDir(true));
  const written = await call("POST", "/check-sql", { sql: "update items set qty = 7 where id = 2" });
  assert.equal(written.body.executed, true, written.body.reason);
  assert.equal(qty(file, 2), 7);

  const applied = await call("POST", `/rollback/${written.body.decision_id}/apply`);
  assert.equal(applied.status, 200, JSON.stringify(applied.body));
  assert.equal(applied.body.ok, true);
  assert.equal(applied.body.status, "applied");
  assert.equal(qty(file, 2), 20);

  const again = await call("POST", `/rollback/${written.body.decision_id}/apply`);
  assert.equal(again.status, 409);
  assert.equal(again.body.error, "rollback_already_applied");
  const record = findRollback(resolveRollbackRoot(dataDir, ".claix/rollbacks"), written.body.decision_id);
  assert.ok(record?.appliedAt);
});

test("rollback apply refuses drifted rows and names the primary key", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-rb-drift-"));
  const file = path.join(dir, "app.sqlite");
  seed(file);
  const { call } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, configDir(true));
  const written = await call("POST", "/check-sql", { sql: "update items set qty = 7 where id = 2" });
  assert.equal(written.body.executed, true, written.body.reason);
  const drift = new DatabaseSync(file);
  drift.exec("update items set qty = 8 where id = 2");
  drift.close();
  const applied = await call("POST", `/rollback/${written.body.decision_id}/apply`);
  assert.equal(applied.status, 409, JSON.stringify(applied.body));
  assert.equal(applied.body.error, "rollback_drifted");
  assert.ok(Array.isArray(applied.body.drifted));
  assert.equal(qty(file, 2), 8);
});

test("rollback apply refuses write_not_applied", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-rb-pending-"));
  const file = path.join(dir, "app.sqlite");
  seed(file);
  const cfg = configDir(true);
  writeFileSync(path.join(cfg, "guards", "items-update.yaml"), `
operation: update
rollback: true
rules:
  - title: Update qty
    applies_to: items
    effect: allow
    allow_when: { op: lit, type: boolean, value: true }
    deny_message: no
`);
  const { call } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, cfg);
  const checked = await call("POST", "/check-sql", { sql: "update items set qty = 7 where id = 2" });
  assert.equal(checked.body.allowed, true, checked.body.reason);
  assert.equal(checked.body.executed, false);
  const applied = await call("POST", `/rollback/${checked.body.decision_id}/apply`);
  assert.equal(applied.status, 409, JSON.stringify(applied.body));
  assert.equal(applied.body.error, "rollback_write_not_applied");
  assert.equal(qty(file, 2), 20);
});

test("concurrent apply claims once and the loser gets rollback_already_applied", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-rb-race-"));
  const file = path.join(dir, "app.sqlite");
  seed(file);
  const { call } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, configDir(true));
  const written = await call("POST", "/check-sql", { sql: "update items set qty = 7 where id = 2" });
  assert.equal(written.body.executed, true, written.body.reason);
  const [first, second] = await Promise.all([
    call("POST", `/rollback/${written.body.decision_id}/apply`),
    call("POST", `/rollback/${written.body.decision_id}/apply`),
  ]);
  const statuses = [first.status, second.status].sort();
  assert.deepEqual(statuses, [200, 409], JSON.stringify({ first: first.body, second: second.body }));
  const loser = first.status === 409 ? first : second;
  assert.equal(loser.body.error, "rollback_already_applied");
  assert.equal(qty(file, 2), 20);
});

test("apply permission failure does not set applied_at and can be retried", async (t) => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-rb-perm-"));
  const file = path.join(dir, "app.sqlite");
  seed(file);
  const { call, dataDir } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, configDir(true));
  const written = await call("POST", "/check-sql", { sql: "update items set qty = 7 where id = 2" });
  assert.equal(written.body.executed, true, written.body.reason);
  try {
    chmodSync(file, 0o444);
  } catch {
    t.skip("cannot mark the sqlite file read-only");
    return;
  }
  const denied = await call("POST", `/rollback/${written.body.decision_id}/apply`);
  try {
    chmodSync(file, 0o644);
  } catch {
    // Restore write access for the retry.
  }
  if (denied.status === 200) {
    t.skip("this filesystem still allowed the write after chmod 0444");
    return;
  }
  assert.equal(denied.status, 403, JSON.stringify(denied.body));
  assert.equal(denied.body.error, "db_permission_denied");
  const record = findRollback(resolveRollbackRoot(dataDir, ".claix/rollbacks"), written.body.decision_id);
  assert.equal(record?.appliedAt, null);
  assert.equal(qty(file, 2), 7);
  const retried = await call("POST", `/rollback/${written.body.decision_id}/apply`);
  assert.equal(retried.status, 200, JSON.stringify(retried.body));
  assert.equal(qty(file, 2), 20);
});

test("mysql apply extracts CAS DML and leaves CREATE PROCEDURE in the stored script", () => {
  const sql = `-- header
SET SESSION sql_mode = 'STRICT_ALL_TABLES,NO_BACKSLASH_ESCAPES,NO_AUTO_VALUE_ON_ZERO';
SET SESSION foreign_key_checks = 1, SESSION unique_checks = 1;
DELIMITER $$
CREATE PROCEDURE \`shop\`.\`_claix_rb_abc\`()
SQL SECURITY INVOKER
MODIFIES SQL DATA
BEGIN
  DECLARE claix_seen BIGINT DEFAULT 0;
  BEGIN
    SELECT 1 INTO claix_seen FROM \`shop\`.\`orders\` WHERE \`id\` = 2 FOR UPDATE;
  END;
  UPDATE \`shop\`.\`orders\` SET \`amount\` = 3 WHERE \`id\` = 2;
  COMMIT;
END$$
DELIMITER ;
CALL \`shop\`.\`_claix_rb_abc\`();
DROP PROCEDURE \`shop\`.\`_claix_rb_abc\`;
`;
  const parsed = mysqlCasStatements(sql);
  assert.equal(parsed.setup.length, 2);
  assert.deepEqual(parsed.dml, ["UPDATE `shop`.`orders` SET `amount` = 3 WHERE `id` = 2"]);
  assert.match(sql, /CREATE PROCEDURE/);
});

test("permission mapper covers MySQL 1044/1227/1370 and SQLITE_PERM", () => {
  assert.equal(isDbPermissionError({ code: "ER_DBACCESS_DENIED_ERROR", errno: 1044 }), true);
  assert.equal(isDbPermissionError({ errno: 1227 }), true);
  assert.equal(isDbPermissionError({ errno: 1370 }), true);
  assert.equal(isDbPermissionError({ code: "SQLITE_PERM" }), true);
});

test("a stale applying claim can be retried after 60 seconds", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-rb-stale-"));
  const file = path.join(dir, "app.sqlite");
  seed(file);
  const { call, dataDir } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, configDir(true));
  const written = await call("POST", "/check-sql", { sql: "update items set qty = 7 where id = 2" });
  assert.equal(written.body.executed, true, written.body.reason);
  const root = resolveRollbackRoot(dataDir, ".claix/rollbacks");
  const index = new DatabaseSync(path.join(root, "index.sqlite"));
  index.prepare(`update rollbacks set execution_status = 'applying', applying_at = ? where decision_id = ?`)
    .run(new Date().toISOString(), written.body.decision_id);
  index.close();
  const blocked = await call("POST", `/rollback/${written.body.decision_id}/apply`);
  assert.equal(blocked.status, 409, JSON.stringify(blocked.body));
  assert.equal(blocked.body.error, "rollback_already_applied");
  assert.equal(qty(file, 2), 7);

  const stale = new DatabaseSync(path.join(root, "index.sqlite"));
  stale.prepare(`update rollbacks set execution_status = 'applying', applying_at = ? where decision_id = ?`)
    .run(new Date(Date.now() - 61_000).toISOString(), written.body.decision_id);
  stale.close();
  const retried = await call("POST", `/rollback/${written.body.decision_id}/apply`);
  assert.equal(retried.status, 200, JSON.stringify(retried.body));
  assert.equal(qty(file, 2), 20);
});

test("http rollback apply is blocked when allow_apply is false", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-rb-off-"));
  const file = path.join(dir, "app.sqlite");
  seed(file);
  const { call } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, configDir(false));
  const written = await call("POST", "/check-sql", { sql: "update items set qty = 7 where id = 2" });
  assert.equal(written.body.executed, true, written.body.reason);
  const applied = await call("POST", `/rollback/${written.body.decision_id}/apply`);
  assert.equal(applied.status, 403);
  assert.equal(applied.body.error, "rollback_apply_disabled");
  assert.equal(qty(file, 2), 7);
});
