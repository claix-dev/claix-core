import assert from "node:assert/strict";
import { chmodSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";
import {
  findRollback,
  markRollbackExecution,
  readRollbackSql,
  resolveRollbackRoot,
  saveRollback,
} from "../../src/guard/rollback/store.ts";
import { applyRollback, postgresApplyScript } from "../../src/guard/rollback/apply.ts";
import type { RollbackScope } from "../../src/guard/rollback/types.ts";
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
  const { call, callAdmin, dataDir } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, configDir(true));
  const written = await call("POST", "/check-sql", { sql: "update items set qty = 7 where id = 2" });
  assert.equal(written.body.executed, true, written.body.reason);
  assert.equal(qty(file, 2), 7);

  const shown = await call("GET", `/rollback/${written.body.decision_id}`);
  assert.equal(shown.status, 200, JSON.stringify(shown.body));
  assert.equal(shown.body.status, "captured");
  const verified = await call("POST", `/rollback/${written.body.decision_id}/verify`);
  assert.equal(verified.body.status, "ready_to_revert");

  const applied = await callAdmin("POST", `/rollback/${written.body.decision_id}/apply`);
  assert.equal(applied.status, 200, JSON.stringify(applied.body));
  assert.equal(applied.body.ok, true);
  assert.equal(applied.body.status, "applied");
  assert.equal(qty(file, 2), 20);
  assert.equal((await call("GET", `/rollback/${written.body.decision_id}`)).body.status, "applied");
  assert.equal((await call("POST", `/rollback/${written.body.decision_id}/verify`)).body.status, "applied");

  const again = await callAdmin("POST", `/rollback/${written.body.decision_id}/apply`);
  assert.equal(again.status, 409);
  assert.equal(again.body.error, "rollback_already_applied");
  const record = findRollback(resolveRollbackRoot(dataDir, ".claix/rollbacks"), written.body.decision_id);
  assert.ok(record?.appliedAt);
});

test("rollback apply refuses drifted rows and names the primary key", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-rb-drift-"));
  const file = path.join(dir, "app.sqlite");
  seed(file);
  const { call, callAdmin } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, configDir(true));
  const written = await call("POST", "/check-sql", { sql: "update items set qty = 7 where id = 2" });
  assert.equal(written.body.executed, true, written.body.reason);
  const drift = new DatabaseSync(file);
  drift.exec("update items set qty = 8 where id = 2");
  drift.close();
  const applied = await callAdmin("POST", `/rollback/${written.body.decision_id}/apply`);
  assert.equal(applied.status, 409, JSON.stringify(applied.body));
  assert.equal(applied.body.error, "rollback_drifted");
  assert.deepEqual(applied.body.drifted, [["2"]]);
  assert.equal(qty(file, 2), 8);
});

test("GET /rollback/:id and POST /rollback/:id/verify accept either key and keep SQLite PKs readable", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-rb-http-"));
  const file = path.join(dir, "app.sqlite");
  seed(file);
  const { call, callAdmin } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, configDir(true));
  const written = await call("POST", "/check-sql", { sql: "update items set qty = 7 where id = 2" });
  assert.equal(written.body.executed, true, written.body.reason);
  const id = written.body.decision_id as string;

  const shown = await call("GET", `/rollback/${id}`);
  assert.equal(shown.status, 200, JSON.stringify(shown.body));
  assert.equal(shown.body.id.length, 8);
  assert.equal(shown.body.decision_id, id);
  assert.equal(shown.body.status, "captured");
  assert.equal(shown.body.table, "main.items");
  assert.equal(shown.body.operation, "update");
  assert.equal(shown.body.row_count, 1);
  assert.equal(shown.body.sql_available, true);
  assert.match(String(shown.body.sql), /UPDATE/i);
  assert.ok(!JSON.stringify(shown.body).includes(file));
  assert.equal((await callAdmin("GET", `/rollback/${id}`)).status, 200);

  const ready = await call("POST", `/rollback/${id}/verify`);
  assert.equal(ready.status, 200, JSON.stringify(ready.body));
  assert.equal(ready.body.status, "ready_to_revert");
  assert.deepEqual(ready.body.drifted, []);
  assert.equal((await callAdmin("POST", `/rollback/${id}/verify`)).body.status, "ready_to_revert");

  const drift = new DatabaseSync(file);
  drift.exec("update items set qty = 8 where id = 2");
  drift.close();
  const drifted = await call("POST", `/rollback/${id}/verify`);
  assert.equal(drifted.status, 200, JSON.stringify(drifted.body));
  assert.equal(drifted.body.status, "drifted");
  assert.deepEqual(drifted.body.drifted, [["2"]]);
  assert.ok(!JSON.stringify(drifted.body.drifted).includes("i:"));

  const driftedApply = await call("POST", `/rollback/${id}/apply`);
  assert.equal(driftedApply.body.error, "rollback_drifted");
  assert.equal((await call("GET", `/rollback/${id}`, undefined, null)).status, 401);
});

test("GET /rollback/:id and POST /rollback/:id/verify work without CLAIX_ADMIN_KEY; runtime apply stays available", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-rb-http-noadmin-"));
  const file = path.join(dir, "app.sqlite");
  seed(file);
  const { call } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file, CLAIX_ADMIN_KEY: undefined }, configDir(true));
  const written = await call("POST", "/check-sql", { sql: "update items set qty = 7 where id = 2" });
  assert.equal(written.body.executed, true, written.body.reason);
  const id = written.body.decision_id as string;
  assert.equal((await call("GET", `/rollback/${id}`)).status, 200);
  assert.equal((await call("POST", `/rollback/${id}/verify`)).body.status, "ready_to_revert");
  const applied = await call("POST", `/rollback/${id}/apply`);
  assert.equal(applied.status, 200, JSON.stringify(applied.body));
  assert.equal(applied.body.status, "applied");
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
  const { call, callAdmin } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, cfg);
  const checked = await call("POST", "/check-sql", { sql: "update items set qty = 7 where id = 2" });
  assert.equal(checked.body.allowed, true, checked.body.reason);
  assert.equal(checked.body.executed, false);
  const applied = await callAdmin("POST", `/rollback/${checked.body.decision_id}/apply`);
  assert.equal(applied.status, 409, JSON.stringify(applied.body));
  assert.equal(applied.body.error, "rollback_write_not_applied");
  assert.equal(qty(file, 2), 20);
});

test("concurrent apply claims once and the loser gets rollback_already_applied", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-rb-race-"));
  const file = path.join(dir, "app.sqlite");
  seed(file);
  const { call, callAdmin } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, configDir(true));
  const written = await call("POST", "/check-sql", { sql: "update items set qty = 7 where id = 2" });
  assert.equal(written.body.executed, true, written.body.reason);
  const [first, second] = await Promise.all([
    callAdmin("POST", `/rollback/${written.body.decision_id}/apply`),
    callAdmin("POST", `/rollback/${written.body.decision_id}/apply`),
  ]);
  const statuses = [first.status, second.status].sort();
  assert.deepEqual(statuses, [200, 409], JSON.stringify({ first: first.body, second: second.body }));
  const loser = first.status === 409 ? first : second;
  assert.match(String(loser.body.error), /rollback_apply_in_progress|rollback_already_applied/);
  assert.equal(qty(file, 2), 20);
});

test("apply permission failure does not set applied_at and can be retried", async (t) => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-rb-perm-"));
  const file = path.join(dir, "app.sqlite");
  seed(file);
  const { call, callAdmin, dataDir } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, configDir(true));
  const written = await call("POST", "/check-sql", { sql: "update items set qty = 7 where id = 2" });
  assert.equal(written.body.executed, true, written.body.reason);
  try {
    chmodSync(file, 0o444);
  } catch {
    t.skip("cannot mark the sqlite file read-only");
    return;
  }
  const denied = await callAdmin("POST", `/rollback/${written.body.decision_id}/apply`);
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
  const retried = await callAdmin("POST", `/rollback/${written.body.decision_id}/apply`);
  assert.equal(retried.status, 200, JSON.stringify(retried.body));
  assert.equal(qty(file, 2), 20);
});

function pendingConfig(): string {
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
  return cfg;
}

async function executedWrite(prefix: string) {
  const dir = mkdtempSync(path.join(tmpdir(), prefix));
  const file = path.join(dir, "app.sqlite");
  seed(file);
  const app = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, configDir(true));
  const written = await app.call("POST", "/check-sql", { sql: "update items set qty = 7 where id = 2" });
  assert.equal(written.body.executed, true, written.body.reason);
  const root = resolveRollbackRoot(app.dataDir, ".claix/rollbacks");
  return { ...app, file, root, decisionId: written.body.decision_id as string };
}

test("a write Core did not execute is never applied automatically (H9)", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-rb-h9-"));
  const file = path.join(dir, "app.sqlite");
  seed(file);
  const { call, callAdmin, dataDir } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, pendingConfig());
  const checked = await call("POST", "/check-sql", { sql: "update items set qty = 7 where id = 2" });
  assert.equal(checked.body.executed, false);
  // The caller runs the write itself after the check, so verify now sees the post-image.
  const db = new DatabaseSync(file);
  db.exec("update items set qty = 7 where id = 2");
  db.close();
  const root = resolveRollbackRoot(dataDir, ".claix/rollbacks");
  assert.equal(findRollback(root, checked.body.decision_id)?.preimageVerified, false);
  // Verify runs first and reports ready_to_revert; only the missing preimage proof blocks apply.
  const applied = await callAdmin("POST", `/rollback/${checked.body.decision_id}/apply`);
  assert.equal(applied.status, 409, JSON.stringify(applied.body));
  assert.equal(applied.body.error, "rollback_preimage_unverified");
  assert.equal(qty(file, 2), 7);
  assert.equal(findRollback(root, checked.body.decision_id)?.appliedAt, null);
});

test("an expired rollback is refused (L9)", async () => {
  const { callAdmin, file, root, decisionId } = await executedWrite("claix-rb-l9-");
  const record = findRollback(root, decisionId)!;
  await saveRollback({
    root,
    decisionId,
    capturedAt: record.createdAt,
    operation: record.operation,
    table: record.tableName,
    dialect: record.dialect,
    artifact: { sql: await readRollbackSql(root, record), scope: record.scope as RollbackScope, rowCount: record.rowCount, probes: record.probes! },
    expiresAt: new Date(Date.now() - 1000).toISOString(),
  });
  markRollbackExecution(root, decisionId, "executed");
  const applied = await callAdmin("POST", `/rollback/${decisionId}/apply`);
  assert.equal(applied.status, 409, JSON.stringify(applied.body));
  assert.equal(applied.body.error, "rollback_expired");
  assert.equal(qty(file, 2), 7);
});

test("new rollbacks carry the retention expiry (L9)", async () => {
  const { root, decisionId } = await executedWrite("claix-rb-l9b-");
  const record = findRollback(root, decisionId)!;
  assert.ok(record.expiresAt && Date.parse(record.expiresAt) > Date.now());
  assert.equal(record.preimageVerified, true);
  assert.equal(record.integrity, "ok");
});

test("a tampered index row is not applied (L10)", async () => {
  const { callAdmin, file, root, decisionId } = await executedWrite("claix-rb-l10-");
  for (const [column, value] of [
    ["probes_json", null],
    ["relative_path", "../../outside.sql.gz"],
    ["table_name", "other"],
  ] as const) {
    const index = new DatabaseSync(path.join(root, "index.sqlite"));
    const original = index.prepare(`select ${column} as v from rollbacks where decision_id = ?`).get(decisionId) as { v: string };
    index.prepare(`update rollbacks set ${column} = ? where decision_id = ?`).run(value, decisionId);
    index.close();
    const applied = await callAdmin("POST", `/rollback/${decisionId}/apply`);
    assert.equal(applied.status, 409, `${column}: ${JSON.stringify(applied.body)}`);
    assert.equal(applied.body.error, "rollback_integrity_failed");
    assert.equal(qty(file, 2), 7);
    const restore = new DatabaseSync(path.join(root, "index.sqlite"));
    restore.prepare(`update rollbacks set ${column} = ? where decision_id = ?`).run(original.v, decisionId);
    restore.close();
  }
  const applied = await callAdmin("POST", `/rollback/${decisionId}/apply`);
  assert.equal(applied.status, 200, JSON.stringify(applied.body));
});

test("REST apply needs an exact id; LIKE metacharacters are rejected; the CLI may use a prefix (M1)", async () => {
  const { callAdmin, ctx, file, decisionId } = await executedWrite("claix-rb-m1-");
  for (const raw of ["%25", "%25%25%25%25%25%25%25%25", "________", "abc"]) {
    const res = await callAdmin("POST", `/rollback/${raw}/apply`);
    assert.equal(res.status, 400, `${raw}: ${JSON.stringify(res.body)}`);
    assert.equal(res.body.error, "invalid_rollback_id");
  }
  const prefix = decisionId.slice(0, 12);
  const rest = await callAdmin("POST", `/rollback/${prefix}/apply`);
  assert.equal(rest.status, 404, JSON.stringify(rest.body));
  assert.equal(qty(file, 2), 7);
  const wrongTenant = await applyRollback(ctx, decisionId, { tenant: "someone-else" });
  assert.equal(wrongTenant.ok, false);
  assert.equal(!wrongTenant.ok && wrongTenant.code, "rollback_tenant_mismatch");
  const wrongActor = await applyRollback(ctx, decisionId, { actor: "mallory" });
  assert.equal(!wrongActor.ok && wrongActor.code, "rollback_actor_mismatch");
  assert.equal(qty(file, 2), 7);
  const cli = await applyRollback(ctx, prefix, { requireAllowApply: false });
  assert.equal(cli.ok, true, JSON.stringify(cli));
  assert.equal(qty(file, 2), 20);
});

test("a zero-row rollback applies as a no-op (L7)", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-rb-l7-"));
  const file = path.join(dir, "app.sqlite");
  seed(file);
  const { call, callAdmin } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, configDir(true));
  const written = await call("POST", "/check-sql", { sql: "update items set qty = 7 where id = 99" });
  assert.equal(written.body.executed, true, written.body.reason);
  const applied = await callAdmin("POST", `/rollback/${written.body.decision_id}/apply`);
  assert.equal(applied.status, 200, JSON.stringify(applied.body));
  assert.equal(applied.body.rows, 0);
  assert.equal(qty(file, 1), 10);
  assert.equal(qty(file, 2), 20);
});

test("postgres apply scripts get local lock and statement timeouts (M4)", () => {
  const script = "-- header\nSET search_path = pg_catalog;\nBEGIN;\nUPDATE t SET a = 1;\nCOMMIT;\n";
  const out = postgresApplyScript(script);
  assert.match(out, /\nBEGIN;\nSET LOCAL lock_timeout = 1500;\nSET LOCAL statement_timeout = 4000;\nUPDATE t/);
  assert.throws(() => postgresApplyScript("UPDATE t SET a = 1;"));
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
  const { call, callAdmin, dataDir } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, configDir(true));
  const written = await call("POST", "/check-sql", { sql: "update items set qty = 7 where id = 2" });
  assert.equal(written.body.executed, true, written.body.reason);
  const root = resolveRollbackRoot(dataDir, ".claix/rollbacks");
  const index = new DatabaseSync(path.join(root, "index.sqlite"));
  index.prepare(`update rollbacks set execution_status = 'applying', applying_at = ? where decision_id = ?`)
    .run(new Date().toISOString(), written.body.decision_id);
  index.close();
  const blocked = await callAdmin("POST", `/rollback/${written.body.decision_id}/apply`);
  assert.equal(blocked.status, 409, JSON.stringify(blocked.body));
  assert.equal(blocked.body.error, "rollback_apply_in_progress");
  assert.equal(qty(file, 2), 7);

  const stale = new DatabaseSync(path.join(root, "index.sqlite"));
  stale.prepare(`update rollbacks set execution_status = 'applying', applying_at = ? where decision_id = ?`)
    .run(new Date(Date.now() - 61_000).toISOString(), written.body.decision_id);
  stale.close();
  const retried = await callAdmin("POST", `/rollback/${written.body.decision_id}/apply`);
  assert.equal(retried.status, 200, JSON.stringify(retried.body));
  assert.equal(qty(file, 2), 20);
});

test("http rollback apply is blocked when allow_apply is false", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-rb-off-"));
  const file = path.join(dir, "app.sqlite");
  seed(file);
  const { call, callAdmin } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, configDir(false));
  const written = await call("POST", "/check-sql", { sql: "update items set qty = 7 where id = 2" });
  assert.equal(written.body.executed, true, written.body.reason);
  const applied = await callAdmin("POST", `/rollback/${written.body.decision_id}/apply`);
  assert.equal(applied.status, 403);
  assert.equal(applied.body.error, "rollback_apply_disabled");
  assert.equal(qty(file, 2), 7);
});

test("apply narrowed to an actor refuses a rollback captured for another actor", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-rb-apply-"));
  const file = path.join(dir, "app.sqlite");
  seed(file);
  const { call, callAdmin } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, configDir(true));
  const written = await call("POST", "/check-sql", { sql: "update items set qty = 7 where id = 2" }, undefined, { "x-claix-actor-id": "agent-a" });
  assert.equal(written.body.executed, true, written.body.reason);
  const other = await callAdmin("POST", `/rollback/${written.body.decision_id}/apply`, undefined, { "x-claix-actor-id": "agent-b" });
  assert.equal(other.status, 403, JSON.stringify(other.body));
  assert.equal(other.body.error, "rollback_actor_mismatch");
  assert.equal(qty(file, 2), 7, "nothing was restored");
  const own = await callAdmin("POST", `/rollback/${written.body.decision_id}/apply`, undefined, { "x-claix-actor-id": "agent-a" });
  assert.equal(own.status, 200, JSON.stringify(own.body));
  assert.equal(qty(file, 2), 20);
});