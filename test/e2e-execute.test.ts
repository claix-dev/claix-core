// Real-engine checks for execute_on_allow and rollback apply.
// Runs only with CLAIX_E2E=1. Write cases also need CLAIX_E2E_WRITE=1 after
// GRANT INSERT/UPDATE/DELETE (the default claix_agent role is read-only).
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test, { after } from "node:test";
import { executeApprovedWrite } from "../src/guard/execute.ts";
import { findRollback, resolveRollbackRoot } from "../src/guard/rollback/store.ts";
import { dialectOf } from "../src/guard/session.ts";
import { withGuardSession } from "../src/guard/session.ts";
import { verifyRollbackPlan } from "../src/guard/rollback/verify.ts";
import { e2eParam, e2ePk2, e2eSqlServer } from "./e2e-engine.ts";
import { testApp } from "./helpers.ts";
import { mssqlAdmin } from "./mssql-admin.ts";

const enabled = process.env.CLAIX_E2E === "1";
const writeEnabled = process.env.CLAIX_E2E_WRITE === "1";
const db = Object.fromEntries(Object.entries(process.env).filter(([key]) => key.startsWith("CLAIX_DB_")));
const p = e2eParam;

function configDir(execute: boolean, allowApply: boolean): string {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-e2e-exec-"));
  mkdirSync(path.join(dir, "guards"), { recursive: true });
  writeFileSync(path.join(dir, "guards", "orders-update.yaml"), `
operation: update
rollback: true
execute_on_allow: ${execute}
rules:
  - id: order-updates
    title: Open order amounts may change
    applies_to: orders
    effect: allow
    allow_when:
      op: not
      arg:
        op: and
        args:
          - { op: eq, left: { op: col, row: old, column: status }, right: { op: lit, type: text, value: paid } }
          - { op: changed, column: amount }
    deny_message: Only updates that keep paid order amounts unchanged are permitted.
    needs_approval_when:
      op: and
      args:
        - { op: changed, column: status }
        - { op: eq, left: { op: col, row: new, column: status }, right: { op: lit, type: text, value: cancelled } }
    needs_approval_message: A person must approve cancelling an order.
`);
  writeFileSync(path.join(dir, "rollback.yaml"), `allow_apply: ${allowApply}\n`);
  return dir;
}

test("e2e execute: read-only role returns db_permission_denied", { skip: !enabled || writeEnabled }, async () => {
  const { call } = testApp(db, configDir(true, false));
  const res = await call("POST", "/check-sql", { sql: `update orders set amount = 2 where id = 2` });
  assert.equal(res.status, 200, JSON.stringify(res.body));
  assert.equal(res.body.allowed, false, res.body.reason);
  assert.equal(res.body.executed, false);
  assert.equal(res.body.code, "db_permission_denied", JSON.stringify(res.body));
});

test("e2e execute: allow writes, redeem, drift, apply and double apply", { skip: !enabled || !writeEnabled }, async () => {
  const { call, callAdmin, approve, dataDir, ctx } = testApp(db, configDir(true, true));
  const allowed = await call("POST", "/check-sql", { sql: "update orders set amount = 3 where id = 2" });
  assert.equal(allowed.body.allowed, true, allowed.body.reason);
  assert.equal(allowed.body.executed, true);
  assert.equal(allowed.body.affected_row_count, 1);

  const pending = await call("POST", "/check-sql", { sql: "update orders set status = 'cancelled' where id = 2" });
  assert.equal(pending.body.code, "needs_approval", pending.body.reason);
  assert.equal(pending.body.executed, false);

  const selfApproved = await call("POST", "/check-sql", {
    sql: "update orders set status = 'cancelled' where id = 2",
    decision_id: pending.body.decision_id,
  });
  assert.equal(selfApproved.body.code, "approval_pending", "C1: the agent cannot approve its own write");
  assert.equal(selfApproved.body.executed, false);
  await approve(pending.body.decision_id);
  const redeemed = await call("POST", "/check-sql", {
    sql: "update orders set status = 'cancelled' where id = 2",
    decision_id: pending.body.decision_id,
  });
  assert.equal(redeemed.body.allowed, true, redeemed.body.reason);
  assert.equal(redeemed.body.executed, true);

  const pending2 = await call("POST", "/check-sql", { sql: "update orders set status = 'cancelled' where id = 4" });
  assert.equal(pending2.body.code, "needs_approval", pending2.body.reason);
  await approve(pending2.body.decision_id);
  assert.ok(ctx.target);
  const dialect = dialectOf(ctx.target.settings.engine);
  const removed = await executeApprovedWrite(ctx.target, {
    sql: "delete from orders where id = 4",
    params: [],
    expected: 1,
    dialect,
  });
  assert.equal(removed.ok, true, removed.ok ? "" : removed.reason);
  const drifted = await call("POST", "/check-sql", {
    sql: "update orders set status = 'cancelled' where id = 4",
    decision_id: pending2.body.decision_id,
  });
  assert.equal(drifted.body.code, "approval_state_drift", drifted.body.reason);
  assert.equal(drifted.body.executed, false);

  const agentApply = await call("POST", `/rollback/${redeemed.body.decision_id}/apply`);
  assert.equal(agentApply.status, 403, "H1: the agent key cannot apply rollbacks");
  const applied = await callAdmin("POST", `/rollback/${redeemed.body.decision_id}/apply`);
  assert.equal(applied.status, 200, JSON.stringify(applied.body));
  assert.equal(applied.body.status, "applied");
  const again = await callAdmin("POST", `/rollback/${redeemed.body.decision_id}/apply`);
  assert.equal(again.status, 409);
  assert.equal(again.body.error, "rollback_already_applied");

  const captured = await call("POST", "/check-sql", { sql: "update orders set amount = 4 where id = 2" });
  assert.equal(captured.body.executed, true, captured.body.reason);
  const root = resolveRollbackRoot(dataDir, ".claix/rollbacks");
  const record = findRollback(root, captured.body.decision_id);
  assert.ok(record);
  assert.ok(record.probes, "rollback artifact is captured before the write");
  assert.equal(record.executionStatus, "executed");

  const ready = await withGuardSession(ctx.target, (session) => verifyRollbackPlan(session, record.probes!));
  assert.equal(ready.status, "ready_to_revert", JSON.stringify(ready));

  adminSql("update orders set amount = 99 where id = 2");
  const driftCheck = await withGuardSession(ctx.target, (session) => verifyRollbackPlan(session, record.probes!));
  assert.equal(driftCheck.status, "drifted", JSON.stringify(driftCheck));
  assert.deepEqual(driftCheck.drifted, [[e2ePk2()]]);
  adminSql("update orders set amount = 4 where id = 2");
});

test("e2e execute: SQL Server IDENTITY delete rollback apply needs ALTER", { skip: !enabled || !writeEnabled || !e2eSqlServer }, async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-e2e-ident-"));
  mkdirSync(path.join(dir, "guards"), { recursive: true });
  writeFileSync(path.join(dir, "guards", "orders-delete.yaml"), `
operation: delete
rollback: true
execute_on_allow: true
rules:
  - id: single-non-paid-delete
    title: Delete one non-paid order
    applies_to: orders
    effect: allow
    allow_when:
      op: and
      args:
        - { op: lte, left: { op: row_count }, right: { op: lit, type: number, value: "1" } }
        - { op: ne, left: { op: col, row: old, column: status }, right: { op: lit, type: text, value: paid } }
    deny_message: Only single-row deletes of orders that are not paid are permitted.
`);
  writeFileSync(path.join(dir, "rollback.yaml"), "allow_apply: true\n");

  mssqlAdmin("REVOKE ALTER ON dbo.orders FROM claix_agent;", "shop");
  const deniedApp = testApp(db, dir);
  const deniedWrite = await deniedApp.call("POST", "/check-sql", { sql: "delete from orders where id = 2" });
  assert.equal(deniedWrite.body.executed, true, JSON.stringify(deniedWrite.body));
  const deniedApply = await deniedApp.callAdmin("POST", `/rollback/${deniedWrite.body.decision_id}/apply`);
  assert.notEqual(deniedApply.status, 200, JSON.stringify(deniedApply.body));
  mssqlAdmin(`
    SET IDENTITY_INSERT dbo.orders ON;
    IF NOT EXISTS (SELECT 1 FROM dbo.orders WHERE id = 2)
      INSERT INTO dbo.orders (id, customer_id, amount, status) VALUES (2, 1, 890.50, N'open');
    SET IDENTITY_INSERT dbo.orders OFF;
    UPDATE dbo.orders SET amount = 890.50, status = N'open' WHERE id = 2;
  `, "shop");

  mssqlAdmin("GRANT ALTER ON dbo.orders TO claix_agent;", "shop");
  const allowedApp = testApp(db, dir);
  const removed = await allowedApp.call("POST", "/check-sql", { sql: "delete from orders where id = 2" });
  assert.equal(removed.body.executed, true, JSON.stringify(removed.body));
  assert.equal(removed.body.affected_row_count, 1);
  const applied = await allowedApp.callAdmin("POST", `/rollback/${removed.body.decision_id}/apply`);
  assert.equal(applied.status, 200, JSON.stringify(applied.body));
  assert.equal(applied.body.status, "applied");
});

test("e2e execute: mismatch rolls back on the live engine", { skip: !enabled || !writeEnabled }, async () => {
  const { ctx } = testApp(db, configDir(true, false));
  assert.ok(ctx.target);
  const dialect = dialectOf(ctx.target.settings.engine);
  const sql = dialect === "postgres"
    ? "update orders set amount = 5 where id = 2"
    : "update orders set amount = 5 where id = 2";
  const outcome = await executeApprovedWrite(ctx.target, { sql, params: [], expected: 99, dialect });
  assert.equal(outcome.ok, false);
  if (outcome.ok) return;
  assert.equal(outcome.code, "execution_row_count_mismatch");
});

test("e2e apply: write_not_applied when the original write never ran", { skip: !enabled }, async () => {
  const { call, callAdmin } = testApp(db, configDir(false, true));
  const checked = await call("POST", "/check-sql", { sql: `update orders set amount = ${p(1)} where id = 2`, params: [6] });
  assert.equal(checked.body.allowed, true, checked.body.reason);
  assert.equal(checked.body.executed, false);
  const applied = await callAdmin("POST", `/rollback/${checked.body.decision_id}/apply`);
  assert.equal(applied.status, 409, JSON.stringify(applied.body));
  assert.equal(applied.body.error, "rollback_write_not_applied");
});

const SEED_ORDERS = `
delete from orders;
insert into orders (id, customer_id, amount, status) values
  (1, 1, 120.00, 'paid'),
  (2, 1, 890.50, 'open'),
  (3, 3, 15400.00, 'paid'),
  (4, 3, 75.25, 'open');
`;

const SEED_ORDERS_MSSQL = `
DELETE FROM dbo.orders;
SET IDENTITY_INSERT dbo.orders ON;
INSERT INTO dbo.orders (id, customer_id, amount, status) VALUES
  (1, 1, 120.00, N'paid'),
  (2, 1, 890.50, N'open'),
  (3, 3, 15400.00, N'paid'),
  (4, 3, 75.25, N'open');
SET IDENTITY_INSERT dbo.orders OFF;
`;

function adminSql(sql: string) {
  const engine = process.env.CLAIX_DB_ENGINE ?? "postgres";
  const host = process.env.CLAIX_DB_HOST ?? "127.0.0.1";
  const port = process.env.CLAIX_DB_PORT ?? (engine === "postgres" ? "5432" : "3306");
  const attempts: { cmd: string; args: string[]; env?: NodeJS.ProcessEnv }[] = [];
  if (engine === "postgres") {
    attempts.push({
      cmd: "psql",
      args: ["-h", host, "-p", port, "-U", "shop_owner", "-d", "shop", "-v", "ON_ERROR_STOP=1", "-q", "-c", sql],
      env: { ...process.env, PGPASSWORD: process.env.CLAIX_E2E_PG_ADMIN_PASSWORD ?? "shop_owner_dev" },
    });
    attempts.push({
      cmd: "docker",
      args: ["exec", "-e", `PGPASSWORD=${process.env.CLAIX_E2E_PG_ADMIN_PASSWORD ?? "shop_owner_dev"}`, "claix-e2e-pg", "psql", "-U", "shop_owner", "-d", "shop", "-v", "ON_ERROR_STOP=1", "-q", "-c", sql],
    });
  } else if (engine === "sqlserver") {
    mssqlAdmin(sql, "shop");
    return;
  } else {
    const client = engine === "mariadb" ? "mariadb" : "mysql";
    const password = process.env.CLAIX_E2E_MYSQL_ADMIN_PASSWORD ?? "root_dev";
    attempts.push({ cmd: client, args: ["-h", host, "-P", port, "-uroot", `-p${password}`, "shop", "-e", sql] });
    attempts.push({ cmd: "mysql", args: ["-h", host, "-P", port, "-uroot", `-p${password}`, "shop", "-e", sql] });
    const container = engine === "mariadb" ? "claix-e2e-maria" : "claix-e2e-mysql";
    const dockerClient = engine === "mariadb" ? "mariadb" : "mysql";
    attempts.push({ cmd: "docker", args: ["exec", container, dockerClient, "-uroot", `-p${password}`, "shop", "-e", sql] });
  }
  const errors: string[] = [];
  for (const attempt of attempts) {
    try {
      execFileSync(attempt.cmd, attempt.args, { env: attempt.env, stdio: ["ignore", "pipe", "pipe"] });
      return;
    } catch (error) {
      errors.push(`${attempt.cmd}: ${error instanceof Error ? error.message : String(error)}`);
    }
  }
  throw new Error(`e2e cleanup could not reach the shop admin account:\n${errors.join("\n")}`);
}

/** Write e2e mutates orders 2 and 4 and needs INSERT/UPDATE/DELETE. Leave shop as the seed, read-only. */
function restoreShop() {
  const engine = process.env.CLAIX_DB_ENGINE ?? "postgres";
  if (engine === "postgres") {
    adminSql("revoke insert, update, delete on all tables in schema public from claix_agent;");
    adminSql("revoke usage, select on all sequences in schema public from claix_agent;");
    adminSql(SEED_ORDERS);
    adminSql("select setval(pg_get_serial_sequence('orders', 'id'), 4);");
    return;
  }
  if (engine === "sqlserver") {
    adminSql("REVOKE INSERT, UPDATE, DELETE, ALTER ON dbo.orders FROM claix_agent;");
    adminSql("GRANT SELECT ON dbo.orders TO claix_agent;");
    adminSql(SEED_ORDERS_MSSQL);
    return;
  }
  adminSql("revoke insert, update, delete on shop.* from 'claix_agent'@'%';");
  adminSql(SEED_ORDERS);
}

after(() => {
  if (enabled && writeEnabled) restoreShop();
});
