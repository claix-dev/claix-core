// Live PostgreSQL RLS bridge, simulating Supabase auth.uid(). CLAIX_E2E=1.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test, { after } from "node:test";
import { disablePersistentPools, enablePersistentPools } from "../src/db/target.ts";
import { testApp } from "./helpers.ts";

const enabled = process.env.CLAIX_E2E === "1";
const USER_A = "11111111-1111-4111-8111-111111111111";
const USER_B = "22222222-2222-4222-8222-222222222222";
const AGENT_PASSWORD = "rls_e2e_agent_dev";

function sh(args: string[], input: string) {
  const result = spawnSync("docker", ["exec", "-i", "claix-e2e-pg", ...args], { input, encoding: "utf8" });
  if (result.status !== 0) throw new Error(result.stderr || result.stdout);
  return result.stdout;
}

function configDir(): string {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-rls-e2e-"));
  mkdirSync(path.join(dir, "routes"), { recursive: true });
  mkdirSync(path.join(dir, "agents"), { recursive: true });
  mkdirSync(path.join(dir, "guards"), { recursive: true });
  writeFileSync(path.join(dir, "rls_bridge.yaml"), "preset: supabase\nrequire_principal: true\n");
  writeFileSync(path.join(dir, "rollback.yaml"), "allow_apply: true\n");
  writeFileSync(path.join(dir, "routes", "orders.yaml"), `
kind: fixed
tables:
  - name: customer_orders
    columns: [id, user_id, status]
fixed_sql: SELECT id, user_id, status FROM customer_orders ORDER BY id
`);
  writeFileSync(path.join(dir, "agents", "shop.yaml"), `
status: active
response_mode: raw
routes: [orders]
`);
  writeFileSync(path.join(dir, "guards", "orders-update.yaml"), `
operation: update
rollback: true
execute_on_allow: true
rules:
  - id: own-order
    title: A principal may update their own order
    applies_to: customer_orders
    effect: allow
    allow_when:
      op: eq
      left: { op: col, row: old, column: user_id }
      right: { op: identity, field: principal_id }
    deny_message: A principal may update only their own order.
`);
  return dir;
}

const db = {
  CLAIX_DB_ENGINE: "postgres",
  CLAIX_DB_HOST: "127.0.0.1",
  CLAIX_DB_PORT: "5432",
  CLAIX_DB_NAME: "claix_rls_e2e",
  CLAIX_DB_USER: "rls_e2e_agent",
  CLAIX_DB_PASSWORD: AGENT_PASSWORD,
  CLAIX_DB_SSL: "disable",
};

after(async () => {
  disablePersistentPools();
  const { closeAllTargets } = await import("../src/db/target.ts");
  await closeAllTargets();
});

test("postgres RLS bridge isolates principals on a reused pool", { skip: !enabled }, async () => {
  sh(["psql", "-U", "shop_owner", "-d", "postgres", "-v", "ON_ERROR_STOP=1", "-q"], `
    SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = 'claix_rls_e2e';
    DROP DATABASE IF EXISTS claix_rls_e2e;
    CREATE DATABASE claix_rls_e2e;
  `);
  sh(["psql", "-U", "shop_owner", "-d", "claix_rls_e2e", "-v", "ON_ERROR_STOP=1", "-q"], `
    DO $$ BEGIN
      IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rls_e2e_agent') THEN
        CREATE ROLE rls_e2e_agent LOGIN PASSWORD '${AGENT_PASSWORD}' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
      ELSE
        ALTER ROLE rls_e2e_agent LOGIN PASSWORD '${AGENT_PASSWORD}' NOSUPERUSER NOBYPASSRLS;
      END IF;
    END $$;
    GRANT CONNECT ON DATABASE claix_rls_e2e TO rls_e2e_agent;
    GRANT USAGE ON SCHEMA public TO rls_e2e_agent;
    CREATE SCHEMA IF NOT EXISTS auth;
    GRANT USAGE ON SCHEMA auth TO rls_e2e_agent;
    CREATE OR REPLACE FUNCTION auth.uid() RETURNS uuid
      LANGUAGE sql STABLE
      AS $$ SELECT nullif(current_setting('request.jwt.claim.sub', true), '')::uuid $$;
    GRANT EXECUTE ON FUNCTION auth.uid() TO rls_e2e_agent;
    CREATE TABLE customer_orders (
      id int PRIMARY KEY,
      user_id uuid NOT NULL,
      status text NOT NULL
    );
    INSERT INTO customer_orders VALUES
      (1, '${USER_A}', 'open'),
      (2, '${USER_B}', 'open');
    ALTER TABLE customer_orders ENABLE ROW LEVEL SECURITY;
    ALTER TABLE customer_orders FORCE ROW LEVEL SECURITY;
    CREATE POLICY customer_orders_owner ON customer_orders
      USING (user_id = auth.uid())
      WITH CHECK (user_id = auth.uid());
    GRANT SELECT, UPDATE ON customer_orders TO rls_e2e_agent;
  `);

  enablePersistentPools({ max: 1 });
  const dir = configDir();
  const { call, callAdmin, close } = testApp(db, dir);
  const asUser = (principal: string) => ({ "x-claix-principal-id": principal, "x-claix-agent-id": "support-bot" });

  try {
    const missing = await call("POST", "/retrieve/shop", { route: "orders" });
    assert.equal(missing.status, 403, JSON.stringify(missing.body));
    assert.equal(missing.body.error, "missing_principal_id");

    const aRows = await call("POST", "/retrieve/shop", { route: "orders" }, undefined, asUser(USER_A));
    assert.equal(aRows.status, 200, JSON.stringify(aRows.body));
    assert.deepEqual(aRows.body.rows.map((row: { id: number }) => Number(row.id)), [1]);

    const bRows = await call("POST", "/retrieve/shop", { route: "orders" }, undefined, asUser(USER_B));
    assert.equal(bRows.status, 200, JSON.stringify(bRows.body));
    assert.deepEqual(bRows.body.rows.map((row: { id: number }) => Number(row.id)), [2]);

    const updated = await call("POST", "/check-sql", { sql: "update customer_orders set status = 'paid' where id = 1" }, undefined, asUser(USER_A));
    assert.equal(updated.status, 200, JSON.stringify(updated.body));
    assert.equal(updated.body.allowed, true, updated.body.reason);
    assert.equal(updated.body.executed, true);

    const stolen = await call("POST", "/check-sql", { sql: "update customer_orders set status = 'paid' where id = 2" }, undefined, asUser(USER_A));
    assert.equal(stolen.body.allowed, false, JSON.stringify(stolen.body));
    assert.equal(stolen.body.executed, false);

    const bStill = await call("POST", "/retrieve/shop", { route: "orders" }, undefined, asUser(USER_B));
    assert.equal(bStill.status, 200, JSON.stringify(bStill.body));
    assert.equal(bStill.body.rows[0]?.status, "open");

    const rollbackId = updated.body.rollback?.id ?? updated.body.decision_id;
    const verified = await callAdmin("POST", `/rollback/${rollbackId}/verify`, {}, asUser(USER_A));
    assert.equal(verified.status, 200, JSON.stringify(verified.body));
    const stealBeforeApply = await callAdmin("POST", `/rollback/${rollbackId}/apply`, { confirm: true }, asUser(USER_B));
    assert.equal(stealBeforeApply.status, 403, JSON.stringify(stealBeforeApply.body));
    const applied = await callAdmin("POST", `/rollback/${rollbackId}/apply`, { confirm: true });
    assert.equal(applied.status, 200, JSON.stringify(applied.body));

    const stealRollback = await callAdmin("POST", `/rollback/${rollbackId}/apply`, { confirm: true }, asUser(USER_B));
    assert.notEqual(stealRollback.status, 200);

    const bUpdated = await call("POST", "/check-sql", { sql: "update customer_orders set status = 'paid' where id = 2" }, undefined, asUser(USER_B));
    assert.equal(bUpdated.body.allowed, true, JSON.stringify(bUpdated.body));
    assert.equal(bUpdated.body.executed, true);
    const stealB = await callAdmin("POST", `/rollback/${bUpdated.body.rollback?.id ?? bUpdated.body.decision_id}/apply`, { confirm: true }, asUser(USER_A));
    assert.notEqual(stealB.status, 200);

    const preview = await call("POST", "/check-sql", { sql: "update customer_orders set status = 'hold' where id = 1", dry_run: true }, undefined, asUser(USER_A));
    assert.equal(preview.status, 200, JSON.stringify(preview.body));
    assert.equal(typeof preview.body.state_witness, "string");
    const hijack = await call("POST", "/check-sql", {
      sql: "update customer_orders set status = 'hold' where id = 1",
      expected_witness: preview.body.state_witness,
    }, undefined, asUser(USER_B));
    assert.equal(hijack.body.allowed, false, JSON.stringify(hijack.body));

    const taskHeaders = { ...asUser(USER_A), "x-claix-task-id": "rls-task-1" };
    const step1 = await call("POST", "/check-sql", { sql: "update customer_orders set status = 'paid' where id = 1" }, undefined, taskHeaders);
    assert.equal(step1.body.executed, true, JSON.stringify(step1.body));
    const step2 = await call("POST", "/check-sql", { sql: "update customer_orders set status = 'hold' where id = 1" }, undefined, taskHeaders);
    assert.equal(step2.body.executed, true, JSON.stringify(step2.body));
    const stealTask = await callAdmin("POST", "/rollback/task/rls-task-1/apply", { confirm: true }, asUser(USER_B));
    assert.equal(stealTask.status, 403, JSON.stringify(stealTask.body));
    const taskVerify = await callAdmin("POST", "/rollback/task/rls-task-1/verify", {});
    assert.equal(taskVerify.status, 200, JSON.stringify(taskVerify.body));
    const taskApply = await callAdmin("POST", "/rollback/task/rls-task-1/apply", { confirm: true });
    assert.equal(taskApply.status, 200, JSON.stringify(taskApply.body));
    const restored = await call("POST", "/retrieve/shop", { route: "orders" }, undefined, asUser(USER_A));
    assert.equal(restored.status, 200, JSON.stringify(restored.body));
    assert.equal(restored.body.rows[0]?.status, "open");

    const boom = await call("POST", "/check-sql", { sql: "update customer_orders set status = 'paid' where id = 999" }, undefined, asUser(USER_A));
    assert.equal(boom.body.executed, false);

    const leaked = await call("POST", "/retrieve/shop", { route: "orders" });
    assert.equal(leaked.status, 403);
    const bAfter = await call("POST", "/retrieve/shop", { route: "orders" }, undefined, asUser(USER_B));
    assert.equal(bAfter.status, 200, JSON.stringify(bAfter.body));
    assert.deepEqual(bAfter.body.rows.map((row: { id: number }) => Number(row.id)), [2]);
    assert.equal(bAfter.body.rows.some((row: { user_id: string }) => String(row.user_id) === USER_A), false);

    const doctorDir = mkdtempSync(path.join(tmpdir(), "claix-rls-doctor-"));
    writeFileSync(path.join(doctorDir, "rls_bridge.yaml"), "preset: supabase\n");
    const doctor = spawnSync(process.execPath, ["--import", "tsx", path.resolve("src/cli.ts"), "doctor", "--json"], {
      encoding: "utf8",
      env: {
        ...process.env,
        CLAIX_CONFIG_DIR: doctorDir,
        CLAIX_DB_ENGINE: "postgres",
        CLAIX_DB_HOST: "127.0.0.1",
        CLAIX_DB_PORT: "5432",
        CLAIX_DB_NAME: "claix_rls_e2e",
        CLAIX_DB_USER: "shop_owner",
        CLAIX_DB_PASSWORD: "shop_owner_dev",
        CLAIX_DB_SSL: "disable",
        CLAIX_API_KEY: "test-key-0123456789abcdef",
      },
    });
    const report = JSON.parse(doctor.stdout);
    assert.equal(report.findings.some((item: { code: string }) => item.code === "rls_bridge_bypassed_by_role"), true, doctor.stdout + doctor.stderr);
  } finally {
    await close();
  }
});
