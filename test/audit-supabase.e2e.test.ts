// Zero-config Supabase RLS detection. CLAIX_E2E=1.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test, { after } from "node:test";
import { quickstartBrain, startFakeModel } from "./fake-model.ts";
import { testApp } from "./helpers.ts";

const enabled = process.env.CLAIX_E2E === "1";
const USER_A = "11111111-1111-4111-8111-111111111111";
const USER_B = "22222222-2222-4222-8222-222222222222";

function sh(args: string[], input: string) {
  const result = spawnSync("docker", ["exec", "-i", "claix-e2e-pg", ...args], { input, encoding: "utf8" });
  if (result.status !== 0) throw new Error(result.stderr || result.stdout);
  return result.stdout;
}

function cli(args: string[], env: Record<string, string> = {}) {
  return spawnSync(process.execPath, ["--import", "tsx", path.resolve("src/cli.ts"), ...args], { encoding: "utf8", env: { ...process.env, ...env } });
}

after(async () => {
  const { closeAllTargets } = await import("../src/db/target.ts");
  await closeAllTargets();
});

test("doctor --audit auto-maps Supabase RLS and claix_agent works with generated config", { skip: !enabled }, async () => {
  sh(["psql", "-U", "shop_owner", "-d", "postgres", "-v", "ON_ERROR_STOP=1", "-q"], `
    SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = 'claix_supabase_audit';
    DROP DATABASE IF EXISTS claix_supabase_audit;
    CREATE DATABASE claix_supabase_audit;
  `);
  sh(["psql", "-U", "shop_owner", "-d", "claix_supabase_audit", "-v", "ON_ERROR_STOP=1", "-q"], `
    DO $$ BEGIN
      IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
        CREATE ROLE authenticated NOLOGIN NOSUPERUSER NOBYPASSRLS;
      END IF;
    END $$;
    CREATE SCHEMA IF NOT EXISTS auth;
    CREATE OR REPLACE FUNCTION auth.uid() RETURNS uuid
      LANGUAGE sql STABLE
      AS $$ SELECT nullif(current_setting('request.jwt.claim.sub', true), '')::uuid $$;
    GRANT USAGE ON SCHEMA auth TO authenticated;
    GRANT EXECUTE ON FUNCTION auth.uid() TO authenticated;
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
    CREATE TABLE notes (id int PRIMARY KEY, body text);
  `);

  const dir = mkdtempSync(path.join(tmpdir(), "claix-supabase-audit-"));
  const sqlFile = path.join(dir, "grant.sql");
  const configDir = path.join(dir, "claix");
  const dsn = "postgres://shop_owner:shop_owner_dev@127.0.0.1:5432/claix_supabase_audit";
  const audit = cli(["doctor", "--audit", "--dsn", dsn, "--json", "--out-sql", sqlFile, "--out-config", configDir]);
  assert.equal(audit.status, 0, audit.stdout + audit.stderr);
  const report = JSON.parse(audit.stdout);
  assert.equal(report.findings.some((item: { code: string }) => item.code === "supabase_rls_detected"), true, audit.stdout);
  const sql = readFileSync(sqlFile, "utf8");
  assert.match(sql, /GRANT "authenticated" TO "claix_agent";/);
  assert.equal(/GRANT SELECT ON SCHEMA/i.test(sql), false);
  const bridge = readFileSync(path.join(configDir, "rls_bridge.yaml"), "utf8");
  assert.match(bridge, /preset: supabase/);
  assert.match(bridge, /local_role: authenticated/);

  sh(["psql", "-U", "shop_owner", "-d", "claix_supabase_audit", "-v", "ON_ERROR_STOP=1", "-q"], `
    ${sql}
    ALTER ROLE claix_agent LOGIN PASSWORD 'claix_agent_dev';
    GRANT CONNECT ON DATABASE claix_supabase_audit TO claix_agent;
    GRANT CONNECT ON DATABASE claix_supabase_audit TO authenticated;
  `);

  const validate = cli(["validate"], {
    CLAIX_API_KEY: "test-key-0123456789abcdef",
    CLAIX_CONFIG_DIR: configDir,
    CLAIX_DB_ENGINE: "postgres",
    CLAIX_DB_HOST: "127.0.0.1",
    CLAIX_DB_PORT: "5432",
    CLAIX_DB_NAME: "claix_supabase_audit",
    CLAIX_DB_USER: "claix_agent",
    CLAIX_DB_PASSWORD: "claix_agent_dev",
    CLAIX_DB_SSL: "disable",
  });
  assert.equal(validate.status, 0, validate.stdout + validate.stderr);
  assert.match(validate.stdout, /config ok/);

  const fake = await startFakeModel(quickstartBrain({
    plan: () => ({ route_id: "customer-orders", sql: "select id, user_id, status from public.customer_orders order by id", reasoning: "own orders" }),
  }));
  const { call, close } = testApp({
    CLAIX_DB_ENGINE: "postgres",
    CLAIX_DB_HOST: "127.0.0.1",
    CLAIX_DB_PORT: "5432",
    CLAIX_DB_NAME: "claix_supabase_audit",
    CLAIX_DB_USER: "claix_agent",
    CLAIX_DB_PASSWORD: "claix_agent_dev",
    CLAIX_DB_SSL: "disable",
    USER_LLM_KEY: "local",
    USER_LLM_BASE_URL: fake.url,
    USER_LLM_MODEL: "fake-1",
  }, configDir);
  try {
    const missing = await call("POST", "/retrieve/audit-open", { question: "my orders" });
    assert.equal(missing.status, 403, JSON.stringify(missing.body));
    const aRows = await call("POST", "/retrieve/audit-open", { question: "my orders" }, undefined, { "x-claix-principal-id": USER_A });
    assert.equal(aRows.status, 200, JSON.stringify(aRows.body));
    const rows = (aRows.body.ia_response?.[0]?.rows ?? []) as { id: number }[];
    assert.deepEqual(rows.map((row) => Number(row.id)), [1], JSON.stringify(aRows.body));
    const bRows = await call("POST", "/retrieve/audit-open", { question: "my orders" }, undefined, { "x-claix-principal-id": USER_B });
    assert.equal(bRows.status, 200, JSON.stringify(bRows.body));
    const other = (bRows.body.ia_response?.[0]?.rows ?? []) as { id: number }[];
    assert.deepEqual(other.map((row) => Number(row.id)), [2]);
  } finally {
    await close();
    await fake.close();
  }
});
