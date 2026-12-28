// Paso 1 of managed DDL: config, ddl_dsn, deterministic fences, and doctor.
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { ConfigError, loadConfig } from "../src/config/index.ts";
import { configuredSecrets, EnvError, readEnv } from "../src/env.ts";
import { resolveDdlTarget } from "../src/db/target.ts";
import { runDoctor } from "../src/doctor/engine.ts";
import type { DoctorQuery } from "../src/doctor/types.ts";
import { check, type StoredRule } from "../src/guard/check.ts";
import {
  breaksActiveSecurityPolicy,
  collectPolicyUses,
  ddlForbiddenStatement,
  rlsPoliciesFromRows,
} from "../src/guard/ddl-policy.ts";
import { executeOnAllowFor } from "../src/guard/execute.ts";
import { maskSecrets, redactConfiguredSecrets } from "../src/guard/session.ts";
import type { Expr, GuardOperation } from "../src/guard/policy.ts";

const KEYS = { CLAIX_API_KEY: "agent-key-0123456789abcdef", CLAIX_ADMIN_KEY: "admin-key-0123456789abcdef" };
const DB = {
  ...KEYS,
  CLAIX_DB_ENGINE: "postgres",
  CLAIX_DB_HOST: "127.0.0.1",
  CLAIX_DB_NAME: "app",
  CLAIX_DB_USER: "claix_agent",
  CLAIX_DB_PASSWORD: "primary-secret-value",
};

function configWith(files: Record<string, string>): string {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-ddl-"));
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    writeFileSync(path.join(dir, name), text);
  }
  return dir;
}

function issuesOf(dir: string): string[] {
  try {
    loadConfig(dir);
    return [];
  } catch (error) {
    assert.ok(error instanceof ConfigError);
    return error.issues.map((issue) => `${issue.file}: ${issue.message}`);
  }
}

const SCHEMA_RULE = `
rules:
  - title: Allow the schema change
    applies_to: orders
    actions: [drop_column, rename, disable_rls, no_force_rls]
`;

test("schema guards load execute_on_allow, allow_lossy_rollback and lock_timeout_ms", () => {
  const dir = configWith({
    "guards/orders-alter.yaml": `operation: alter
execute_on_allow: true
allow_lossy_rollback: true
lock_timeout_ms: 2500
${SCHEMA_RULE}`,
    "guards/scratch-drop.yaml": `operation: drop
execute_on_allow: true
rules:
  - title: Drop scratch
    applies_to: scratch_tmp
    actions: [table]
`,
    "guards/notes-create.yaml": `operation: create
execute_on_allow: true
rules:
  - title: Create notes
    applies_to: notes
    actions: [table]
`,
    "guards/orders-truncate.yaml": `operation: truncate
execute_on_allow: true
rules:
  - title: Truncate orders
    applies_to: orders
`,
  });
  const config = loadConfig(dir);
  const alter = config.guards.find((guard) => guard.name === "orders-alter")!;
  assert.equal(alter.executeOnAllow, true);
  assert.equal(alter.allowLossyRollback, true);
  assert.equal(alter.lockTimeoutMs, 2500);
  assert.equal(config.guards.find((guard) => guard.name === "scratch-drop")?.lockTimeoutMs, 3000);
  assert.equal(config.guards.find((guard) => guard.name === "scratch-drop")?.allowLossyRollback, false);
  assert.equal(config.guards.find((guard) => guard.name === "notes-create")?.executeOnAllow, true);
  assert.equal(config.guards.find((guard) => guard.name === "orders-truncate")?.executeOnAllow, true);
});

test("schema guard fields reject DML, privilege operations and out-of-range timeouts", () => {
  const dml = configWith({
    "guards/orders-update.yaml": `operation: update
allow_lossy_rollback: true
lock_timeout_ms: 1000
rules:
  - title: Update orders
    applies_to: orders
    allow_when: { op: lit, type: boolean, value: true }
    deny_message: no
`,
  });
  assert.match(issuesOf(dml).join("\n"), /allow_lossy_rollback is only valid/);
  const grant = configWith({
    "guards/orders-grant.yaml": `operation: grant_revoke
execute_on_allow: true
rules:
  - title: Grant
    applies_to: orders
    actions: [grant]
`,
  });
  assert.equal(issuesOf(grant).join("\n"), "");
  const low = configWith({
    "guards/orders-alter.yaml": `operation: alter
lock_timeout_ms: 99
${SCHEMA_RULE}`,
  });
  assert.match(issuesOf(low).join("\n"), /lock_timeout_ms/);
  const high = configWith({
    "guards/orders-alter.yaml": `operation: alter
lock_timeout_ms: 60001
${SCHEMA_RULE}`,
  });
  assert.match(issuesOf(high).join("\n"), /lock_timeout_ms/);
  const disagree = configWith({
    "guards/orders-alter.yaml": `operation: alter
allow_lossy: true
allow_lossy_rollback: false
${SCHEMA_RULE}`,
  });
  assert.match(issuesOf(disagree).join("\n"), /allow_lossy and allow_lossy_rollback must match/);
  const edge = loadConfig(configWith({
    "guards/orders-alter.yaml": `operation: alter
lock_timeout_ms: 100
${SCHEMA_RULE}`,
    "guards/orders-drop.yaml": `operation: drop
lock_timeout_ms: 60000
rules:
  - title: Drop
    applies_to: scratch_tmp
    actions: [table]
`,
  }));
  assert.equal(edge.guards.find((guard) => guard.name === "orders-alter")?.lockTimeoutMs, 100);
  assert.equal(edge.guards.find((guard) => guard.name === "orders-drop")?.lockTimeoutMs, 60000);
});

test("CLAIX_DDL_DSN expands variables, matches the dialect and redacts the password", () => {
  const password = "ddl-secret-value";
  const env = readEnv({
    ...DB,
    DDL_PASSWORD: password,
    CLAIX_DDL_DSN: "postgres://migrator:${DDL_PASSWORD}@127.0.0.1:5432/app",
  });
  assert.equal(env.ddlDb?.engine, "postgres");
  if (!env.ddlDb || env.ddlDb.engine !== "postgres") throw new Error("ddl dsn");
  assert.equal(env.ddlDb.user, "migrator");
  assert.equal(env.ddlDb.password, password);
  assert.equal(resolveDdlTarget(env)?.settings, env.ddlDb);
  const omitted = readEnv(DB);
  assert.equal(omitted.ddlDb, null);
  assert.equal(resolveDdlTarget(omitted)?.settings, omitted.db);
  const raw = `postgres://migrator:${password}@127.0.0.1:5432/app`;
  assert.equal(maskSecrets(raw).includes(password), false);
  assert.equal(redactConfiguredSecrets(raw, configuredSecrets(env)).includes(password), false);
  assert.throws(
    () => readEnv({ ...DB, CLAIX_DDL_DSN: "mysql://migrator:SuperSecretDdl99@127.0.0.1:3306/app" }),
    (error: unknown) => {
      assert.ok(error instanceof EnvError);
      assert.match(error.message, /mysql/);
      assert.match(error.message, /postgres/);
      assert.equal(error.message.includes("SuperSecretDdl99"), false);
      return true;
    },
  );
  assert.throws(
    () => readEnv({ ...DB, CLAIX_DDL_DSN: "postgres://migrator:${MISSING_DDL_PASSWORD}@127.0.0.1:5432/app" }),
    /MISSING_DDL_PASSWORD/,
  );
});

const FORBIDDEN_SQL = [
  "ALTER SYSTEM SET work_mem = '64MB'",
  "DROP DATABASE app",
  "CREATE ROLE app_admin",
  "GRANT postgres TO app_user",
  "VACUUM orders",
  "ATTACH DATABASE 'other.db' AS other",
  "COPY orders FROM PROGRAM 'cat /tmp/orders.csv'",
  "CREATE FUNCTION f() RETURNS void LANGUAGE plpythonu AS 'return'",
  "CREATE FUNCTION f() RETURNS void LANGUAGE C AS 'f.so', 'f'",
];

test("ddl_forbidden_statement denies cluster, privilege and external-code statements", () => {
  for (const sql of FORBIDDEN_SQL) {
    const hit = ddlForbiddenStatement(sql);
    assert.equal(hit?.code, "ddl_forbidden_statement", sql);
  }
  assert.equal(ddlForbiddenStatement("ALTER TABLE orders DROP COLUMN legacy_note"), null);
  assert.equal(ddlForbiddenStatement("DROP TABLE scratch_tmp"), null);
  assert.equal(ddlForbiddenStatement("GRANT SELECT ON orders TO authenticated"), null);
  assert.equal(ddlForbiddenStatement("CREATE INDEX CONCURRENTLY orders_status ON orders (status)"), null);
  assert.equal(ddlForbiddenStatement("CREATE FUNCTION f() RETURNS void LANGUAGE plpgsql AS $$ begin end $$"), null);
});

function analysis(operation: string, actions: string[], table: string) {
  return { operation, actions, targets: [{ schema: "public", name: table }] };
}

test("ddl_breaks_active_security_policy blocks RLS weakening and referenced columns", () => {
  const uses = collectPolicyUses({
    defaultSchema: "public",
    routes: [{ name: "orders", tables: [{ name: "orders", columns: ["id", "status", "tenant_id"] }] }],
    guards: [{
      name: "orders-update",
      rules: [{ applies_to: ["public.orders"], deny_when: { op: "col", row: "new", column: "status" } }],
    }],
    tenantColumns: [{ routeId: "orders", schema: "public", table: "orders", column: "tenant_id" }],
  });
  const rls = rlsPoliciesFromRows([{
    schemaname: "public",
    tablename: "orders",
    policyname: "orders_tenant",
    qual: "tenant_id = current_setting('app.tenant')",
    with_check: null,
  }]);
  const base = { defaultSchema: "public", uses, rls, selfGuardIds: ["orders-alter"] };
  assert.equal(
    breaksActiveSecurityPolicy({ ...base, sql: "ALTER TABLE orders DISABLE ROW LEVEL SECURITY", analysis: analysis("alter", ["disable_rls"], "orders") })?.code,
    "ddl_breaks_active_security_policy",
  );
  assert.equal(
    breaksActiveSecurityPolicy({ ...base, sql: "ALTER TABLE orders NO FORCE ROW LEVEL SECURITY", analysis: analysis("alter", ["no_force_rls"], "orders") })?.code,
    "ddl_breaks_active_security_policy",
  );
  const dropStatus = breaksActiveSecurityPolicy({
    ...base,
    sql: "ALTER TABLE orders DROP COLUMN status",
    analysis: analysis("alter", ["drop_column"], "orders"),
  });
  assert.equal(dropStatus?.code, "ddl_breaks_active_security_policy");
  assert.match(dropStatus?.reason ?? "", /orders/);
  const renameTenant = breaksActiveSecurityPolicy({
    ...base,
    sql: "ALTER TABLE orders RENAME COLUMN tenant_id TO org_id",
    analysis: analysis("alter", ["rename"], "orders"),
  });
  assert.equal(renameTenant?.code, "ddl_breaks_active_security_policy");
  assert.match(renameTenant?.reason ?? "", /orders/);
  const dropTable = breaksActiveSecurityPolicy({
    ...base,
    sql: "DROP TABLE orders",
    analysis: analysis("drop", ["table"], "orders"),
  });
  assert.equal(dropTable?.code, "ddl_breaks_active_security_policy");
  assert.match(dropTable?.reason ?? "", /Route orders/);
  assert.equal(
    breaksActiveSecurityPolicy({
      ...base,
      sql: "ALTER TABLE orders DROP COLUMN legacy_note",
      analysis: analysis("alter", ["drop_column"], "orders"),
    }),
    null,
  );
  assert.equal(
    breaksActiveSecurityPolicy({
      defaultSchema: "public",
      uses: collectPolicyUses({
        defaultSchema: "public",
        routes: [],
        guards: [{ name: "scratch-drop", rules: [{ applies_to: ["public.scratch_tmp"], deny_when: { op: "lit", type: "boolean", value: true } }] }],
      }),
      rls: [],
      selfGuardIds: ["scratch-drop"],
      sql: "DROP TABLE scratch_tmp",
      analysis: analysis("drop", ["table"], "scratch_tmp"),
    }),
    null,
  );
  const policyOnly = breaksActiveSecurityPolicy({
    defaultSchema: "public",
    uses: [],
    rls,
    selfGuardIds: [],
    sql: "ALTER TABLE orders DROP COLUMN tenant_id",
    analysis: analysis("alter", ["drop_column"], "orders"),
  });
  assert.equal(policyOnly?.code, "ddl_breaks_active_security_policy");
  assert.match(policyOnly?.reason ?? "", /orders_tenant/);
});

const lit = (type: "boolean", value: boolean): Expr => ({ op: "lit", type, value });

function permit(operation: GuardOperation, actions: string[] | null, applies_to: string[]): StoredRule {
  return {
    guardId: "schema",
    guardName: "schema",
    revision: 1,
    operation,
    id: "schema#1",
    executeOnAllow: true,
    rule: {
      title: "schema",
      explanation: "schema",
      applies_to,
      deny_when: lit("boolean", true),
      on_unknown: "deny",
      deny_message: "schema",
      needs_approval_when: null,
      needs_approval_message: null,
      examples: { denied: [], allowed: [] },
      source_text: null,
      effect: "allow",
      actions,
    },
  };
}

test("managed schema checks fence DDL and still do not execute it", async () => {
  const open = async () => {
    throw new Error("structural checks do not open a session");
  };
  const run = (sql: string, rules: StoredRule[], policyUses: import("../src/guard/ddl-policy.ts").PolicyUse[] = []) => check({
    dialect: "postgres",
    sql,
    params: [],
    rules,
    unmatched: "deny",
    sessionSchema: "public",
    now: "2026-12-28T12:00:00.000Z",
    recent: async () => 0,
    open,
    policyUses,
    rlsPolicies: [],
  });
  const forbidden = await run("DROP DATABASE app", [permit("drop", ["database"], ["*"])]);
  assert.equal(forbidden.code, "ddl_forbidden_statement");
  assert.equal(forbidden.allowed, false);
  const weaken = await run("ALTER TABLE orders DISABLE ROW LEVEL SECURITY", [permit("alter", ["disable_rls"], ["public.orders"])]);
  assert.equal(weaken.code, "ddl_breaks_active_security_policy");
  const safeColumn = await run("ALTER TABLE orders DROP COLUMN legacy_note", [permit("alter", ["drop_column"], ["public.orders"])]);
  assert.equal(safeColumn.code, "allowed");
  const safeTable = await run("DROP TABLE scratch_tmp", [permit("drop", ["table"], ["public.scratch_tmp"])]);
  assert.equal(safeTable.code, "allowed");
  const referenced = await run(
    "ALTER TABLE orders DROP COLUMN status",
    [permit("alter", ["drop_column"], ["public.orders"])],
    [{ via: "retrieve", id: "orders", schema: "public", table: "orders", column: "status" }],
  );
  assert.equal(referenced.code, "ddl_breaks_active_security_policy");
  assert.equal(executeOnAllowFor([permit("drop", ["table"], ["public.scratch_tmp"])], "postgres", "drop", "public.scratch_tmp"), true);
  assert.equal(executeOnAllowFor([{ ...permit("drop", ["table"], ["public.scratch_tmp"]), executeOnAllow: undefined }], "postgres", "drop", "public.scratch_tmp"), false);
  const checkOnly = await check({
    dialect: "postgres",
    sql: "ALTER TABLE orders DISABLE ROW LEVEL SECURITY",
    params: [],
    rules: [{ ...permit("alter", ["disable_rls"], ["public.orders"]), executeOnAllow: undefined }],
    unmatched: "deny",
    sessionSchema: "public",
    now: "2026-12-28T12:00:00.000Z",
    recent: async () => 0,
    open,
  });
  assert.equal(checkOnly.code, "allowed");
  const concurrent = await run("CREATE INDEX CONCURRENTLY orders_status ON orders (status)", [permit("create", ["index"], ["public.orders"])]);
  assert.equal(concurrent.code, "allowed");
  assert.equal(concurrent.nonTransactionalDdl, true);
  const grant = await run("GRANT SELECT ON orders TO authenticated", [permit("grant_revoke", ["grant"], ["public.orders"])]);
  assert.equal(grant.code, "allowed");
  const roleGrant = await run("GRANT postgres TO app_user", [permit("grant_revoke", ["grant"], ["*"])]);
  assert.equal(roleGrant.code, "ddl_forbidden_statement");
  const unsafe = await run("CREATE FUNCTION f() RETURNS void LANGUAGE plpythonu AS 'return'", [permit("routine", ["create_function"], ["*"])]);
  assert.equal(unsafe.code, "ddl_forbidden_statement");
  const advisory = await check({
    dialect: "postgres",
    sql: "ALTER TABLE orders DISABLE ROW LEVEL SECURITY",
    params: [],
    rules: [{ ...permit("alter", ["disable_rls"], ["public.orders"]), executeOnAllow: undefined }],
    unmatched: "deny",
    sessionSchema: "public",
    now: "2026-12-28T12:00:00.000Z",
    recent: async () => 0,
    open,
    rlsBridge: true,
  });
  assert.equal(advisory.code, "ddl_breaks_active_security_policy");
  const override = await check({
    dialect: "postgres",
    sql: "ALTER TABLE orders DROP COLUMN legacy_note, DROP COLUMN tenant_id",
    params: [],
    rules: [{ ...permit("alter", ["drop_column"], ["public.orders"]), allowSecurityPolicyMutation: true }],
    unmatched: "deny",
    sessionSchema: "public",
    now: "2026-12-28T12:00:00.000Z",
    recent: async () => 0,
    open,
    policyUses: [{ via: "retrieve", id: "orders", schema: "public", table: "orders", column: "tenant_id" }],
    rlsPolicies: [],
  });
  assert.equal(override.code, "allowed");
  assert.match(override.warnings?.join(" ") ?? "", /tenant_id/);
  const multi = await run(
    "ALTER TABLE orders DROP COLUMN legacy_note, DROP COLUMN tenant_id",
    [permit("alter", ["drop_column"], ["public.orders"])],
    [{ via: "retrieve", id: "orders", schema: "public", table: "orders", column: "tenant_id" }],
  );
  assert.equal(multi.code, "ddl_breaks_active_security_policy");
  const harden = await run("ALTER TABLE orders ENABLE ROW LEVEL SECURITY", [permit("alter", ["enable_rls"], ["public.orders"])]);
  assert.equal(harden.code, "allowed");
  const createPolicy = await run("CREATE POLICY p ON orders USING (true)", [permit("rls_policy", ["create"], ["public.orders"])]);
  assert.equal(createPolicy.code, "allowed");
});

test("public.orders and orders name the same table after schema normalization", () => {
  const hit = breaksActiveSecurityPolicy({
    sql: "ALTER TABLE orders DROP COLUMN tenant_id",
    analysis: analysis("alter", ["drop_column"], "orders"),
    defaultSchema: "public",
    uses: [{ via: "retrieve", id: "orders", schema: "public", table: "orders", column: "tenant_id" }],
    rls: [],
    selfGuardIds: [],
  });
  assert.equal(hit?.code, "ddl_breaks_active_security_policy");
  assert.equal(
    breaksActiveSecurityPolicy({
      sql: "ALTER TABLE orders DROP COLUMN tenant_id",
      analysis: analysis("alter", ["drop_column"], "orders"),
      defaultSchema: "public",
      uses: [{ via: "retrieve", id: "orders", schema: "public", table: "orders", column: "tenant_id" }],
      rls: [],
      selfGuardIds: [],
      allowMutation: true,
    }),
    null,
  );
});

test("ddl_dsn in YAML, same database, and context.close", async () => {
  const dir = configWith({
    "database.yaml": "ddl_dsn: postgres://migrator:yaml-ddl-secret@127.0.0.1:5432/app\n",
  });
  const env = readEnv({ ...DB, CLAIX_CONFIG_DIR: dir }, path.dirname(dir));
  assert.equal(env.ddlDb?.engine, "postgres");
  if (!env.ddlDb || env.ddlDb.engine !== "postgres") throw new Error("yaml ddl");
  assert.equal(env.ddlDb.user, "migrator");
  assert.throws(
    () => readEnv({ ...DB, CLAIX_DDL_DSN: "postgres://migrator:other-secret@127.0.0.1:5432/other" }),
    (error: unknown) => {
      assert.ok(error instanceof EnvError);
      assert.match(error.message, /ddl_target_mismatch/);
      assert.equal(error.message.includes("other-secret"), false);
      return true;
    },
  );
  const { createContext, createLogger } = await import("../src/context.ts");
  const { loadConfig, defaultSchemaFor } = await import("../src/config/index.ts");
  const { Tracer } = await import("../src/trace.ts");
  const live = readEnv(DB);
  const ctx = createContext(live, loadConfig(configWith({}), defaultSchemaFor(live.db)), new Tracer(dir, false, () => {}), createLogger("warn", () => {}));
  assert.equal(typeof ctx.close, "function");
  await ctx.close();
  ctx.approvals.close();
});

function fakePg(opts: { ddl: boolean; database?: string }): DoctorQuery {
  return async (sql) => {
    const q = sql.toLowerCase();
    if (q.includes("version()")) return { rows: [{ v: "PostgreSQL 17", d: opts.database ?? "shop", u: "claix_agent", replica: false, ro: "off" }] };
    if (q.includes("rolsuper")) return { rows: [{ rolsuper: false, rolbypassrls: false, rolcreatedb: false, rolcreaterole: false }] };
    if (q.includes("pg_has_role")) return { rows: [{ m: false }] };
    if (q.includes("has_schema_privilege")) return { rows: opts.ddl ? [{ nspname: "public" }] : [] };
    if (q.includes("count(*)")) return { rows: [{ n: 0 }] };
    return { rows: [] };
  };
}

function doctorPolicies(executeOnAllow: boolean) {
  return {
    retrieveRoutes: [],
    guards: [{
      id: "schema",
      operation: "drop",
      tables: [],
      columns: [],
      reads: [],
      writtenColumns: [],
      executeOnAllow,
      rollback: false,
    }],
    rollback: { allowApply: false },
  };
}

test("doctor keeps role_can_ddl as a warning when no managed DDL guard is active", async () => {
  const report = await runDoctor({
    dialect: "postgres",
    query: fakePg({ ddl: true }),
    defaultSchema: "public",
    policies: doctorPolicies(false),
  });
  const finding = report.findings.find((item) => item.code === "role_can_ddl");
  assert.equal(finding?.severity, "warn");
  assert.match(finding?.message ?? "", /Guard never needs DDL/);
});

test("doctor treats one-DSN managed DDL as advisory and warns when the role cannot DDL", async () => {
  const allowed = await runDoctor({
    dialect: "postgres",
    query: fakePg({ ddl: true }),
    defaultSchema: "public",
    policies: doctorPolicies(true),
  });
  const info = allowed.findings.find((item) => item.code === "role_can_ddl");
  assert.equal(info?.severity, "info");
  assert.match(info?.message ?? "", /CLAIX_DDL_DSN/);
  assert.equal(allowed.findings.some((item) => item.code === "role_can_ddl" && item.severity === "warn"), false);
  const missing = await runDoctor({
    dialect: "postgres",
    query: fakePg({ ddl: false }),
    defaultSchema: "public",
    policies: doctorPolicies(true),
  });
  const warn = missing.findings.find((item) => item.code === "ddl_role_missing_privileges");
  assert.equal(warn?.severity, "warn");
});

test("doctor with ddl_dsn checks both roles, the same database and DDL privilege", async () => {
  const isolated = await runDoctor({
    dialect: "postgres",
    query: fakePg({ ddl: false, database: "shop" }),
    defaultSchema: "public",
    policies: doctorPolicies(true),
    ddlRole: { ddl: "CREATE on schema public", database: "shop", superuser: null, bypassRls: false },
  });
  assert.equal(isolated.findings.some((item) => item.code === "role_can_ddl"), false);
  assert.equal(isolated.findings.some((item) => item.code === "ddl_role_missing_privileges"), false);
  const agentCanDdl = await runDoctor({
    dialect: "postgres",
    query: fakePg({ ddl: true, database: "shop" }),
    defaultSchema: "public",
    policies: doctorPolicies(true),
    ddlRole: { ddl: "CREATE on schema public", database: "shop", superuser: null, bypassRls: false },
  });
  const warn = agentCanDdl.findings.find((item) => item.code === "role_can_ddl");
  assert.equal(warn?.severity, "warn");
  assert.match(warn?.message ?? "", /must not have DDL/);
  const ddlMissing = await runDoctor({
    dialect: "postgres",
    query: fakePg({ ddl: false, database: "shop" }),
    defaultSchema: "public",
    policies: doctorPolicies(true),
    ddlRole: { ddl: null, database: "shop", superuser: null, bypassRls: false },
  });
  assert.equal(ddlMissing.findings.find((item) => item.code === "ddl_role_missing_privileges")?.severity, "warn");
  const mismatch = await runDoctor({
    dialect: "postgres",
    query: fakePg({ ddl: false, database: "shop" }),
    defaultSchema: "public",
    policies: doctorPolicies(true),
    ddlRole: { ddl: "CREATE on schema public", database: "other", superuser: "SUPERUSER", bypassRls: true },
  });
  assert.equal(mismatch.findings.find((item) => item.code === "ddl_dsn_database_mismatch")?.severity, "error");
  assert.equal(mismatch.findings.some((item) => item.code === "role_is_superuser" && /CLAIX_DDL_DSN/.test(item.message)), true);
  assert.equal(mismatch.findings.some((item) => item.code === "role_bypasses_rls" && /CLAIX_DDL_DSN/.test(item.message)), true);
});

test("routine guards accept allow_security_policy_mutation", () => {
  const dir = configWith({
    "guards/create-fn.yaml": `operation: routine
execute_on_allow: true
allow_security_policy_mutation: true
rules:
  - title: Create functions
    applies_to: "*"
    actions: [create_function]
`,
  });
  assert.equal(loadConfig(dir).guards[0]?.allowSecurityPolicyMutation, true);
});

test("SECURITY DEFINER is denied unless the routine guard allows policy mutation", async () => {
  const open = async () => {
    throw new Error("structural checks do not open a session");
  };
  const denied = await check({
    dialect: "postgres",
    sql: "CREATE FUNCTION f() RETURNS void LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1 $$",
    params: [],
    rules: [permit("routine", ["create_function", "security_definer"], ["*"])],
    unmatched: "deny",
    sessionSchema: "public",
    now: "2026-12-28T12:00:00.000Z",
    recent: async () => 0,
    open,
  });
  assert.equal(denied.code, "ddl_breaks_active_security_policy");
  const allowed = await check({
    dialect: "postgres",
    sql: "CREATE FUNCTION f() RETURNS void LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1 $$",
    params: [],
    rules: [{ ...permit("routine", ["create_function", "security_definer"], ["*"]), allowSecurityPolicyMutation: true }],
    unmatched: "deny",
    sessionSchema: "public",
    now: "2026-12-28T12:00:00.000Z",
    recent: async () => 0,
    open,
  });
  assert.equal(allowed.code, "allowed", allowed.reason);
  assert.match(allowed.warnings?.join(" ") ?? "", /SECURITY DEFINER/);
});

test("EXECUTE AS and a foreign DEFINER use the same policy brake", async () => {
  const open = async () => {
    throw new Error("closed");
  };
  const mssql = await check({
    dialect: "sqlserver",
    sql: "CREATE PROCEDURE dbo.p WITH EXECUTE AS OWNER AS BEGIN SELECT 1 END",
    params: [],
    rules: [permit("routine", ["create_procedure", "security_definer"], ["*"])],
    unmatched: "deny",
    sessionSchema: "dbo",
    now: "2026-12-28T12:00:00.000Z",
    recent: async () => 0,
    open,
  });
  assert.equal(mssql.code, "ddl_breaks_active_security_policy");
  const mysql = await check({
    dialect: "mysql",
    sql: "CREATE DEFINER = 'root'@'%' FUNCTION f() RETURNS INT DETERMINISTIC RETURN 1",
    params: [],
    rules: [permit("routine", ["create_function", "security_definer"], ["*"])],
    unmatched: "deny",
    sessionSchema: "shop",
    now: "2026-12-28T12:00:00.000Z",
    recent: async () => 0,
    open,
  });
  assert.equal(mysql.code, "ddl_breaks_active_security_policy");
});

test("multi-object DROP checks every protected table", async () => {
  const hit = breaksActiveSecurityPolicy({
    sql: "DROP TABLE scratch_tmp, orders",
    analysis: { operation: "drop", actions: ["table"], targets: [{ schema: "public", name: "scratch_tmp" }, { schema: "public", name: "orders" }] },
    defaultSchema: "public",
    uses: [{ via: "retrieve", id: "orders", schema: "public", table: "orders", column: null }],
    rls: [],
    selfGuardIds: [],
  });
  assert.equal(hit?.code, "ddl_breaks_active_security_policy");
  const truncate = breaksActiveSecurityPolicy({
    sql: "TRUNCATE scratch_tmp, orders",
    analysis: { operation: "truncate", actions: ["truncate"], targets: [{ schema: "public", name: "scratch_tmp" }, { schema: "public", name: "orders" }] },
    defaultSchema: "public",
    uses: [{ via: "retrieve", id: "orders", schema: "public", table: "orders", column: null }],
    rls: [],
    selfGuardIds: [],
  });
  assert.equal(truncate?.code, "ddl_breaks_active_security_policy");
});

test("GRANT ALL TABLES IN SCHEMA is denied when Retrieve reads that schema", async () => {
  const open = async () => {
    throw new Error("closed");
  };
  const denied = await check({
    dialect: "postgres",
    sql: "GRANT SELECT ON ALL TABLES IN SCHEMA public TO app",
    params: [],
    rules: [permit("grant_revoke", ["grant", "grant_all"], ["*"])],
    unmatched: "deny",
    sessionSchema: "public",
    now: "2026-12-28T12:00:00.000Z",
    recent: async () => 0,
    open,
    policyUses: [{ via: "retrieve", id: "orders", schema: "public", table: "orders", column: null }],
    rlsPolicies: [],
  });
  assert.equal(denied.code, "ddl_breaks_active_security_policy");
});
