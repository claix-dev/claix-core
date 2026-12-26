// claix doctor: pure pieces (SHOW GRANTS parser, remediation quoting, policy mapping,
// portability) and the CLI contract (exit codes, --json).
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";
import {
  hasColumnPrivilege,
  hasGlobalPrivilege,
  hasTablePrivilege,
  parseShowGrants,
} from "../src/doctor/dialects/mysql-grants.ts";
import { doctorExitCode, runDoctor } from "../src/doctor/engine.ts";
import { doctorPolicies, expressionColumns } from "../src/doctor/policies.ts";
import { grantSequenceSql, grantSql, orderRemediation, quoteIdent, revokeSql, splitGrantee } from "../src/doctor/remediation.ts";
import type { DoctorQuery } from "../src/doctor/types.ts";

test("SHOW GRANTS parser reads MySQL 8 grants at every level", () => {
  const parsed = parseShowGrants([
    "GRANT USAGE ON *.* TO `claix_agent`@`%`",
    "GRANT SELECT, UPDATE (`status`, `notes`) ON `shop`.`orders` TO `claix_agent`@`%`",
    "GRANT SELECT ON `shop`.* TO `claix_agent`@`%`",
    "GRANT `reader`@`%` TO `claix_agent`@`%`",
  ], "shop");
  assert.equal(parsed.unparsed.length, 0);
  assert.deepEqual(parsed.roles, ["reader"]);
  assert.equal(hasTablePrivilege(parsed, "shop", "orders", "SELECT"), true, "schema-wide grant");
  assert.equal(hasTablePrivilege(parsed, "shop", "orders", "UPDATE"), false, "column grant is not table-wide");
  assert.equal(hasColumnPrivilege(parsed, "shop", "orders", "status", "UPDATE"), true);
  assert.equal(hasColumnPrivilege(parsed, "shop", "orders", "amount", "UPDATE"), false);
  assert.equal(hasTablePrivilege(parsed, "other", "orders", "SELECT"), false);
  assert.equal(hasGlobalPrivilege(parsed, "SUPER"), false);
});

test("SHOW GRANTS parser reads MariaDB grants, ALL PRIVILEGES, GRANT OPTION and escaped names", () => {
  const parsed = parseShowGrants([
    "GRANT ALL PRIVILEGES ON *.* TO `root`@`localhost` IDENTIFIED BY PASSWORD '*xxx' WITH GRANT OPTION",
    "GRANT SELECT, INSERT ON `sh``op`.`we``ird` TO 'app'@'172.18.0.1'",
    "GRANT `app_role` TO `app`@`172.18.0.1`",
  ]);
  assert.equal(parsed.unparsed.length, 0);
  assert.equal(hasGlobalPrivilege(parsed, "SUPER"), true, "ALL PRIVILEGES covers SUPER");
  assert.equal(parsed.grants[0].grantOption, true);
  assert.equal(hasTablePrivilege(parsed, "sh`op", "we`ird", "INSERT"), true);
  assert.deepEqual(parsed.roles, ["app_role"]);
  assert.deepEqual(splitGrantee("claix_agent@172.18.0.1"), { user: "claix_agent", host: "172.18.0.1" });
});

test("remediation quotes reserved words and odd identifiers on every server dialect", () => {
  const pg = { dialect: "postgres" as const, user: "claix_agent" };
  assert.equal(grantSql(pg, "SELECT", "public", "order"), 'GRANT SELECT ON "public"."order" TO "claix_agent";');
  assert.equal(grantSql(pg, "UPDATE", "public", 'we"ird', ["user", "a b"]), 'GRANT UPDATE ("user", "a b") ON "public"."we""ird" TO "claix_agent";');
  const my = { dialect: "mariadb" as const, user: "claix_agent", grantee: "claix_agent@%" };
  assert.equal(grantSql(my, "UPDATE", "shop", "group", ["status"]), "GRANT UPDATE (`status`) ON `shop`.`group` TO 'claix_agent'@'%';");
  assert.equal(grantSql({ ...my, grantee: "o'brien@localhost" }, "DELETE", "shop", "orders"), "GRANT DELETE ON `shop`.`orders` TO 'o\\'brien'@'localhost';");
  const ms = { dialect: "sqlserver" as const, user: "claix_agent" };
  assert.equal(grantSql(ms, "INSERT", "dbo", "user", ["id"]), "GRANT INSERT ON OBJECT::[dbo].[user] TO [claix_agent];", "SQL Server has no column INSERT");
  assert.equal(grantSql(ms, "SELECT", "dbo", "order", ["a]b"]), "GRANT SELECT ([a]]b]) ON OBJECT::[dbo].[order] TO [claix_agent];");
  assert.equal(grantSequenceSql(pg, "public.orders_id_seq"), 'GRANT USAGE, SELECT ON SEQUENCE public.orders_id_seq TO "claix_agent";');
  assert.equal(quoteIdent("mysql", "a`b"), "`a``b`");
  const ordered = orderRemediation([revokeSql(pg, "DELETE", "public", "t"), 'GRANT SELECT ON "public"."t" TO "claix_agent";', 'GRANT SELECT ON "public"."t" TO "claix_agent";']);
  assert.equal(ordered.length, 2);
  assert.ok(ordered[0].startsWith("GRANT") && ordered[1].startsWith("-- Optional hardening: REVOKE"));
});

test("policy mapping collects tables, read columns and written names without pinning UPDATE", () => {
  const columns = expressionColumns({ op: "and", args: [{ op: "written", column: "status" }, { op: "eq", left: { op: "col", row: "old", column: "amount" }, right: { op: "lit" } }] });
  assert.deepEqual([...columns.read].sort(), ["amount", "status"]);
  assert.deepEqual([...columns.written], ["status"]);
  const policies = doctorPolicies({
    routes: [{ name: "r", tables: [{ name: "public.orders", columns: [{ name: "id" }] }] }] as never,
    guards: [{
      name: "g", operation: "update", enabled: true, executeOnAllow: true, rollbackEnabled: true,
      rules: [{ rule: { applies_to: ["public.orders"], deny_when: { op: "written", column: "status" }, needs_approval_when: null } }],
    }] as never,
    rollback: { allowApply: false },
  });
  assert.deepEqual(policies.guards[0].writtenColumns, ["status"]);
  assert.deepEqual(policies.guards[0].columns, ["status"]);
  assert.deepEqual(policies.retrieveRoutes[0].tables[0].columns, ["id"]);
});

/** PostgreSQL catalog that grants SELECT on every column and UPDATE only on the named columns. */
function fakePostgresColumnUpdate(updateColumns: string[] = ["status"]): DoctorQuery {
  const updatable = new Set(updateColumns.map((column) => column.toLowerCase()));
  const byAttnum: Record<number, string> = { 1: "id", 2: "status", 3: "amount" };
  return async (sql, params = []) => {
    const text = sql.trim();
    if (/version\(\)/.test(text)) return { rows: [{ v: "PostgreSQL 16", d: "shop", u: "claix_e2e_ro", replica: false, ro: "off" }] };
    if (/from pg_roles where rolname = current_user/.test(text)) return { rows: [{ rolsuper: false, rolbypassrls: false, rolcreatedb: false, rolcreaterole: false }] };
    if (/pg_has_role/.test(text)) return { rows: [] };
    if (/has_schema_privilege/.test(text) && /CREATE/.test(text)) return { rows: [] };
    if (/count\(\*\)::int as n from pg_class/.test(text)) return { rows: [{ n: 0 }] };
    if (/from pg_class c join pg_namespace n/.test(text) && /c\.relname = \$2/.test(text)) {
      const table = String(params[1] ?? "");
      return { rows: table === "orders" ? [{ oid: 42, nsp: 2200 }] : [] };
    }
    if (/relkind, relrowsecurity/.test(text)) return { rows: [{ relkind: "r", relrowsecurity: false }] };
    if (/a\.attname, a\.attidentity, a\.attgenerated/.test(text)) {
      return { rows: [
        { attname: "id", attidentity: "", attgenerated: "", def: "nextval('orders_id_seq'::regclass)" },
        { attname: "status", attidentity: "", attgenerated: "", def: null },
        { attname: "amount", attidentity: "", attgenerated: "", def: null },
      ] };
    }
    if (/i\.indisprimary/.test(text)) return { rows: [{ attname: "id" }] };
    if (/pg_constraint/.test(text) || /pg_trigger/.test(text)) return { rows: [] };
    if (/pg_get_serial_sequence/.test(text)) return { rows: [{ s: "public.orders_id_seq" }] };
    if (/to_regclass/.test(text)) return { rows: [{ oid: 99 }] };
    if (/has_sequence_privilege/.test(text)) return { rows: [{ ok: true }] };
    if (/has_schema_privilege/.test(text)) return { rows: [{ ok: true }] };
    if (/has_table_privilege/.test(text)) return { rows: [{ ok: String(params[1]) === "SELECT" }] };
    if (/attname, attnum/.test(text)) return { rows: [{ attname: "id", n: 1 }, { attname: "status", n: 2 }, { attname: "amount", n: 3 }] };
    if (/has_column_privilege/.test(text)) {
      const attnum = Number(params[1]);
      const priv = String(params[2]);
      if (priv === "SELECT") return { rows: [{ ok: true }] };
      if (priv === "UPDATE") return { rows: [{ ok: updatable.has(byAttnum[attnum] ?? "") }] };
      return { rows: [{ ok: false }] };
    }
    if (/from pg_class c join pg_namespace n/.test(text) && /limit /.test(text)) return { rows: [] };
    return { rows: [] };
  };
}

const updateGuardPolicies = () => doctorPolicies({
  routes: [{ name: "orders", tables: [{ name: "public.orders", columns: [{ name: "id" }, { name: "status" }] }] }] as never,
  guards: [{
    name: "orders-update", operation: "update", enabled: true, executeOnAllow: true, rollbackEnabled: false,
    rules: [{
      rule: {
        applies_to: ["public.orders"],
        deny_when: {
          op: "and",
          args: [
            { op: "eq", left: { op: "col", row: "old", column: "amount" }, right: { op: "lit" } },
            { op: "eq", left: { op: "col", row: "new", column: "status" }, right: { op: "lit" } },
            { op: "changed", column: "status" },
            { op: "written", column: "status" },
          ],
        },
      },
    }],
  }] as never,
  rollback: { allowApply: false },
});

test("UPDATE execute_on_allow accepts column-level UPDATE on the write columns named by the rule", async () => {
  const mapped = updateGuardPolicies();
  assert.deepEqual(mapped.guards[0].columns.sort(), ["amount", "status"]);
  assert.deepEqual(mapped.guards[0].writtenColumns, ["status"]);
  const report = await runDoctor({
    dialect: "postgres",
    query: fakePostgresColumnUpdate(["status"]),
    defaultSchema: "public",
    policies: mapped,
  });
  assert.equal(report.summary.errors, 0, JSON.stringify(report.findings));
  const info = report.findings.find((finding) => finding.code === "column_scoped_update_privilege");
  assert.ok(info, JSON.stringify(report.findings));
  assert.equal(info?.severity, "info");
  assert.match(info!.message, /status/);
  assert.ok(!report.findings.some((finding) => finding.code === "missing_retrieve_select" || finding.code === "missing_guard_preflight_select"));
  assert.ok(!report.remediation_sql.some((line) => /^GRANT UPDATE ON /.test(line)), "column UPDATE on the write column must not ask to open the table");
});

test("UPDATE execute_on_allow errors when a referenced write column lacks UPDATE, and remediates that column", async () => {
  const report = await runDoctor({
    dialect: "postgres",
    query: fakePostgresColumnUpdate(["amount"]),
    defaultSchema: "public",
    policies: updateGuardPolicies(),
  });
  const errors = report.findings.filter((finding) => finding.severity === "error");
  assert.equal(errors.length, 1, JSON.stringify(report.findings));
  assert.equal(errors[0].code, "missing_execute_privilege");
  assert.match(errors[0].message, /UPDATE \(status\)/);
  assert.deepEqual(report.remediation_sql.filter((line) => !line.startsWith("--")), [
    'GRANT UPDATE ("status") ON "public"."orders" TO "claix_e2e_ro";',
  ]);
});

test("UPDATE execute_on_allow errors when the role has UPDATE on no column of the table", async () => {
  const report = await runDoctor({
    dialect: "postgres",
    query: fakePostgresColumnUpdate([]),
    defaultSchema: "public",
    policies: updateGuardPolicies(),
  });
  const errors = report.findings.filter((finding) => finding.severity === "error");
  assert.equal(errors[0]?.code, "missing_execute_privilege", JSON.stringify(report.findings));
  assert.deepEqual(report.remediation_sql.filter((line) => !line.startsWith("--")), [
    'GRANT UPDATE ("status") ON "public"."orders" TO "claix_e2e_ro";',
  ]);
});

test("the portable doctor core never imports the filesystem or a Node driver", () => {
  const dir = path.resolve("src/doctor");
  const files = ["types.ts", "engine.ts", "remediation.ts", "policies.ts", "format.ts", "fk-indexes.ts",
    ...readdirSync(path.join(dir, "dialects")).map((name) => `dialects/${name}`)];
  assert.ok(files.includes("dialects/mysql-grants.ts"));
  for (const file of files) {
    const source = readFileSync(path.join(dir, file), "utf8");
    for (const match of source.matchAll(/from\s+["']([^"']+)["']/g)) {
      const spec = match[1];
      assert.ok(spec.startsWith("./") || spec.startsWith("../"), `${file} imports ${spec}`);
      const target = path.resolve(path.dirname(path.join(dir, file)), spec);
      assert.ok(target.startsWith(dir), `${file} imports ${spec} outside src/doctor`);
    }
  }
});

/** Minimal fake server: answers the queries each dialect sends, from a table map. */
function fakeSqlite(): DoctorQuery {
  return async (sql) => {
    const text = sql.trim();
    if (/sqlite_version/.test(text)) return { rows: [{ v: "3.45.0" }] };
    if (/PRAGMA query_only/i.test(text)) return { rows: [{ query_only: 1 }] };
    if (/PRAGMA journal_mode/i.test(text)) return { rows: [{ journal_mode: "delete" }] };
    if (/pragma_database_list/.test(text)) return { rows: [{ f: "/tmp/x.db" }] };
    if (/sqlite_master where name = 'orders'/.test(text)) return { rows: [{ type: "table" }] };
    if (/sqlite_master where name = 'nopk'/.test(text)) return { rows: [{ type: "table" }] };
    if (/table_xinfo\("orders"\)/.test(text)) return { rows: [{ name: "id", pk: 1, dflt_value: null, hidden: 0 }, { name: "status", pk: 0, dflt_value: null, hidden: 0 }] };
    if (/table_xinfo\("nopk"\)/.test(text)) return { rows: [{ name: "v", pk: 0, dflt_value: null, hidden: 0 }] };
    return { rows: [] };
  };
}

/** MySQL catalog where TRIGGER lists `refunds` but SELECT is missing, so columns stay hidden. */
function fakeMysqlHiddenRefunds(): DoctorQuery {
  return async (sql, params = []) => {
    const text = sql.trim().toLowerCase();
    const table = String(params[1] ?? "");
    if (text.includes("version()")) return { rows: [{ v: "8.4.0" }] };
    if (text.includes("current_user()")) return { rows: [{ u: "claix_agent@%", d: "shop" }] };
    if (text === "show grants") {
      return { rows: [
        { "Grants for claix_agent@%": "GRANT PROCESS, TRIGGER ON *.* TO `claix_agent`@`%`" },
        { "Grants for claix_agent@%": "GRANT SELECT ON `shop`.`orders` TO `claix_agent`@`%`" },
      ] };
    }
    if (text.includes("current_role()")) return { rows: [{ r: "NONE" }] };
    if (text.includes("super_read_only") || text.includes("read_only")) return { rows: [{ Variable_name: "read_only", Value: "OFF" }] };
    if (text.includes("lower_case_table_names")) return { rows: [{ Variable_name: "lower_case_table_names", Value: "0" }] };
    if (text.includes("information_schema.tables") && text.includes("table_name")) {
      return { rows: table === "orders" || table === "refunds" ? [{ table_type: "BASE TABLE" }] : [] };
    }
    if (text.includes("information_schema.columns")) {
      if (table === "orders") return { rows: [{ column_name: "id", extra: "", column_default: null }, { column_name: "status", extra: "", column_default: null }] };
      return { rows: [] };
    }
    if (text.includes("key_column_usage") && text.includes("primary")) {
      return { rows: table === "orders" ? [{ column_name: "id" }] : [] };
    }
    return { rows: [] };
  };
}

test("MySQL doctor treats a visible table with hidden columns as missing SELECT", async () => {
  const report = await runDoctor({
    dialect: "mysql",
    query: fakeMysqlHiddenRefunds(),
    defaultSchema: "shop",
    policies: {
      retrieveRoutes: [],
      guards: [{
        id: "g", operation: "update", tables: ["shop.orders"], columns: [], reads: [], writtenColumns: [],
        executeOnAllow: false, rollback: true, invariantTables: ["refunds"],
      }],
      rollback: { allowApply: false },
    },
  });
  assert.ok(report.findings.some((finding) => finding.code === "missing_rollback_invariant_select"), JSON.stringify(report.findings));
});

test("engine reports a missing column, a missing table and a rollback table without a primary key", async () => {
  const report = await runDoctor({
    dialect: "sqlite",
    query: fakeSqlite(),
    defaultSchema: "main",
    policies: {
      retrieveRoutes: [{ id: "r", tables: [{ name: "main.orders", columns: ["id", "ghost"] }, { name: "main.gone", columns: ["id"] }] }],
      guards: [{ id: "g", operation: "delete", tables: ["main.nopk"], columns: [], reads: [], writtenColumns: [], executeOnAllow: false, rollback: true }],
      rollback: { allowApply: false },
    },
  });
  const codes = report.findings.filter((finding) => finding.severity === "error").map((finding) => finding.code).sort();
  assert.deepEqual(codes, ["missing_rollback_pk", "missing_target_column", "missing_target_table"]);
  assert.equal(report.ok, false);
  assert.equal(doctorExitCode(report, false), 1);
});

test("exit codes: 0 clean, 2 warnings only with --strict", () => {
  const base = { ok: true, connection: {} as never, findings: [], remediation_sql: [] };
  assert.equal(doctorExitCode({ ...base, summary: { errors: 0, warnings: 0, infos: 0, checked_routes: 0, checked_guards: 0 } }, true), 0);
  assert.equal(doctorExitCode({ ...base, summary: { errors: 0, warnings: 1, infos: 0, checked_routes: 0, checked_guards: 0 } }, false), 0);
  assert.equal(doctorExitCode({ ...base, summary: { errors: 0, warnings: 1, infos: 0, checked_routes: 0, checked_guards: 0 } }, true), 2);
});

function sqliteProject(options: { pk: boolean; execute: boolean; readOnlyDir?: boolean }) {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-doctor-"));
  const dbFile = path.join(dir, "app.sqlite");
  const db = new DatabaseSync(dbFile);
  db.exec(`create table orders (${options.pk ? "id integer primary key," : ""} status text not null); insert into orders (status) values ('open');`);
  db.close();
  const config = path.join(dir, "claix");
  mkdirSync(path.join(config, "guards"), { recursive: true });
  mkdirSync(path.join(config, "routes"), { recursive: true });
  writeFileSync(path.join(config, "routes", "orders.yaml"), "tables:\n  - name: orders\n    columns: [id, status]\n".replace(options.pk ? "" : "id, ", ""));
  writeFileSync(path.join(config, "guards", "orders-update.yaml"), `
operation: update
rollback: true
execute_on_allow: ${options.execute}
rules:
  - title: Status may change
    applies_to: orders
    effect: allow
    allow_when: { op: lit, type: boolean, value: true }
    deny_message: no
`);
  return { dir, dbFile, config };
}

function runCli(project: { dbFile: string; config: string }, args: string[]) {
  return spawnSync(process.execPath, ["--import", "tsx", path.resolve("src/cli.ts"), "doctor", ...args], {
    encoding: "utf8",
    env: {
      ...process.env,
      CLAIX_API_KEY: "doctor-test-key-0123456789",
      CLAIX_CONFIG_DIR: project.config,
      CLAIX_DATA_DIR: path.join(project.config, "..", "data"),
      CLAIX_DB_ENGINE: "sqlite",
      CLAIX_DB_PATH: project.dbFile,
      CLAIX_DB_HOST: "", CLAIX_DB_NAME: "", CLAIX_DB_USER: "",
    },
  });
}

test("SQLite: a clean check-only project exits 0 and --json prints only the report", () => {
  const project = sqliteProject({ pk: true, execute: false });
  const plain = runCli(project, []);
  assert.equal(plain.status, 0, plain.stdout + plain.stderr);
  assert.match(plain.stdout, /\[OK\] no errors, no warnings/);
  const json = runCli(project, ["--json"]);
  assert.equal(json.status, 0, json.stderr);
  const report = JSON.parse(json.stdout);
  assert.equal(report.summary.errors, 0);
  assert.equal(report.connection.dialect, "sqlite");
  assert.ok(!json.stdout.includes("doctor-test-key"), "no secret in the output");
});

test("SQLite: execute_on_allow without a primary key is execute_on_allow_requires_pk", () => {
  const project = sqliteProject({ pk: false, execute: true });
  const run = runCli(project, ["--json"]);
  assert.equal(run.status, 1, run.stdout + run.stderr);
  const report = JSON.parse(run.stdout);
  assert.ok(report.findings.some((finding: { code: string }) => finding.code === "execute_on_allow_requires_pk"), run.stdout);
});

test("SQLite: rollback on a table without a primary key is an error (exit 1)", () => {
  const project = sqliteProject({ pk: false, execute: false });
  const run = runCli(project, ["--json"]);
  assert.equal(run.status, 1, run.stdout + run.stderr);
  const report = JSON.parse(run.stdout);
  assert.ok(report.findings.some((finding: { code: string }) => finding.code === "missing_rollback_pk"), run.stdout);
});

test("SQLite: execute_on_allow on a read-only file or directory is an error", async () => {
  const policies = {
    retrieveRoutes: [],
    guards: [{ id: "g", operation: "update", tables: ["main.orders"], columns: [], reads: [], writtenColumns: [], executeOnAllow: true, rollback: false }],
    rollback: { allowApply: false },
  };
  const facts = { path: "/srv/app.sqlite", memory: false, readOnlyUri: false, fileWritable: true, directoryWritable: true };
  const clean = await runDoctor({ dialect: "sqlite", query: fakeSqlite(), defaultSchema: "main", policies, sqliteFileCheck: () => facts });
  assert.equal(clean.summary.errors, 0, JSON.stringify(clean.findings));
  assert.ok(clean.findings.some((finding) => finding.code === "sqlite_journal_not_wal"), "journal_mode delete warns when writes are on");
  const ro = await runDoctor({ dialect: "sqlite", query: fakeSqlite(), defaultSchema: "main", policies, sqliteFileCheck: () => ({ ...facts, readOnlyUri: true }) });
  assert.ok(ro.findings.some((finding) => finding.code === "sqlite_read_only_uri" && finding.severity === "error"));
  const dir = await runDoctor({ dialect: "sqlite", query: fakeSqlite(), defaultSchema: "main", policies, sqliteFileCheck: () => ({ ...facts, directoryWritable: false }) });
  assert.ok(dir.findings.some((finding) => finding.code === "sqlite_directory_not_writable" && finding.severity === "error"));
  assert.equal(doctorExitCode(dir, false), 1);
});

test("SQLite CLI: --strict exits 2 when only warnings remain", () => {
  const project = sqliteProject({ pk: true, execute: true });
  const plain = runCli(project, ["--json"]);
  const report = JSON.parse(plain.stdout);
  assert.equal(report.summary.errors, 0, plain.stdout);
  assert.ok(report.summary.warnings > 0, "journal_mode delete is a warning");
  assert.equal(plain.status, 0);
  assert.equal(runCli(project, ["--strict"]).status, 2);
});

function runDoctorCli(env: Record<string, string>, args: string[]) {
  return spawnSync(process.execPath, ["--import", "tsx", path.resolve("src/cli.ts"), "doctor", ...args], {
    encoding: "utf8",
    env: { ...process.env, CLAIX_API_KEY: "doctor-test-key-0123456789", ...env },
  });
}

test("doctor --json stays parseable when YAML is invalid and never prints the password", () => {
  const project = sqliteProject({ pk: true, execute: false });
  writeFileSync(path.join(project.config, "guards", "broken.yaml"), "operation: [\n");
  const secret = "yaml-fail-password-xyz";
  const run = runDoctorCli({
    CLAIX_CONFIG_DIR: project.config,
    CLAIX_DATA_DIR: path.join(project.config, "..", "data"),
    CLAIX_DB_ENGINE: "sqlite",
    CLAIX_DB_PATH: project.dbFile,
    CLAIX_DB_PASSWORD: secret,
    CLAIX_DB_HOST: "", CLAIX_DB_NAME: "", CLAIX_DB_USER: "",
  }, ["--json"]);
  assert.equal(run.status, 1, run.stdout + run.stderr);
  const report = JSON.parse(run.stdout);
  assert.equal(report.ok, false);
  assert.equal(report.error.code, "invalid_config");
  assert.ok(Array.isArray(report.findings) && report.findings[0].severity === "error");
  assert.ok(!run.stdout.includes(secret) && !run.stderr.includes(secret));
});

test("doctor --json stays parseable when the database port is closed and masks the DSN password", () => {
  const project = sqliteProject({ pk: true, execute: false });
  const secret = "closed-port-password-xyz";
  const run = runDoctorCli({
    CLAIX_CONFIG_DIR: project.config,
    CLAIX_DATA_DIR: path.join(project.config, "..", "data"),
    CLAIX_DB_ENGINE: "postgres",
    CLAIX_DB_HOST: "127.0.0.1",
    CLAIX_DB_PORT: "1",
    CLAIX_DB_NAME: "shop",
    CLAIX_DB_USER: "claix_agent",
    CLAIX_DB_PASSWORD: secret,
    CLAIX_DB_SSL: "disable",
    CLAIX_DB_PATH: "",
  }, ["--json"]);
  assert.equal(run.status, 1, run.stdout + run.stderr);
  const report = JSON.parse(run.stdout);
  assert.equal(report.ok, false);
  assert.equal(report.error.code, "connection_failed");
  assert.equal(typeof report.error.message, "string");
  const dumped = `${run.stdout}\n${run.stderr}`;
  assert.ok(!dumped.includes(secret), dumped);
  assert.ok(!/postgres:\/\/[^:]+:[^@]+@/.test(dumped), dumped);
});