// claix doctor on SQL Server without a server: a fake driver that enforces the real
// driver contract. src/db/sqlserver.ts `query(sql)` takes ONE argument (no bound
// parameters), returns [rows], and bits arrive as booleans or 0/1.
import assert from "node:assert/strict";
import test from "node:test";
import { runDoctor } from "../src/doctor/engine.ts";
import type { DoctorQuery } from "../src/doctor/types.ts";

type Options = { alter?: boolean; insert?: boolean; delete?: boolean; update?: boolean; identity?: boolean; admin?: boolean };

/** Mirrors SqlServerConnection.query: exactly one string argument. */
function fakeSqlServer(options: Options = {}) {
  const seen: string[] = [];
  const query: DoctorQuery = async (...args: unknown[]) => {
    assert.equal(args.length, 1, `SQL Server driver query takes only sql, got ${args.length} arguments`);
    const sql = args[0] as string;
    assert.equal(typeof sql, "string");
    assert.doesNotMatch(sql, /@p\d|\?\s*(,|\)|$)|\$\d/, `no placeholder may reach the SQL Server driver: ${sql}`);
    seen.push(sql);
    const rows = (list: Record<string, unknown>[]) => ({ rows: list });
    if (/@@VERSION/.test(sql)) {
      return rows([{ v: "Microsoft SQL Server 2022 (RTM)\nCopyright", d: "shop", u: "claix_agent", login: "claix_login", upd: "READ_WRITE" }]);
    }
    const role = /IS_(?:SRVROLEMEMBER|MEMBER)\(N'([a-z_]+)'\)/.exec(sql);
    if (role) return rows([{ ok: options.admin && role[1] === "db_owner" ? 1 : 0 }]);
    const perm = /HAS_PERMS_BY_NAME\((NULL|N'[^']*'), N'(\w+)', N'([\w ]+)'(?:, N'([^']*)', N'COLUMN')?\)/.exec(sql);
    if (perm) {
      const [, securable, klass, permission, column] = perm;
      if (klass === "DATABASE") return rows([{ ok: permission === "CONTROL" ? false : false }]);
      if (securable.includes("customers")) return rows([{ ok: permission === "SELECT" }]);
      if (!securable.includes("orders")) return rows([{ ok: 0 }]);
      if (permission === "SELECT") return rows([{ ok: true }]);
      if (permission === "ALTER") return rows([{ ok: options.alter ? 1 : 0 }]);
      if (permission === "INSERT") return rows([{ ok: options.insert ? 1 : 0 }]);
      if (permission === "DELETE") return rows([{ ok: options.delete ? 1 : 0 }]);
      if (permission === "UPDATE") return rows([{ ok: options.update || column === "status" ? 1 : 0 }]);
      return rows([{ ok: 0 }]);
    }
    const object = /OBJECT_ID\(N'\[dbo\]\.\[(\w+)\]'\)/.exec(sql);
    if (object) return rows([{ id: object[1] === "orders" ? 101 : object[1] === "customers" ? 102 : null }]);
    if (/sys\.objects where object_id = (\d+)/.test(sql)) return rows([{ type: "U " }]);
    const id = Number(/object_id = (\d+)|parent_id = (\d+)|referenced_object_id = (\d+)|target_object_id = (\d+)/.exec(sql)?.slice(1).find(Boolean) ?? 0);
    if (/from sys\.columns c/.test(sql)) {
      if (id === 102) return rows([{ name: "id", is_identity: true, is_computed: false, has_default: 0 }, { name: "name", is_identity: false, is_computed: false, has_default: 0 }]);
      return rows([
        { name: "id", is_identity: options.identity !== false, is_computed: false, has_default: 0 },
        { name: "status", is_identity: false, is_computed: false, has_default: 0 },
        { name: "amount", is_identity: false, is_computed: false, has_default: 0 },
        { name: "total", is_identity: false, is_computed: true, has_default: 0 },
      ]);
    }
    if (/i\.is_primary_key = 1/.test(sql)) return rows([{ name: "id" }]);
    return rows([]);
  };
  return { query, seen };
}

const policies = (apply: boolean) => ({
  retrieveRoutes: [{ id: "orders", tables: [{ name: "dbo.orders", columns: ["id", "status"] }, { name: "dbo.customers", columns: ["id", "name"] }] }],
  guards: [
    { id: "orders-delete", operation: "delete", tables: ["dbo.orders"], columns: ["status"], reads: [], writtenColumns: [], executeOnAllow: false, rollback: true },
    { id: "orders-update", operation: "update", tables: ["dbo.orders"], columns: ["status", "amount"], reads: [], writtenColumns: ["status"], suggestedUpdateColumns: ["status"], executeOnAllow: true, rollback: false },
  ],
  rollback: { allowApply: apply },
});

const base = { dialect: "sqlserver" as const, defaultSchema: "dbo" };

test("SQL Server: column UPDATE on the referenced write column satisfies execute_on_allow", async () => {
  const fake = fakeSqlServer({ alter: true });
  const report = await runDoctor({ ...base, query: fake.query, policies: policies(false) });
  assert.equal(report.summary.errors, 0, JSON.stringify(report.findings));
  const info = report.findings.find((finding) => finding.code === "column_scoped_update_privilege");
  assert.ok(info, JSON.stringify(report.findings));
  assert.match(info!.message, /status/);
  assert.equal(report.connection.current_user, "claix_agent");
  assert.equal(report.connection.grantee, "claix_login");
  assert.ok(fake.seen.length > 10);
  assert.ok(fake.seen.every((sql) => !sql.includes("@p") && !/\$\d/.test(sql)));
});

test("SQL Server: missing UPDATE on the referenced write column remediates that column", async () => {
  const fake = fakeSqlServer({ alter: true });
  const bare: DoctorQuery = async (sql) => {
    if (/HAS_PERMS_BY_NAME/.test(sql) && /N'UPDATE'/.test(sql)) return { rows: [{ ok: 0 }] };
    return fake.query(sql);
  };
  const report = await runDoctor({ ...base, query: bare, policies: policies(false) });
  const errors = report.findings.filter((finding) => finding.severity === "error");
  assert.deepEqual(errors.map((finding) => finding.code), ["missing_execute_privilege"], JSON.stringify(report.findings));
  assert.match(errors[0].message, /UPDATE \(status\)/);
  assert.deepEqual(report.remediation_sql, ["GRANT UPDATE ([status]) ON OBJECT::[dbo].[orders] TO [claix_agent];"]);
});

test("SQL Server literals escape embedded single quotes", async () => {
  const seen: string[] = [];
  const query: DoctorQuery = async (sql) => {
    seen.push(sql);
    if (/OBJECT_ID/.test(sql)) return { rows: [{ id: null }] };
    if (/@@VERSION/.test(sql)) return { rows: [{ v: "Microsoft SQL Server 2022", d: "shop", u: "agent", login: "agent", upd: "READ_WRITE" }] };
    if (/IS_(?:SRVROLEMEMBER|MEMBER)/.test(sql)) return { rows: [{ ok: 0 }] };
    if (/HAS_PERMS_BY_NAME/.test(sql)) return { rows: [{ ok: 0 }] };
    return { rows: [] };
  };
  await runDoctor({
    ...base,
    query,
    policies: {
      retrieveRoutes: [{ id: "q", tables: [{ name: "dbo.ord'ers", columns: ["id"] }] }],
      guards: [],
      rollback: { allowApply: false },
    },
  });
  const objectId = seen.find((sql) => /OBJECT_ID/.test(sql));
  assert.ok(objectId, seen.join("\n"));
  assert.match(objectId!, /N'\[dbo\]\.\[ord''ers\]'/);
  assert.doesNotMatch(objectId!, /N'\[dbo\]\.\[ord'ers\]'/);
});

test("SQL Server: DELETE rollback with allow_apply needs INSERT and, on an IDENTITY table, ALTER", async () => {
  const missing = await runDoctor({ ...base, query: fakeSqlServer({ update: true }).query, policies: policies(true) });
  const codes = missing.findings.filter((finding) => finding.severity === "error").map((finding) => finding.code).sort();
  assert.deepEqual(codes, ["missing_rollback_apply_privilege", "mssql_identity_insert_requires_alter"], JSON.stringify(missing.findings));
  const identity = missing.findings.find((finding) => finding.code === "mssql_identity_insert_requires_alter")!;
  assert.match(identity.message, /IDENTITY_INSERT/);
  assert.deepEqual(missing.remediation_sql, [
    "GRANT ALTER ON OBJECT::[dbo].[orders] TO [claix_agent];",
    "GRANT INSERT ON OBJECT::[dbo].[orders] TO [claix_agent];",
  ]);

  const fixed = await runDoctor({ ...base, query: fakeSqlServer({ update: true, insert: true, alter: true }).query, policies: policies(true) });
  assert.equal(fixed.summary.errors, 0, JSON.stringify(fixed.findings));

  // Without an IDENTITY column the ALTER requirement disappears.
  const noIdentity = await runDoctor({ ...base, query: fakeSqlServer({ update: true, insert: true, identity: false }).query, policies: policies(true) });
  assert.equal(noIdentity.summary.errors, 0, JSON.stringify(noIdentity.findings));
});

test("SQL Server: db_owner is reported as privileged", async () => {
  const report = await runDoctor({ ...base, query: fakeSqlServer({ admin: true, update: true }).query, policies: policies(false) });
  assert.ok(report.findings.some((finding) => finding.code === "role_is_superuser" && /db_owner/.test(finding.message)));
});

test("the SQL Server adapter calls the driver with the SQL text only", async () => {
  const { readFileSync } = await import("node:fs");
  const adapter = readFileSync("src/doctor/adapter.ts", "utf8");
  assert.match(adapter, /withSqlServer\(target, BUDGET_MS, \(conn\) => work\(async \(sql\) => \(\{ rows: \(await conn\.query\(sql\)\)\[0\] \}\)\)\)/);
  const driver = readFileSync("src/db/sqlserver.ts", "utf8");
  assert.match(driver, /query: \(sql: string\) => Promise<\[Record<string, unknown>\[\]\]>/);
  assert.match(driver, /query: async \(sql: string\) => \[await readRows\(session, sql\)\]/);
  assert.match(driver, /SET LOCK_TIMEOUT \$\{Math\.trunc\(ms\)\}/);
  const target = readFileSync("src/db/target.ts", "utf8");
  assert.match(target, /await sqlserver\.limitStatementTime\(open\)/, "withSqlServer applies LOCK_TIMEOUT before doctor queries");
  const dialect = readFileSync("src/doctor/dialects/sqlserver.ts", "utf8");
  assert.doesNotMatch(dialect, /query\(sql,\s*\[/, "the SQL Server dialect never binds parameters");
  assert.match(dialect, /N'\$\{value\.replace/);
});
