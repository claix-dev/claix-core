// Adversarial checks for rollback frontier: placeholder binding, multi-row
// invariants, doctor CTE extraction, SET NULL/SET DEFAULT, ON UPDATE, INSERT
// reverse DELETE triggers, lock clauses, and legacy index migration.
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";
import { loadConfig } from "../../src/config/index.ts";
import { doctorPolicies } from "../../src/doctor/policies.ts";
import { runDoctor } from "../../src/doctor/engine.ts";
import { invariantPlaceholderIssue, invariantSqlIssue, invariantTables, probeInvariants } from "../../src/guard/rollback/invariants.ts";
import {
  closeRollbackStore,
  findRollback,
  resolveRollbackRoot,
} from "../../src/guard/rollback/store.ts";
import type { RollbackVerifyPlan } from "../../src/guard/rollback/types.ts";
import { testApp } from "../helpers.ts";

function sqliteFile(sql: string): string {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-rb-audit-"));
  const file = path.join(dir, "app.sqlite");
  const db = new DatabaseSync(file);
  db.exec(sql);
  db.close();
  return file;
}

function guardDir(files: Record<string, string>): string {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-rb-audit-cfg-"));
  mkdirSync(path.join(dir, "guards"), { recursive: true });
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    writeFileSync(path.join(dir, name), text);
  }
  return dir;
}

const ALLOW = `
    allow_when: { op: lit, type: boolean, value: true }
    deny_message: no`;

test("invariant binder keeps :pk_order_id intact and ignores quoted :pk literals", async () => {
  const sql = "SELECT 1 FROM refunds WHERE tenant_id = :pk_tenant_id AND order_id = :pk_order_id AND note != ':pk'";
  assert.equal(invariantSqlIssue(sql), null);
  assert.equal(invariantPlaceholderIssue(sql, ["tenant_id", "order_id"]), null);
  assert.match(invariantPlaceholderIssue("SELECT 1 FROM refunds WHERE order_id = :pk", ["tenant_id", "order_id"]) ?? "", /single-column/);
  const seen: { sql: string; params: unknown[] }[] = [];
  const plan: RollbackVerifyPlan = {
    dialect: "sqlite",
    schema: "main",
    table: "orders",
    columns: ["tenant_id", "order_id", "status"],
    pk: ["tenant_id", "order_id"],
    rows: [{ key: ["10", "102"], displayKey: ["10", "102"], before: ["open"], after: ["cancelled"] }],
  };
  const result = await probeInvariants({
    session: {
      planRead: async (bound: string, params: unknown[]) => {
        seen.push({ sql: bound, params });
        return [];
      },
    } as never,
    plan,
    invariants: [{ name: "no_refund_issued", sql, expect: "empty" }],
    tenantId: null,
  });
  assert.equal(result.ok, true);
  assert.equal(seen.length, 1);
  assert.match(seen[0].sql, /note != ':pk'/);
  assert.doesNotMatch(seen[0].sql, /:pk_order_id|:pk_tenant_id/);
  assert.deepEqual(seen[0].params, [10, 102]);
});

test("composite PK HTTP invariant binds :pk_tenant_id and :pk_order_id", async () => {
  const file = sqliteFile(`
    create table orders (tenant_id integer not null, order_id integer not null, status text not null, primary key (tenant_id, order_id));
    create table refunds (id integer primary key, tenant_id integer not null, order_id integer not null, note text not null);
    insert into orders values (10, 101, 'open'), (10, 102, 'open');
  `);
  const cfg = guardDir({
    "guards/orders-update.yaml": `
operation: update
execute_on_allow: true
rollback:
  enabled: true
  invariants:
    - name: no_refund_issued
      sql: SELECT 1 FROM refunds WHERE tenant_id = :pk_tenant_id AND order_id = :pk_order_id AND note != ':pk'
      expect: empty
rules:
  - title: Cancel
    applies_to: orders
    effect: allow
${ALLOW}
`,
    "rollback.yaml": "allow_apply: true\n",
  });
  const { call, callAdmin, close } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, cfg);
  try {
    const first = await call("POST", "/check-sql", { sql: "update orders set status = 'cancelled' where tenant_id = 10 and order_id = 101" });
    assert.equal(first.body.executed, true, JSON.stringify(first.body));
    const second = await call("POST", "/check-sql", { sql: "update orders set status = 'cancelled' where tenant_id = 10 and order_id = 102" });
    assert.equal(second.body.executed, true, JSON.stringify(second.body));
    const db = new DatabaseSync(file);
    db.exec("insert into refunds values (1, 10, 101, 'issued')");
    db.close();
    const drifted = await call("POST", `/rollback/${first.body.decision_id}/verify`);
    assert.equal(drifted.body.status, "invariant_drifted", JSON.stringify(drifted.body));
    const ready = await call("POST", `/rollback/${second.body.decision_id}/verify`);
    assert.equal(ready.body.status, "ready_to_revert", JSON.stringify(ready.body));
    const applied = await callAdmin("POST", `/rollback/${second.body.decision_id}/apply`);
    assert.equal(applied.status, 200, JSON.stringify(applied.body));
  } finally {
    await close();
  }
});

test("multi-row UPDATE drifts only the refunded PK and apply stays captured", async () => {
  const file = sqliteFile(`
    create table orders (id integer primary key, status text not null);
    create table refunds (id integer primary key, order_id integer not null);
    insert into orders values (101, 'open'), (102, 'open'), (103, 'open');
  `);
  const cfg = guardDir({
    "guards/orders-update.yaml": `
operation: update
execute_on_allow: true
rollback:
  enabled: true
  invariants:
    - name: no_refund_issued
      sql: SELECT 1 FROM refunds WHERE order_id = :pk
      expect: empty
rules:
  - title: Cancel
    applies_to: orders
    effect: allow
${ALLOW}
`,
    "rollback.yaml": "allow_apply: true\n",
  });
  const { call, callAdmin, dataDir, close } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, cfg);
  try {
    const written = await call("POST", "/check-sql", { sql: "update orders set status = 'cancelled' where id in (101, 102, 103)" });
    assert.equal(written.body.executed, true, JSON.stringify(written.body));
    assert.equal(written.body.affected_row_count, 3);
    const db = new DatabaseSync(file);
    db.exec("insert into refunds values (1, 102)");
    db.close();
    const id = written.body.decision_id as string;
    const drifted = await call("POST", `/rollback/${id}/verify`);
    assert.equal(drifted.body.status, "invariant_drifted", JSON.stringify(drifted.body));
    assert.ok((drifted.body.drifted as string[]).some((pk) => String(pk).includes("102")));
    assert.equal(drifted.body.failed_invariants?.[0]?.name, "no_refund_issued");
    assert.match(String(drifted.body.failed_invariants?.[0]?.pk ?? ""), /102/);
    const blocked = await callAdmin("POST", `/rollback/${id}/apply`);
    assert.equal(blocked.status, 409, JSON.stringify(blocked.body));
    assert.equal(blocked.body.error, "rollback_invariant_drifted");
    const shown = await call("GET", `/rollback/${id}`);
    assert.equal(shown.body.status, "captured", JSON.stringify(shown.body));
    const record = findRollback(resolveRollbackRoot(dataDir, ".claix/rollbacks"), id);
    assert.equal(record?.appliedAt, null);
    assert.notEqual(record?.executionStatus, "applying");
    const live = new DatabaseSync(file, { readOnly: true });
    const rows = live.prepare("select id, status from orders order by id").all() as { id: number; status: string }[];
    live.close();
    assert.deepEqual(rows.map((row) => row.status), ["cancelled", "cancelled", "cancelled"]);
  } finally {
    await close();
  }
});

test("doctor extracts refunds and payments from a CTE JOIN and skips the CTE alias", async () => {
  const sql = "WITH recent AS (SELECT order_id FROM refunds) SELECT 1 FROM recent JOIN payments p ON p.order_id = recent.order_id WHERE recent.order_id = :pk";
  assert.deepEqual(invariantTables(sql).sort(), ["payments", "refunds"]);
  const cfg = guardDir({
    "guards/orders-update.yaml": `
operation: update
rollback:
  enabled: true
  invariants:
    - name: no_refund_or_payment
      sql: ${sql}
rules:
  - title: Cancel
    applies_to: orders
    effect: allow
${ALLOW}
`,
  });
  const policies = doctorPolicies(loadConfig(cfg, "main"));
  assert.deepEqual([...(policies.guards[0].invariantTables ?? [])].sort(), ["payments", "refunds"]);
  assert.equal(policies.guards[0].invariantTables?.includes("recent"), false);
  const report = await runDoctor({
    dialect: "sqlite",
    defaultSchema: "main",
    query: async (text) => {
      if (/sqlite_version/.test(text)) return { rows: [{ v: "3.45.0" }] };
      if (/PRAGMA query_only/i.test(text)) return { rows: [{ query_only: 1 }] };
      if (/PRAGMA journal_mode/i.test(text)) return { rows: [{ journal_mode: "wal" }] };
      if (/pragma_database_list/.test(text)) return { rows: [{ f: "/tmp/x.db" }] };
      const table = /sqlite_master where name = '([^']+)'/.exec(text)?.[1];
      if (table === "orders" || table === "refunds" || table === "payments") return { rows: [{ type: "table" }] };
      if (table) return { rows: [] };
      if (/table_xinfo\("orders"\)/.test(text)) return { rows: [{ name: "id", pk: 1, dflt_value: null, hidden: 0 }, { name: "status", pk: 0, dflt_value: null, hidden: 0 }] };
      if (/table_xinfo\("refunds"\)/.test(text) || /table_xinfo\("payments"\)/.test(text)) {
        return { rows: [{ name: "id", pk: 1, dflt_value: null, hidden: 0 }, { name: "order_id", pk: 0, dflt_value: null, hidden: 0 }] };
      }
      return { rows: [] };
    },
    policies,
  });
  const grants = report.remediation_sql.join("\n");
  assert.doesNotMatch(grants, /recent/i);
  assert.equal(report.findings.some((finding) => finding.target?.table === "recent"), false);
});

test("DELETE blocks ON DELETE SET NULL and SET DEFAULT, and allows RESTRICT and NO ACTION", async () => {
  for (const action of ["SET NULL", "SET DEFAULT"] as const) {
    const file = sqliteFile(`
      create table orders (id integer primary key, status text not null);
      create table kids (id integer primary key, order_id integer default 0 references orders(id) on delete ${action});
      insert into orders values (1, 'open');
    `);
    const cfg = guardDir({
      "guards/orders-delete.yaml": `
operation: delete
rollback: true
rules:
  - title: Delete
    applies_to: orders
    effect: allow
${ALLOW}
`,
    });
    const { call, close } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, cfg);
    try {
      const deleted = await call("POST", "/check-sql", { sql: "delete from orders where id = 1" });
      assert.equal(deleted.body.allowed, false, `${action}: ${JSON.stringify(deleted.body)}`);
      assert.equal(deleted.body.code, "rollback_unsafe_cascade");
    } finally {
      await close();
    }
  }
  for (const action of ["RESTRICT", "NO ACTION"] as const) {
    const file = sqliteFile(`
      create table orders (id integer primary key, status text not null);
      create table kids (id integer primary key, order_id integer references orders(id) on delete ${action});
      insert into orders values (1, 'open');
    `);
    const cfg = guardDir({
      "guards/orders-delete.yaml": `
operation: delete
rollback: true
rules:
  - title: Delete
    applies_to: orders
    effect: allow
${ALLOW}
`,
    });
    const { call, close } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, cfg);
    try {
      const deleted = await call("POST", "/check-sql", { sql: "delete from orders where id = 1" });
      assert.equal(deleted.body.allowed, true, `${action}: ${JSON.stringify(deleted.body)}`);
    } finally {
      await close();
    }
  }
});

test("UPDATE of a referenced PK is rollback_unsafe_cascade for ON UPDATE CASCADE and SET NULL", async () => {
  for (const action of ["CASCADE", "SET NULL"] as const) {
    const file = sqliteFile(`
      create table orders (id integer primary key, status text not null);
      create table kids (id integer primary key, order_id integer references orders(id) on update ${action});
      insert into orders values (1, 'open');
    `);
    const cfg = guardDir({
      "guards/orders-update.yaml": `
operation: update
rollback: true
rules:
  - title: Renumber
    applies_to: orders
    effect: allow
${ALLOW}
`,
    });
    const { call, close } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, cfg);
    try {
      const updated = await call("POST", "/check-sql", { sql: "update orders set id = 999 where id = 1" });
      assert.equal(updated.body.allowed, false, `${action}: ${JSON.stringify(updated.body)}`);
      assert.equal(updated.body.code, "rollback_unsafe_cascade");
    } finally {
      await close();
    }
  }
});

test("INSERT with rollback is denied when a DELETE trigger would fire on apply", async () => {
  const file = sqliteFile(`
    create table orders (id integer primary key, status text not null);
    create table audit (note text);
    create trigger orders_ad after delete on orders begin insert into audit values ('hit'); end;
  `);
  const cfg = guardDir({
    "guards/orders-insert.yaml": `
operation: insert
rollback: true
rules:
  - title: Insert
    applies_to: orders
    effect: allow
${ALLOW}
`,
    "rollback.yaml": "allow_apply: true\n",
  });
  const { call, close } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, cfg);
  try {
    const inserted = await call("POST", "/check-sql", { sql: "insert into orders (id, status) values (1, 'open')" });
    assert.equal(inserted.body.allowed, false, JSON.stringify(inserted.body));
    assert.equal(inserted.body.code, "rollback_unsafe_trigger");
  } finally {
    await close();
  }
});

test("validate rejects lock clauses in invariant SQL", () => {
  for (const sql of [
    "SELECT 1 FROM refunds WHERE order_id = :pk FOR UPDATE",
    "SELECT 1 FROM refunds WHERE order_id = :pk FOR SHARE",
    "SELECT 1 FROM refunds WHERE order_id = :pk FOR NO KEY UPDATE",
    "SELECT 1 FROM refunds WHERE order_id = :pk LOCK IN SHARE MODE",
    "SELECT 1 FROM refunds WITH (UPDLOCK) WHERE order_id = :pk",
    "SELECT 1 FROM refunds WITH (XLOCK) WHERE order_id = :pk",
    "SELECT 1 FROM refunds WHERE order_id = :pk FOR KEY SHARE",
    "SELECT 1 FROM refunds WITH (HOLDLOCK) WHERE order_id = :pk",
    "SELECT 1 FROM refunds WITH (TABLOCKX) WHERE order_id = :pk",
  ]) {
    assert.match(invariantSqlIssue(sql) ?? "", /lock/, sql);
  }
});

test("a pre-ca50728 index.sqlite migrates and still gets, verifies and applies", async () => {
  const file = sqliteFile("create table items (id integer primary key, qty integer not null); insert into items values (2, 20);");
  const cfg = guardDir({
    "guards/items-update.yaml": `
operation: update
execute_on_allow: true
rollback: true
rules:
  - title: Update qty
    applies_to: items
    effect: allow
${ALLOW}
`,
    "rollback.yaml": "allow_apply: true\n",
  });
  const first = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, cfg);
  let dataDir = first.dataDir;
  let id = "";
  try {
    const written = await first.call("POST", "/check-sql", { sql: "update items set qty = 7 where id = 2" });
    assert.equal(written.body.executed, true, JSON.stringify(written.body));
    id = written.body.decision_id as string;
  } finally {
    await first.close();
  }
  const root = resolveRollbackRoot(dataDir, ".claix/rollbacks");
  closeRollbackStore(root);
  const index = path.join(root, "index.sqlite");
  const current = new DatabaseSync(index);
  const row = current.prepare("select * from rollbacks").get() as Record<string, unknown>;
  current.close();
  unlinkSync(index);
  const legacy = new DatabaseSync(index);
  legacy.exec(`
    create table rollbacks (
      decision_id text primary key,
      id text not null,
      created_at text not null,
      operation text not null,
      table_name text not null,
      scope text not null,
      row_count integer not null,
      bytes integer not null,
      dialect text not null,
      sha256 text not null,
      relative_path text not null unique,
      statement_hash text,
      expected_row_count integer,
      pks_hash text,
      tenant text,
      actor text,
      probes_json text,
      applied_at text,
      execution_status text,
      applying_at text,
      expires_at text,
      preimage_verified text,
      mac text
    );
  `);
  legacy.prepare(`
    insert into rollbacks (
      decision_id, id, created_at, operation, table_name, scope, row_count, bytes,
      dialect, sha256, relative_path, statement_hash, expected_row_count, pks_hash,
      tenant, actor, probes_json, applied_at, execution_status, applying_at,
      expires_at, preimage_verified, mac
    ) values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    row.decision_id as string, row.id as string, row.created_at as string, row.operation as string, row.table_name as string, row.scope as string, row.row_count as number, row.bytes as number,
    row.dialect as string, row.sha256 as string, row.relative_path as string, row.statement_hash as string | null, row.expected_row_count as number | null, row.pks_hash as string | null,
    row.tenant as string | null, row.actor as string | null, row.probes_json as string | null, row.applied_at as string | null, row.execution_status as string | null, row.applying_at as string | null,
    row.expires_at as string | null, row.preimage_verified as string | null, row.mac as string | null,
  );
  legacy.close();
  const second = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file, CLAIX_DATA_DIR: dataDir }, cfg);
  try {
    const shown = await second.call("GET", `/rollback/${id}`);
    assert.equal(shown.status, 200, JSON.stringify(shown.body));
    assert.equal(shown.body.status, "captured");
    const verified = await second.call("POST", `/rollback/${id}/verify`);
    assert.equal(verified.body.status, "ready_to_revert", JSON.stringify(verified.body));
    const applied = await second.callAdmin("POST", `/rollback/${id}/apply`);
    assert.equal(applied.status, 200, JSON.stringify(applied.body));
    const db = new DatabaseSync(file, { readOnly: true });
    assert.equal((db.prepare("select qty from items where id = 2").get() as { qty: number }).qty, 20);
    db.close();
    const migrated = new DatabaseSync(index, { readOnly: true });
    const cols = migrated.prepare("pragma table_info(rollbacks)").all() as { name: string }[];
    migrated.close();
    assert.ok(cols.some((column) => column.name === "invariants_json"));
    assert.ok(cols.some((column) => column.name === "tenant_id"));
  } finally {
    closeRollbackStore(root);
    await second.close();
  }
});

