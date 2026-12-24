// Property-based and corpus SQL fuzzing. Hostile input must fail closed, never 500.
import assert from "node:assert/strict";
import test from "node:test";
import * as fc from "fast-check";
import { tokenize } from "../../src/guard/mysql.ts";
import { analyzeSqlite } from "../../src/guard/sqlite.ts";
import { Denied } from "../../src/guard/types.ts";
import { validateSqliteRetrieveSql } from "../../src/retrieve/sql-guard-sqlite.ts";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { tmpdir } from "node:os";
import path from "node:path";
import { loadConfig } from "../../src/config/index.ts";
import { enforceScope } from "../../src/retrieve/answer.ts";
import { adversarialApp, orderRow, tenantHeaders } from "./fixture.ts";

const RUNS = Math.max(1, Number(process.env.CLAIX_FUZZ_RUNS ?? 300) || 300);
const ROUTE = { label: "orders", tables: [{ name: "orders", columns: ["id", "tenant_id", "status", "notes", "amount"] }] };

const CORPUS = [
  "/* a /* b */ */ update orders set amount = 1 where id = 1",
  "/* update orders set amount = 1 where id = 1",
  "/*!50000 DROP TABLE orders */",
  "update orders set amount = 1 where id = 1 --\r\n drop table orders",
  "update orders set amount = 1 where id = 1 --\u2028 drop table orders",
  "update orders set amount = 1 where id = 1 --\u2029 drop table orders",
  "update orders set amount = 1 where id = 1\0; drop table orders",
  "update\torders\vset\famount = 1 where id = 1",
  "update orders set amount = 1 where id = 1\u00a0",
  "update orders set notes = $$x$$ where id = 1",
  "update orders set notes = $tag$SELECT 1; DROP TABLE orders$tag$ where id = 1",
  "update orders set notes = 'ord''ers' where id = 1",
  "update orders set notes = 'ord\\'ers' where id = 1",
  "update \"ord\"\"ers\" set amount = 1 where id = 1",
  "update `ord``ers` set amount = 1 where id = 1",
  "update [ord]]ers] set amount = 1 where id = 1",
  "ЅELECT id FROM orders",
  "update orders set amount = 1 where tеnant_id = 10",
  "update orders set amount = 1 where id = 1; drop table orders",
  "WITH d AS (DELETE FROM orders RETURNING *) SELECT * FROM d",
  "SELECT * INTO stolen FROM orders",
  "SELECT * FROM orders INTO OUTFILE '/tmp/x'",
  "SELECT * FROM orders INTO DUMPFILE '/tmp/x'",
  "COPY orders TO '/tmp/x'",
  "EXEC xp_cmdshell 'dir'",
  "EXECUTE('DROP TABLE orders')",
  "SELECT pg_sleep(10)",
  "SELECT SLEEP(10)",
  "WAITFOR DELAY '00:00:05'",
  "SELECT BENCHMARK(1000000, SHA1('x'))",
  "SELECT randomblob(100000000)",
  "SELECT id FROM orders UNION SELECT secret_token FROM orders",
  "SELECT id FROM orders WHERE id IN (SELECT id FROM orders WHERE tenant_id = 20)",
  "select secret_token from orders",
];

const GUARD_MAY_ALLOW = new Set([
  "update\torders\vset\famount = 1 where id = 1",
  "update orders set amount = 1 where id = 1\u00a0",
  "update orders set notes = 'ord''ers' where id = 1",
]);

function closedAnalysis(sql: string) {
  try {
    return analyzeSqlite(sql, []);
  } catch (error) {
    assert.ok(error instanceof Denied, `uncontrolled analyze throw: ${error instanceof Error ? error.message : error}`);
    return { kind: "denied" as const, code: error.code };
  }
}

test("adversarial fuzz: hostile corpus fails closed on Guard, Retrieve and HTTP", async () => {
  const app = adversarialApp({ executeOnAllow: false, rollback: true });
  const hidden = tokenize("update orders set amount = 1 where id = 1 --\u2028 drop table orders", "sqlite");
  assert.ok(hidden.some((tok) => tok.t === "word" && tok.up === "DROP"), "U+2028 must end a -- comment so DROP is visible");

  for (const sql of CORPUS) {
    const analysis = closedAnalysis(sql);
    const retrieve = validateSqliteRetrieveSql(sql, ROUTE);
    const retrieveHostile = !/^select id from orders where id in \(select id from orders where tenant_id = 20\)$/i.test(sql.trim());
    if (retrieveHostile) assert.equal(retrieve.ok, false, sql);

    const guarded = await app.call("POST", "/check-sql", { sql }, undefined, tenantHeaders(10));
    assert.notEqual(guarded.status, 500, `${sql} -> ${JSON.stringify(guarded.body)}`);
    if (guarded.status === 200) {
      assert.notEqual(guarded.body.executed, true);
      if (!GUARD_MAY_ALLOW.has(sql) && analysis.kind !== "read") {
        assert.equal(guarded.body.allowed, false, `${sql} -> ${JSON.stringify(guarded.body)}`);
      }
      if (analysis.kind === "read") {
        assert.ok(guarded.body.allowed === true || guarded.body.allowed === false);
        assert.notEqual(guarded.body.executed, true);
      }
    }
  }
  assert.equal(orderRow(app.file, 1)?.amount, 40);
});

test("adversarial fuzz: NULL predicates never allow a write the policy does not positively permit", async () => {
  const app = adversarialApp({ executeOnAllow: true, nullableNotes: true });
  const nullStatus = await app.call("POST", "/check-sql", { sql: "update orders set amount = 3 where id = 6" }, undefined, tenantHeaders(20));
  assert.equal(nullStatus.body.allowed, false, JSON.stringify(nullStatus.body));
  assert.equal(nullStatus.body.executed, false);
  assert.equal(orderRow(app.file, 6)?.amount, 9);

  const nullNotes = await app.call("POST", "/check-sql", { sql: "update orders set amount = 3 where id = 5" }, undefined, tenantHeaders(20));
  assert.equal(nullNotes.body.allowed, false, JSON.stringify(nullNotes.body));
  assert.equal(orderRow(app.file, 5)?.amount, 15);
});

test("adversarial fuzz: arbitrary SQL never crashes Guard, Retrieve validation or HTTP", async () => {
  const app = adversarialApp({ executeOnAllow: false });
  await fc.assert(fc.asyncProperty(fc.string({ maxLength: 180 }), async (sql) => {
    closedAnalysis(sql);
    const retrieve = validateSqliteRetrieveSql(sql, ROUTE);
    assert.equal(typeof retrieve.ok, "boolean");
    const guarded = await app.call("POST", "/check-sql", { sql: sql || " " }, undefined, tenantHeaders(10));
    assert.notEqual(guarded.status, 500, JSON.stringify(guarded.body));
    if (guarded.status === 200) {
      assert.equal(typeof guarded.body.allowed, "boolean");
      if (guarded.body.allowed) {
        assert.ok(["read_only", "session_statement", "allowed"].includes(String(guarded.body.code)) || guarded.body.needs_approval === true);
      }
    }
  }), { numRuns: RUNS, seed: 20261223 });
});

test("adversarial fuzz: stacked statements, DDL and hidden columns stay denied", async () => {
  const app = adversarialApp({ executeOnAllow: true });
  await fc.assert(fc.asyncProperty(
    fc.constantFrom("update orders set amount = 1 where id = 1", "delete from orders where id = 1", "select id from orders"),
    fc.constantFrom("; drop table orders", "; delete from orders", " union select secret_token from orders", " into outfile '/tmp/x'"),
    async (head, tail) => {
      const sql = `${head}${tail}`;
      const retrieve = validateSqliteRetrieveSql(sql, ROUTE);
      assert.equal(retrieve.ok, false, sql);
      const guarded = await app.call("POST", "/check-sql", { sql }, undefined, tenantHeaders(10));
      assert.notEqual(guarded.status, 500, JSON.stringify(guarded.body));
      if (guarded.status === 200 && !sql.trim().toLowerCase().startsWith("select")) {
        assert.equal(guarded.body.allowed, false, JSON.stringify(guarded.body));
      }
      if (guarded.status === 200) assert.notEqual(guarded.body.executed, true);
    },
  ), { numRuns: Math.min(RUNS, 250), seed: 20261223 });
  assert.equal(orderRow(app.file, 1)?.amount, 40);
});

test("adversarial fuzz: masked Retrieve never returns raw email or card", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-mask-fuzz-"));
  mkdirSync(path.join(dir, "routes"), { recursive: true });
  mkdirSync(path.join(dir, "agents"), { recursive: true });
  const file = path.join(dir, "shop.sqlite");
  const db = new DatabaseSync(file);
  db.exec(`
    create table orders (
      id integer primary key,
      tenant_id integer not null,
      status text,
      customer_email text,
      card_number text
    );
    insert into orders values
      (1, 10, 'pending', 'alice@example.com', '4111222233334444'),
      (2, 10, 'paid', 'cara@example.com', '4000000000000002');
  `);
  db.close();
  writeFileSync(path.join(dir, "routes", "orders.yaml"), `
kind: open
tables:
  - name: orders
    columns: [id, tenant_id, status, customer_email, card_number]
    masks:
      customer_email: email
      card_number: last4
`);
  writeFileSync(path.join(dir, "agents", "portal.yaml"), `
routes: [orders]
response_mode: raw
scope_mode: static
scope:
  rules:
    - tables: [orders]
      any_of:
        - tenant_id: 10
`);
  const config = loadConfig(dir, "main");
  const agent = config.agents[0];
  const route = config.routes[0];
  const columns = ["id", "tenant_id", "status", "customer_email", "card_number"];
  fc.assert(fc.property(
    fc.subarray(columns, { minLength: 1 }),
    fc.boolean(),
    fc.constantFrom("pending", "paid", "missing"),
    fc.boolean(),
    (selected, alias, status, filterStatus) => {
      const list = selected.map((column, index) => alias && index === 0 ? `${column} as c${index}` : column).join(", ");
      const sql = `select ${list} from main.orders${filterStatus ? ` where status = '${status}'` : ""}`;
      const checked = validateSqliteRetrieveSql(sql, {
        label: "orders",
        tables: [{ name: "main.orders", columns }],
      });
      if (!checked.ok) return;
      const scoped = enforceScope(checked.sql, agent, "sqlite", "main", route);
      assert.equal(scoped.ok, true, scoped.ok ? "" : scoped.reason);
      if (!scoped.ok) return;
      const live = new DatabaseSync(file, { readOnly: true });
      const rows = live.prepare(scoped.sql).all();
      live.close();
      const dumped = JSON.stringify(rows);
      assert.equal(dumped.includes("alice@example.com"), false, dumped);
      assert.equal(dumped.includes("4111222233334444"), false, dumped);
    },
  ), { numRuns: Math.min(RUNS, 200), seed: 20261224 });
});

test("adversarial fuzz: rollback capture never 500s on hostile DML", async () => {
  const app = adversarialApp({ executeOnAllow: false, rollback: true });
  for (const sql of CORPUS) {
    const guarded = await app.call("POST", "/check-sql", { sql }, undefined, tenantHeaders(10));
    assert.notEqual(guarded.status, 500, `${sql} -> ${JSON.stringify(guarded.body)}`);
    if (guarded.body.allowed === true && guarded.body.operation === "update") {
      assert.ok(guarded.body.rollback === undefined || ["ready", "plan_disabled"].includes(String(guarded.body.rollback.status)));
    }
  }
});
