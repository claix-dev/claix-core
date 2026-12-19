// MySQL / MariaDB side: what the strict parser accepts or refuses, and the check SQL it builds.
import test from "node:test";
import { checkQuery, compileRule, type CompileCtx } from "../../src/guard/compile.ts";
import { analyzeMysql, buildMysqlRows, type MysqlPlan } from "../../src/guard/mysql.ts";
import { Denied, type LiveTable } from "../../src/guard/types.ts";

const ORDERS: LiveTable = {
  schema: "shop",
  name: "orders",
  kind: "table",
  columns: [
    { name: "id", type: "int", cast: "SIGNED", generated: false, isPrimaryKey: true },
    { name: "customer_id", type: "int", cast: "SIGNED", generated: false, isPrimaryKey: false },
    { name: "amount", type: "numeric", cast: "DECIMAL(12,2)", generated: false, isPrimaryKey: false },
    { name: "status", type: "string", cast: "CHAR", generated: false, isPrimaryKey: false },
    { name: "total", type: "numeric", cast: "DECIMAL(12,2)", generated: true, isPrimaryKey: false },
  ],
};

function verdict(sql: string, params: unknown[] = []): string {
  try {
    const a = analyzeMysql(sql, params);
    if (a.kind === "dml") return `dml:${a.operation}`;
    if (a.kind === "structural") return `structural:${a.operation}:${a.actions.join("+")}`;
    if (a.kind === "lock") return `lock:${a.action}`;
    return a.kind;
  } catch (error) {
    if (error instanceof Denied) return `denied:${error.code}`;
    throw error;
  }
}

const accepted: [string, string][] = [
  ["INSERT INTO orders (customer_id, amount) VALUES (1, 10.5)", "dml:insert"],
  ["insert into `shop`.`orders` set customer_id = 1, amount = 2", "dml:insert"],
  ["INSERT INTO orders (customer_id, amount) VALUES (?, ?), (?, ?)", "dml:insert"],
  ["INSERT INTO orders (customer_id, amount) VALUE ROW(1, 2)", "dml:insert"],
  ["INSERT INTO orders (customer_id, amount) VALUES (1, 2) ON DUPLICATE KEY UPDATE amount = 3", "dml:insert"],
  ["REPLACE INTO orders (id, amount) VALUES (1, 2)", "dml:insert"],
  ["UPDATE orders SET amount = amount * 1.1 WHERE status = 'open'", "dml:update"],
  ["UPDATE orders SET amount = 1 WHERE id IN (SELECT id FROM paid WHERE x = 'a''b')", "dml:update"],
  ["UPDATE orders SET status = 'x' ORDER BY id LIMIT 10", "dml:update"],
  ["DELETE FROM orders WHERE id = 1 LIMIT 1", "dml:delete"],
  ["DELETE FROM orders o WHERE o.id BETWEEN 1 AND 5", "dml:delete"],
  ["delete from orders where status in ('a', 'b') and not exists (select 1 from c where c.id = orders.customer_id)", "dml:delete"],
  ["SELECT * FROM orders WHERE id = 1", "read"],
  ["SET NAMES utf8mb4", "session"],
  ["START TRANSACTION", "session"],
  ["TRUNCATE TABLE orders", "structural:truncate:truncate"],
  ["DROP TABLE orders", "structural:drop:table"],
  ["CREATE TABLE x (id int)", "structural:create:table"],
  ["SELECT * FROM orders INTO OUTFILE '/tmp/x'", "lock:select_into_outfile"],
  ["SELECT SLEEP(10)", "other"],
  ["SELECT * FROM orders FOR UPDATE", "other"],
  ["CALL p()", "structural:routine:call"],
  ["LOAD DATA INFILE 'x' INTO TABLE orders", "lock:load_data"],
  ["ALTER TABLE orders ADD COLUMN note text", "structural:alter:add_column"],
  ["ALTER TABLE orders DROP COLUMN note", "structural:alter:drop_column"],
  ["ALTER TABLE orders MODIFY COLUMN amount INT", "structural:alter:alter_column_type"],
  ["GRANT ALL ON orders TO app", "structural:grant_revoke:grant+grant_all"],
  ["GRANT ALL ON shop.* TO 'x'@'%'", "denied:unsupported_sql"],
  ["CREATE USER boss", "structural:grant_revoke:create_user"],
  ["CREATE TRIGGER t BEFORE INSERT ON orders FOR EACH ROW SET NEW.amount = 1", "structural:routine:create_trigger"],
  ["SET ROLE admin", "lock:set_role"],
];

const refused: [string, string, unknown[]?][] = [
  ["INSERT INTO orders (amount) VALUES (1); DELETE FROM orders", "denied:multiple_statements"],
  ["UPDATE orders SET status = \"x\"", "dml:update"],
  ["UPDATE orders SET status = 'a\\'b'", "dml:update"],
  ["UPDATE orders SET amount = 1 WHERE id = 1 || 1", "denied"],
  ["UPDATE orders SET amount = 1 WHERE id = 1 && 1", "denied"],
  ["UPDATE orders SET amount = 1 WHERE !id", "denied"],
  ["UPDATE orders SET amount = @x", "denied"],
  ["UPDATE orders SET amount = 1 /*!50000 , status = 'x' */", "denied:executable_comment_denied"],
  ["UPDATE orders SET amount = 1 --comment", "denied"],
  ["UPDATE orders SET status = _latin1'x'", "denied"],
  ["UPDATE orders SET amount = 1e", "denied"],
  ["UPDATE orders SET amount = 1 WHERE 1 < 2 < 3", "denied"],
  ["UPDATE orders SET amount = 5 DIV 2", "denied"],
  ["UPDATE orders SET status = 'a' COLLATE utf8mb4_bin", "denied"],
  ["UPDATE orders o JOIN c ON c.id = o.customer_id SET o.amount = 1", "denied"],
  ["DELETE o FROM orders o JOIN c ON c.id = o.customer_id", "denied"],
  ["INSERT INTO orders (customer_id) SELECT id FROM c", "denied"],
  ["UPDATE orders SET amount = 1 WHERE id IN (SELECT id FROM c FOR UPDATE)", "denied"],
  ["UPDATE orders SET amount = 1 WHERE id IN (SELECT SLEEP(1))", "denied"],
  ["UPDATE orders SET amount = 1, status = amount", "denied:mysql_set_order"],
  ["INSERT INTO orders (amount) VALUES (?)", "denied:missing_param", []],
  ["UPDATE orders SET amount = 1 WHERE `__claix_r` = 1", "denied"],
];

test("accepted statements", () => {
  for (const [sql, want] of accepted) {
    const got = verdict(sql, [1, 2, 3, 4]);
    if (got !== want) throw new Error(`${sql}\n  expected ${want}, got ${got}`);
  }
});

test("refused statements", () => {
  for (const [sql, want, params] of refused) {
    const got = verdict(sql, params ?? [1, 2, 3, 4]);
    if (!got.startsWith(want) || (want === "denied" && !got.startsWith("denied:"))) throw new Error(`${sql}\n  expected ${want}, got ${got}`);
  }
});

function plan(sql: string, params: unknown[] = []): MysqlPlan {
  const a = analyzeMysql(sql, params);
  if (a.kind !== "dml") throw new Error("not dml");
  return a.plan as MysqlPlan;
}

test("insert rows carry casts and parameters in order", () => {
  const rows = buildMysqlRows(plan("INSERT INTO orders (customer_id, amount) VALUES (?, ?), (2, 'x''y')", [1, "10.5"]), ORDERS, ["amount", "status"], [1, "10.5"]);
  if (!rows.sql.includes("CAST((?) AS DECIMAL(12,2))") || !rows.sql.includes("UNION ALL")) throw new Error(rows.sql);
  if (JSON.stringify(rows.params) !== JSON.stringify(["10.5"])) throw new Error(`params ${JSON.stringify(rows.params)}\n${rows.sql}`);
  if (!rows.sql.includes("'x''y'")) throw new Error(rows.sql);
  if (!rows.unknown.has("status") && rows.written.get("status") !== "never") throw new Error("status should count as omitted");
});

test("update without ORDER BY on the key caps the row count", () => {
  const rows = buildMysqlRows(plan("UPDATE orders SET amount = 1 WHERE status = 'open' LIMIT 5"), ORDERS, ["amount"], []);
  if (rows.cap !== 5) throw new Error(`cap ${rows.cap}`);
  const exact = buildMysqlRows(plan("UPDATE orders SET amount = 1 WHERE status = 'open' ORDER BY id LIMIT 5"), ORDERS, ["amount"], []);
  if (exact.cap !== null || !/ORDER BY .*LIMIT 5/.test(exact.sql)) throw new Error(exact.sql);
});

test("generated column is unknown on update", () => {
  const rows = buildMysqlRows(plan("UPDATE orders SET amount = 1 WHERE id = 1"), ORDERS, ["total"], []);
  if (!rows.unknown.has("total")) throw new Error("total should be unknown");
});

test("check query compiles for a cross-table rule", () => {
  const rows = buildMysqlRows(plan("DELETE FROM orders WHERE customer_id = ?", [7]), ORDERS, ["customer_id", "status"], [7]);
  const ctx: CompileCtx = {
    dialect: "mysql",
    operation: "delete",
    rows,
    tables: new Map([["shop.orders", ORDERS], ["shop.customers", { schema: "shop", name: "customers", kind: "table", columns: [
      { name: "id", type: "int", cast: "SIGNED", generated: false, isPrimaryKey: true },
      { name: "vip", type: "boolean", cast: "SIGNED", generated: false, isPrimaryKey: false },
    ] }]]),
    now: "2026-11-04T12:00:00.000Z",
    recent: new Map(),
  };
  const compiled = compileRule({
    title: "vip",
    explanation: "vip",
    applies_to: ["shop.orders"],
    on_unknown: "deny",
    deny_message: "vip",
    examples: { denied: ["DELETE FROM orders"], allowed: [] },
    source_text: null,
    deny_when: {
      op: "and",
      args: [
        { op: "eq", left: { op: "col", row: "old", column: "status" }, right: { op: "lit", type: "text", value: "paid" } },
        { op: "exists", from: { table: "shop.customers", alias: "c", where: { op: "and", args: [
          { op: "eq", left: { op: "ref", alias: "c", column: "id" }, right: { op: "col", row: "old", column: "customer_id" } },
          { op: "eq", left: { op: "ref", alias: "c", column: "vip" }, right: { op: "lit", type: "boolean", value: true } },
        ] } } },
      ],
    },
  }, ctx, ORDERS);
  const sql = checkQuery("mysql", rows, [compiled]);
  if (!sql.includes("`shop`.`customers`") || !sql.includes("<> 0") || sql.includes("\"")) throw new Error(sql);
});
