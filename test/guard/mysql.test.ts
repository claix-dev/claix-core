// MySQL / MariaDB side: what the strict parser accepts or refuses, and the check SQL it builds.
import test from "node:test";
import { checkQuery, compileRule, type CompileCtx } from "../../src/guard/compile.ts";
import {
  analyzeMysql,
  buildMysqlBatchConflictQuery,
  buildMysqlConflictRows,
  buildMysqlRows,
  countPlaceholders,
  type MysqlPlan,
  type UniqueKey,
} from "../../src/guard/mysql.ts";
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

function exactParams(sql: string): unknown[] {
  try {
    return Array(countPlaceholders(sql)).fill(1);
  } catch {
    return [];
  }
}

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
  ["SET NAMES utf8mb4", "lock:session_variable"],
  ["SET autocommit = 0", "session"],
  ["SET TRANSACTION ISOLATION LEVEL READ COMMITTED", "session"],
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
  ["RENAME TABLE orders TO archived_orders", "structural:alter:rename"],
  ["GRANT ALL ON orders TO app", "structural:grant_revoke:grant+grant_all"],
  ["GRANT ALL ON shop.* TO 'x'@'%'", "denied:unsupported_sql"],
  ["CREATE USER boss", "structural:grant_revoke:create_user"],
  ["CREATE TRIGGER t BEFORE INSERT ON orders FOR EACH ROW SET NEW.amount = 1", "structural:routine:create_trigger"],
  ["SET ROLE admin", "lock:set_role"],
];

const refused: [string, string, unknown[]?][] = [
  ["INSERT INTO orders (amount) VALUES (1); DELETE FROM orders", "denied:multiple_statements"],
  ["UPDATE orders SET status = \"x\"", "dml:update"],
  ["UPDATE orders SET status = 'a\\'b'", "denied:ambiguous_sql"],
  ["UPDATE orders SET status = 'ope\\n'", "denied:ambiguous_sql"],
  ["UPDATE orders SET status = 'a' 'b'", "denied:ambiguous_sql"],
  ["UPDATE orders SET status = \"a\" 'b'", "denied:ambiguous_sql"],
  ["SET sql_mode = ''", "lock:session_variable"],
  ["SET @@session.foreign_key_checks = 0", "denied"],
  ["SET foreign_key_checks = 0", "lock:session_variable"],
  ["SET time_zone = '+05:00'", "lock:session_variable"],
  ["SET autocommit = 0, foreign_key_checks = 0", "lock:session_variable"],
  ["UPDATE orders SET amount = 1 WHERE id = ?", "denied:parameter_count_mismatch", [1, 2]],
  ["UPDATE orders SET amount = ? WHERE id = ?", "denied:missing_param", [1]],
  [`UPDATE orders SET amount = 1 WHERE ${"(".repeat(5000)}1${")".repeat(5000)}`, "denied:parse_error"],
  [`UPDATE orders SET amount = ${"- ".repeat(5000)}1`, "denied:parse_error"],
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
    const got = verdict(sql, exactParams(sql));
    if (got !== want) throw new Error(`${sql}\n  expected ${want}, got ${got}`);
  }
});

test("refused statements", () => {
  for (const [sql, want, params] of refused) {
    const got = verdict(sql, params ?? exactParams(sql));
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

test("C4: a double-quoted token is a string in MySQL, never a column", () => {
  const rows = buildMysqlRows(plan(`DELETE FROM orders WHERE (id = 3 AND "status" IS NULL) OR (id = 1 AND "status" IS NOT NULL)`), ORDERS, ["id"], []);
  if (rows.sql.includes("`status`")) throw new Error(`"status" was read as a column:\n${rows.sql}`);
  if (!rows.sql.includes("'status'")) throw new Error(rows.sql);
});

test("C3: LIMIT with an ORDER BY that is not a plain key column stays capped", () => {
  for (const order of ["id + 0", "id * 1", "id, customer_id + 0"]) {
    const rows = buildMysqlRows(plan(`DELETE FROM orders ORDER BY ${order} LIMIT 2`), ORDERS, ["id"], []);
    if (rows.cap !== 2 || /LIMIT/.test(rows.sql)) throw new Error(`${order}: cap ${rows.cap}\n${rows.sql}`);
  }
  if (verdict("DELETE FROM orders ORDER BY RAND() LIMIT 2") !== "denied:function_not_allowed") throw new Error("RAND() order");
});

const USERS: LiveTable = {
  schema: "shop",
  name: "users",
  kind: "table",
  columns: [
    { name: "id", type: "int", cast: "SIGNED", generated: false, isPrimaryKey: true },
    { name: "email", type: "string", cast: "CHAR", generated: false, isPrimaryKey: false },
    { name: "tenant", type: "string", cast: "CHAR", generated: false, isPrimaryKey: false },
    { name: "role", type: "string", cast: "CHAR", generated: false, isPrimaryKey: false },
  ],
};
const USER_KEYS: UniqueKey[] = [
  { name: "PRIMARY", columns: [{ name: "id", charset: null, collation: null }] },
  { name: "email", columns: [{ name: "email", charset: "utf8mb4", collation: "utf8mb4_0900_ai_ci" }] },
];

test("C5: ON DUPLICATE KEY UPDATE finds the colliding row on every unique key, with its collation", () => {
  const sql = "INSERT INTO users (id, email, tenant, role) VALUES (100, 'victim@b.com', 'A', 'user') ON DUPLICATE KEY UPDATE role = 'pwned'";
  const rows = buildMysqlConflictRows(plan(sql), USERS, ["id", "tenant", "role"], [], "mysql", USER_KEYS);
  if (!/`__claix_old`\.`id` = `__claix_ex`\.`id`/.test(rows.sql)) throw new Error(rows.sql);
  if (!rows.sql.includes("CONVERT(`__claix_old`.`email` USING utf8mb4) COLLATE utf8mb4_0900_ai_ci")) throw new Error(rows.sql);
  if (!rows.sql.includes(" OR ")) throw new Error(rows.sql);
});

test("C5: a unique key column the INSERT leaves to a default is denied", () => {
  const sql = "INSERT INTO users (id, tenant, role) VALUES (100, 'A', 'user') ON DUPLICATE KEY UPDATE role = 'pwned'";
  try {
    buildMysqlConflictRows(plan(sql), USERS, ["id"], [], "mysql", USER_KEYS);
  } catch (error) {
    if (error instanceof Denied && error.code === "on_conflict_update_unverified") return;
    throw error;
  }
  throw new Error("expected on_conflict_update_unverified");
});

test("C5: two VALUES rows sharing a unique key are detected", () => {
  const sql = "INSERT INTO users (id, email, tenant, role) VALUES (1, 'x@a.com', 'A', 'u'), (2, 'X@a.com', 'A', 'u') ON DUPLICATE KEY UPDATE role = 'y'";
  const batch = buildMysqlBatchConflictQuery(plan(sql), USERS, [], "mysql", USER_KEYS);
  if (!batch || !batch.sql.includes("`__claix_a`.`__claix_i` < `__claix_b`.`__claix_i`")) throw new Error(batch?.sql);
  if (buildMysqlBatchConflictQuery(plan("INSERT INTO users (id, email, tenant, role) VALUES (1, 'x', 'A', 'u') ON DUPLICATE KEY UPDATE role = 'y'"), USERS, [], "mysql", USER_KEYS) !== null) {
    throw new Error("one row needs no batch check");
  }
});

test("ON DUPLICATE KEY UPDATE binds parameters in SQL text order", () => {
  const sql = "INSERT INTO users (id, email, tenant, role) VALUES (?, ?, ?, ?) ON DUPLICATE KEY UPDATE role = ?";
  const params = [7, "e@a.com", "A", "user", "admin"];
  const rows = buildMysqlConflictRows(plan(sql, params), USERS, ["id", "role"], params, "mysql", USER_KEYS);
  const role = rows.sql.indexOf("AS n_1");
  const join = rows.sql.indexOf("INNER JOIN");
  if (role < 0 || join < 0 || role > join) throw new Error(rows.sql);
  if (JSON.stringify(rows.params) !== JSON.stringify(["admin", 7, "e@a.com", "A", "user"])) throw new Error(`params ${JSON.stringify(rows.params)}\n${rows.sql}`);
});

test("SQL Server REPLACE and INSERT ... ON are refused", () => {
  for (const sql of ["REPLACE INTO orders (id) VALUES (1)", "INSERT INTO orders (id) VALUES (1) ON DUPLICATE KEY UPDATE id = 2"]) {
    try {
      analyzeMysql(sql, [], "mssql");
    } catch (error) {
      if (error instanceof Denied) continue;
      throw error;
    }
    throw new Error(`${sql} should be denied for SQL Server`);
  }
});
