import assert from "node:assert/strict";
import test from "node:test";
import { validateMysqlRetrieveSql } from "../../src/retrieve/sql-guard-mysql.ts";

const route = {
  label: "orders",
  tables: [
    { name: "shop.orders", columns: ["id", "customer_id", "amount", "status", "created_at"] },
    { name: "shop.customers", columns: ["id", "name", "country"] },
  ],
};

const ok = (sql: string) => {
  const result = validateMysqlRetrieveSql(sql, route);
  assert.equal(result.ok, true, result.ok ? "" : `${sql}\n${result.reason}`);
};
const blocked = (sql: string) => {
  const result = validateMysqlRetrieveSql(sql, route);
  assert.equal(result.ok, false, sql);
  return result.ok ? "" : result.reason;
};

test("mysql: qualified reads over route columns pass", () => {
  ok("select o.id, o.amount from shop.orders o where o.status = 'open'");
  ok("select c.name, count(*) as n from shop.orders o join shop.customers c on c.id = o.customer_id group by c.name");
  ok("select `o`.`id` from `shop`.`orders` `o` order by `o`.`created_at` desc limit 5");
});

test("mysql: writes, stars, other tables and other columns are refused", () => {
  blocked("delete from shop.orders");
  blocked("select * from shop.orders");
  blocked("select o.id from shop.secrets o");
  assert.match(blocked("select c.credit_limit from shop.customers c"), /not allowed/);
  blocked("select o.id from orders o");
});

test("mysql: stacked statements, file and lock clauses are refused", () => {
  blocked("select o.id from shop.orders o; drop table shop.orders");
  blocked("select o.id from shop.orders o into outfile '/tmp/x'");
  blocked("select o.id from shop.orders o for update");
  blocked("select load_file('/etc/passwd') from shop.orders o");
});

test("mysql: # comments and MariaDB executable comments are refused", () => {
  assert.match(blocked("select o.id from shop.orders o # where o.id = 1"), /comment/i);
  assert.match(blocked("select o.id from shop.orders o /*M!100000 where o.id = 1 */"), /comment/i);
  assert.match(blocked("select o.id from shop.orders o /*!50000 where o.id = 1 */"), /comment/i);
});

test("H13: a backslash inside a string is refused (the session runs with NO_BACKSLASH_ESCAPES)", () => {
  assert.match(
    blocked("select o.id, o.amount from shop.orders o where o.status = '\\' union select c.id, c.credit_limit from shop.customers c -- '"),
    /backslash/,
  );
  blocked("select o.id from shop.orders o where o.status = 'a\\' or 1=1 -- '");
  ok("select o.id from shop.orders o where o.status = 'it''s'");
});
