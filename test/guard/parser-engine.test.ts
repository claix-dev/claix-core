import assert from "node:assert/strict";
import test from "node:test";
import mysql from "mysql2/promise";
import { analyzeMysql, tokenize } from "../../src/guard/mysql.ts";
import { Denied } from "../../src/guard/types.ts";

function denied(fn: () => unknown): string {
  try {
    fn();
    return "ok";
  } catch (error) {
    return error instanceof Denied ? error.code : `throw:${String(error)}`;
  }
}

test("MySQL executable comments cannot hide a second assignment from the parser", () => {
  assert.equal(denied(() => analyzeMysql("update orders set amount = 1 /*!50000 , status = 'x' */ where id = 1", [])), "executable_comment_denied");
  assert.equal(denied(() => analyzeMysql("update orders set amount = 1 /*!50000 WHERE id = 1 OR 1=1 */", [])), "executable_comment_denied");
});

test("nested block comments are denied so the parser and the engine cannot diverge", () => {
  assert.equal(denied(() => analyzeMysql("update orders set amount = 1 /* outer /* inner */ where id = 1", [])), "ambiguous_sql");
  assert.equal(denied(() => analyzeMysql("delete from orders where id = 1 /* /* hide */", [])), "ambiguous_sql");
});

test("implicit coercion literals stay in the SQL the engine evaluates", () => {
  const sql = "update orders set amount = 1 where id = '1abc'";
  const analysis = analyzeMysql(sql, []);
  assert.equal(analysis.kind, "dml");
  if (analysis.kind === "dml") {
    const plan = analysis.plan as { tokens: { v: string }[]; where: { s: number; e: number } | null };
    const where = plan.where ? plan.tokens.slice(plan.where.s, plan.where.e).map((tok) => tok.v).join(" ") : "";
    assert.match(where, /1abc/);
  }
  const tokens = tokenize("update orders set amount = 1 where id = '1abc'", "mysql");
  assert.ok(tokens.some((tok) => tok.t === "str" && tok.v === "1abc"));
});

async function mysqlUp(): Promise<boolean> {
  try {
    const conn = await mysql.createConnection({
      host: "127.0.0.1",
      port: 3306,
      user: "root",
      password: "root_dev",
      connectTimeout: 1500,
    });
    await conn.query("select 1");
    await conn.end();
    return true;
  } catch {
    return false;
  }
}

const live = await mysqlUp();

test("MySQL engine coercion of id = '1abc' matches the rows Guard would count", { skip: !live }, async () => {
  const conn = await mysql.createConnection({
    host: "127.0.0.1",
    port: 3306,
    user: "root",
    password: "root_dev",
    multipleStatements: true,
  });
  const db = `claix_coerce_${Date.now()}`;
  try {
    await conn.query(`create database \`${db}\``);
    await conn.query(`use \`${db}\``);
    await conn.query("create table orders (id int primary key, amount int not null)");
    await conn.query("insert into orders values (1, 10), (2, 20)");
    const [rows] = await conn.query("select count(*) as n from orders where id = '1abc'") as [{ n: number }[], unknown];
    assert.equal(Number(rows[0]?.n), 1);
    const [text] = await conn.query("select count(*) as n from orders where '1' = id") as [{ n: number }[], unknown];
    assert.equal(Number(text[0]?.n), 1);
  } finally {
    await conn.query(`drop database if exists \`${db}\``).catch(() => {});
    await conn.end();
  }
});
