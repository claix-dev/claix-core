import assert from "node:assert/strict";
import test from "node:test";
import { analyzeMysql } from "../../src/guard/mysql.ts";
import { analyzePg } from "../../src/guard/pg.ts";
import { analyzeSqlite } from "../../src/guard/sqlite.ts";
import { analyzeSqlServer } from "../../src/guard/sqlserver.ts";
import { Denied } from "../../src/guard/types.ts";

function denied(fn: () => unknown): string {
  try {
    fn();
    return "ok";
  } catch (error) {
    return error instanceof Denied ? error.code : `throw:${String(error)}`;
  }
}

async function deniedPg(sql: string): Promise<string> {
  try {
    await analyzePg(sql, []);
    return "ok";
  } catch (error) {
    return error instanceof Denied ? error.code : `throw:${String(error)}`;
  }
}

test("volatile functions in UPDATE/DELETE WHERE are denied", async () => {
  assert.equal(await deniedPg("update orders set amount = 1 where random() < 0.5"), "function_not_allowed");
  assert.equal(await deniedPg("update orders set amount = 1 where gen_random_uuid() is not null"), "volatile_predicate_denied");
  assert.equal(await deniedPg("delete from orders where clock_timestamp() > updated_at"), "volatile_predicate_denied");
  assert.equal(denied(() => analyzeMysql("update orders set amount = 1 where rand() < 0.5", [])), "function_not_allowed");
  assert.equal(denied(() => analyzeMysql("delete from orders where uuid() = id", [])), "volatile_predicate_denied");
  assert.equal(denied(() => analyzeSqlite("update orders set amount = 1 where random() < 0.5", [])), "function_not_allowed");
  assert.equal(denied(() => analyzeSqlServer("update orders set amount = 1 where newid() is not null", [])), "function_not_allowed");
});

test("deterministic functions and SET volatile values stay allowed", async () => {
  assert.equal((await analyzePg("update orders set amount = 1 where lower(status) = 'open'", [])).kind, "dml");
  assert.equal((await analyzePg("update orders set updated_at = clock_timestamp() where id = 1", [])).kind, "dml");
  assert.equal(analyzeMysql("update orders set amount = 1 where lower(status) = 'open'", []).kind, "dml");
  assert.equal(analyzeMysql("update orders set id = uuid() where id = 'a'", []).kind, "dml");
});
