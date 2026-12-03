import assert from "node:assert/strict";
import test from "node:test";
import { bindFixedSql, parseFixedSelect } from "../../src/retrieve/fixed-sql.ts";

test("bind replaces placeholders only outside strings, comments and casts", () => {
  const bound = bindFixedSql(
    "select id::text, ':order_id' as label /* :order_id */ from public.orders where id = :order_id and note <> :note;",
    ["order_id", "note"],
    { order_id: 42, note: "it's" },
  );
  assert.deepEqual(bound, { ok: true, sql: "select id::text, ':order_id' as label /* :order_id */ from public.orders where id = 42 and note <> 'it''s'" });
});

test("bind keeps negative numbers from becoming comments", () => {
  const bound = bindFixedSql("select id from public.orders where amount >-:min", ["min"], { min: -5 });
  assert.deepEqual(bound, { ok: true, sql: "select id from public.orders where amount >-(-5)" });
});

test("bind rejects missing, unknown and non-scalar values", () => {
  const sql = "select id from public.orders where id = :id";
  assert.match((bindFixedSql(sql, ["id"], {}) as { reason: string }).reason, /Missing values for: id/);
  assert.match((bindFixedSql(sql, ["id"], { id: 1, extra: 2 }) as { reason: string }).reason, /Unknown variables: extra/);
  assert.match((bindFixedSql(sql, ["id"], { id: { $gt: 1 } }) as { reason: string }).reason, /must be a string/);
  assert.match((bindFixedSql(sql, [], {}) as { reason: string }).reason, /does not declare/);
  assert.match((bindFixedSql("delete from public.orders where id = :id", ["id"], { id: 1 }) as { reason: string }).reason, /SELECT/);
});

test("accepts a parameterized select and ignores casts", () => {
  const parsed = parseFixedSelect(
    "SELECT id::text, status FROM public.orders WHERE id = :order_id LIMIT 1;",
  );
  assert.equal(parsed.ok, true);
  if (parsed.ok) assert.deepEqual(parsed.placeholders, ["order_id"]);
});

test("accepts a cte whose outer statement is a select", () => {
  const parsed = parseFixedSelect("WITH c AS (SELECT 1 AS n) SELECT n FROM c WHERE n = :n");
  assert.equal(parsed.ok, true);
});

test("rejects writes, extra statements, and a missing select list", () => {
  assert.equal(parseFixedSelect("INSERT INTO t VALUES (1)").ok, false);
  assert.equal(parseFixedSelect("SELECT 1; DELETE FROM t").ok, false);
  assert.equal(parseFixedSelect("SELECT FROM t").ok, false);
  assert.equal(parseFixedSelect("SELECT 1 FROM").ok, false);
  assert.equal(parseFixedSelect("WITH c AS (INSERT INTO t VALUES (1)) SELECT 1").ok, false);
  assert.equal(parseFixedSelect("SELECT * FROM t FOR UPDATE").ok, false);
  assert.equal(parseFixedSelect("SELECT a, FROM t").ok, false);
  assert.equal(parseFixedSelect("SELECT 'unterminated").ok, false);
});
