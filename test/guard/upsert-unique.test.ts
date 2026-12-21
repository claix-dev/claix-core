// Upserts and REPLACE against real SQLite unique keys: the colliding row is found on
// any unique key, with its collation, and checked as the update or delete it becomes.
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test, { after } from "node:test";
import { DatabaseSync } from "node:sqlite";
import type { Expr, GuardOperation } from "../../src/guard/policy.ts";
import { check, type StoredRule } from "../../src/guard/check.ts";
import { withGuardSession } from "../../src/guard/session.ts";
import type { Target } from "../../src/db/target.ts";

const dir = mkdtempSync(path.join(tmpdir(), "claix-upsert-"));
const file = path.join(dir, "app.sqlite");
const seed = new DatabaseSync(file);
seed.exec(`
  create table users (id integer primary key, email text not null collate nocase unique, tenant text not null, role text not null);
  insert into users values (1, 'victim@b.com', 'B', 'admin'), (2, 'me@a.com', 'A', 'user');
  create table parent (id integer primary key, name text);
  create table child (id integer primary key, parent_id integer references parent(id) on delete cascade);
  insert into parent values (1, 'p1');
  insert into child values (1, 1);
  create table tagged (id integer primary key, code text not null);
  create unique index tagged_code on tagged (lower(code));
  create table amounts (id integer primary key, owner text not null, amount integer default 5000);
  create table codes (id integer primary key, code text not null);
  create table items (id integer primary key, owner text not null, note text);
  insert into items values (1, 'other', null), (2, 'other', null), (3, 'me', null), (4, 'me', null);
`);
seed.close();
after(() => {
  try {
    rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  } catch {
    // Windows can hold the file a moment after the worker closes it.
  }
});

const target: Target = {
  settings: { engine: "sqlite", path: file, database: "main", schema: "main" },
  policy: { allowPrivate: true, allowMetadata: true },
};

const text = (value: string): Expr => ({ op: "lit", type: "text", value });
const yes: Expr = { op: "lit", type: "boolean", value: true };
const oldTenantIsA: Expr = { op: "eq", left: { op: "col", row: "old", column: "tenant" }, right: text("A") };

function permit(operation: GuardOperation, table: string, id: string, when: Expr, extra: Partial<StoredRule["rule"]> = {}): StoredRule {
  return {
    guardId: `g-${id}`,
    guardName: `g-${id}`,
    revision: 1,
    operation,
    id,
    rule: {
      title: id,
      explanation: id,
      applies_to: [`main.${table}`],
      deny_when: when,
      effect: "allow",
      on_unknown: "deny",
      deny_message: id,
      needs_approval_when: null,
      needs_approval_message: null,
      examples: { denied: [], allowed: [] },
      source_text: null,
      actions: null,
      ...extra,
    },
  };
}

async function run(sql: string, rules: StoredRule[]) {
  return await check({
    dialect: "sqlite",
    sql,
    params: [],
    rules,
    unmatched: "deny",
    sessionSchema: "main",
    now: "2026-12-21T12:00:00.000Z",
    recent: async () => 0,
    open: (work) => withGuardSession(target, work),
  });
}

const userRules = [
  permit("insert", "users", "ins", yes),
  permit("update", "users", "upd-own", oldTenantIsA),
  permit("delete", "users", "del-own", oldTenantIsA),
];

test("C5: ON CONFLICT on a unique email finds the other tenant's row, case-insensitively", async () => {
  const d = await run("insert into users (id, email, tenant, role) values (100, 'VICTIM@b.com', 'A', 'user') on conflict(email) do update set role = 'pwned'", userRules);
  assert.equal(d.allowed, false, d.reason);
  assert.equal(d.code, "not_permitted");
});

test("C5: INSERT OR REPLACE checks the row it deletes through a unique key", async () => {
  const d = await run("insert or replace into users (id, email, tenant, role) values (100, 'victim@b.com', 'A', 'user')", userRules);
  assert.equal(d.allowed, false, d.reason);
  assert.equal(d.code, "not_permitted");
});

test("C5: an upsert on the caller's own row still passes", async () => {
  const d = await run("insert into users (id, email, tenant, role) values (2, 'me@a.com', 'A', 'user') on conflict(email) do update set role = 'owner'", userRules);
  assert.equal(d.allowed, true, `${d.code}: ${d.reason}`);
});

test("C5: two VALUES rows that share a unique key are denied", async () => {
  const d = await run(
    "insert into users (id, email, tenant, role) values (10, 'new@a.com', 'A', 'user'), (11, 'NEW@a.com', 'A', 'user') on conflict(email) do update set role = 'x'",
    userRules,
  );
  assert.equal(d.code, "on_conflict_update_unverified");
});

test("C5: a unique expression index Guard cannot match is denied", async () => {
  const d = await run("insert into tagged (id, code) values (1, 'x') on conflict(id) do update set code = 'y'", [
    permit("insert", "tagged", "t-ins", yes),
    permit("update", "tagged", "t-upd", yes),
  ]);
  assert.equal(d.code, "on_conflict_update_unverified");
});

test("M11: REPLACE that deletes a parent row is checked for ON DELETE CASCADE", async () => {
  const d = await run("insert or replace into parent (id, name) values (1, 'p1b')", [
    permit("insert", "parent", "p-ins", yes),
    permit("delete", "parent", "p-del", yes),
  ]);
  assert.equal(d.code, "untracked_fk_cascade");
  const plainDelete = await run("delete from parent where id = 1", [permit("delete", "parent", "p-del", yes)]);
  assert.equal(plainDelete.code, "untracked_fk_cascade");
});

test("M12: in allowlist mode an approval that cannot be evaluated still asks for approval", async () => {
  const rule = permit("insert", "amounts", "a-ins", yes, {
    needs_approval_when: { op: "gt", left: { op: "col", row: "new", column: "amount" }, right: { op: "lit", type: "number", value: "1000" } },
    needs_approval_message: "Large amount.",
  });
  const omitted = await run("insert into amounts (id, owner) values (1, 'me')", [rule]);
  assert.equal(omitted.needsApproval, true, `${omitted.code}: ${omitted.reason}`);
  const small = await run("insert into amounts (id, owner, amount) values (1, 'me', 10)", [rule]);
  assert.equal(small.allowed, true, `${small.code}: ${small.reason}`);
});

test("L16: needs_approval names every rule that asked", async () => {
  const big = (id: string, limit: string) => permit("insert", "amounts", id, yes, {
    needs_approval_when: { op: "gt", left: { op: "col", row: "new", column: "amount" }, right: { op: "lit", type: "number", value: limit } },
    needs_approval_message: id,
  });
  const d = await run("insert into amounts (id, owner, amount) values (1, 'me', 5000)", [big("over-100", "100"), big("over-1000", "1000")]);
  assert.equal(d.needsApproval, true);
  assert.deepEqual([...(d.approvalRuleIds ?? [])].sort(), ["over-100", "over-1000"]);
});

test("L14: a case-sensitive LIKE rule is case-sensitive in SQLite, and its wildcards stay exact", async () => {
  const denyLike = (pattern: string): StoredRule => ({
    ...permit("insert", "codes", `like-${pattern}`, { op: "like", arg: { op: "col", row: "new", column: "code" }, pattern, case_insensitive: false }),
    rule: {
      ...permit("insert", "codes", `like-${pattern}`, { op: "like", arg: { op: "col", row: "new", column: "code" }, pattern, case_insensitive: false }).rule,
      effect: "deny",
    },
  });
  const verdict = async (pattern: string, value: string) =>
    (await run(`insert into codes (id, code) values (1, '${value}')`, [denyLike(pattern)])).code;
  assert.equal(await verdict("abc%", "abcd"), "rule_denied");
  assert.equal(await verdict("abc%", "ABCd"), "allowed");
  assert.equal(await verdict("a\\%b", "a%b"), "rule_denied");
  assert.equal(await verdict("a\\%b", "axb"), "allowed");
  assert.equal(await verdict("a*_", "a*z"), "rule_denied");
  assert.equal(await verdict("a*_", "abz"), "allowed");
  assert.equal(await verdict("[x]%", "[x]1"), "rule_denied");
});

test("L14/L15: SQL Server compiles case-sensitive LIKE and exact text through nvarchar", async () => {
  const { compileRule, exactText } = await import("../../src/guard/compile.ts");
  assert.equal(exactText("sqlserver", "o_0"), "CAST(RTRIM(CAST(o_0 AS nvarchar(max))) AS varbinary(max))");
  const live = {
    schema: "dbo",
    name: "codes",
    kind: "table" as const,
    columns: [{ name: "code", type: "string" as const, cast: "nvarchar(max)", generated: false, isPrimaryKey: false }],
  };
  const rows = {
    sql: "SELECT N'x' AS n_0",
    params: [],
    index: new Map([["code", 0]]),
    hasNew: true,
    hasOld: false,
    unknown: new Set<string>(),
    written: new Map(),
    setColumns: new Set<string>(),
    pins: new Set<string>(),
    cap: null,
    repeats: false,
  };
  const out = compileRule(
    { ...permit("insert", "codes", "l", { op: "like", arg: { op: "col", row: "new", column: "code" }, pattern: "ab%", case_insensitive: false }).rule, effect: "deny" },
    { dialect: "sqlserver", operation: "insert", rows, tables: new Map([["dbo.codes", live]]), now: "2026-12-21T12:00:00.000Z", recent: new Map() },
    live,
  );
  assert.match(JSON.stringify(out), /COLLATE Latin1_General_100_BIN2 LIKE CAST\('ab%' AS nvarchar\(max\)\) COLLATE Latin1_General_100_BIN2/);
});

test("C3: LIMIT without ORDER BY on the key is covered only when every candidate row is allowed", async () => {
  const own = permit("delete", "items", "del-mine", { op: "eq", left: { op: "col", row: "old", column: "owner" }, right: text("me") });
  const mixed = await run("delete from items limit 2", [own]);
  assert.equal(mixed.allowed, false, "two rows are mine, but the database may pick the other two");
  assert.equal(mixed.code, "not_permitted");
  const mine = await run("delete from items where owner = 'me' limit 1", [own]);
  assert.equal(mine.allowed, true, `${mine.code}: ${mine.reason}`);
  assert.equal(mine.rowCount, 1);
  assert.match(mine.pksHash ?? "", /^[0-9a-f]{64}$/, "a capped write still binds its candidate rows for approvals");
  const other = await run("delete from items where owner = 'me' limit 2", [own]);
  assert.notEqual(other.pksHash, mine.pksHash, "the cap is part of the binding");
});
