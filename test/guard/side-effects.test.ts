import assert from "node:assert/strict";
import test from "node:test";
import { PGlite } from "@electric-sql/pglite";
import { check, type StoredRule } from "../../src/guard/check.ts";
import { pgSession } from "../../src/guard/session.ts";
import { clearSideEffectCache } from "../../src/guard/side-effects.ts";
import type { Expr, GuardOperation } from "../../src/guard/policy.ts";

const db = new PGlite();
await db.exec(`
  create table parents (id int primary key, name text);
  create table cascade_kids (id int primary key, parent_id int references parents(id) on delete cascade on update cascade);
  create table restrict_kids (id int primary key, parent_id int references parents(id));
  create table triggered (id int primary key, n int);
  create table audit (id serial primary key, note text);
  create function triggered_ai() returns trigger language plpgsql as $$
  begin
    insert into audit(note) values ('hit');
    return new;
  end;
  $$;
  create trigger triggered_ai after insert on triggered for each row execute function triggered_ai();
  insert into parents values (1, 'a'), (2, 'b');
  insert into cascade_kids values (10, 1);
  insert into restrict_kids values (20, 2);
  insert into triggered values (1, 1);
`);

function permit(operation: GuardOperation, title: string, extra: { allow_cascade?: boolean; allow_triggers?: boolean; applies_to?: string[] } = {}): StoredRule {
  const deny_when: Expr = { op: "lit", type: "boolean", value: true };
  return {
    guardId: "g",
    guardName: "g",
    revision: 1,
    operation,
    id: title,
    rule: {
      title,
      explanation: title,
      applies_to: extra.applies_to ?? ["public.parents"],
      deny_when,
      effect: "allow",
      on_unknown: "deny",
      deny_message: title,
      needs_approval_when: null,
      needs_approval_message: null,
      examples: { denied: [], allowed: [] },
      source_text: null,
      allow_cascade: extra.allow_cascade === true,
      allow_triggers: extra.allow_triggers === true,
    },
  };
}

async function run(sql: string, rules: StoredRule[]) {
  clearSideEffectCache();
  return await check({
    dialect: "postgres",
    sql,
    params: [],
    rules,
    unmatched: "deny",
    sessionSchema: "public",
    now: "2026-12-19T12:00:00.000Z",
    recent: () => Promise.resolve(0),
    open: (work) =>
      db.transaction(async (tx) => {
        await tx.exec("set transaction read only");
        const result = await work(pgSession(async (q, p) => (await tx.query(q, p)).rows as Record<string, unknown>[]));
        await tx.rollback();
        return result;
      }) as never,
  });
}

test("DELETE is denied when an inbound FK would CASCADE", async () => {
  const d = await run("delete from parents where id = 1", [permit("delete", "del")]);
  assert.equal(d.code, "untracked_fk_cascade");
  assert.deepEqual(d.cascadeTables, ["public.cascade_kids"]);
});

test("DELETE proceeds when the rule sets allow_cascade", async () => {
  const d = await run("delete from parents where id = 1", [permit("delete", "del", { allow_cascade: true })]);
  assert.equal(d.allowed, true, `${d.code}: ${d.reason}`);
});

test("RESTRICT / NO ACTION inbound FKs do not trip the cascade check", async () => {
  const onlyRestrict = await run("delete from restrict_kids where id = 20", [permit("delete", "del", { applies_to: ["public.restrict_kids"] })]);
  assert.equal(onlyRestrict.allowed, true, `${onlyRestrict.code}: ${onlyRestrict.reason}`);
  assert.equal(onlyRestrict.code, "allowed");
});

test("INSERT is denied when the table has a user trigger", async () => {
  const d = await run("insert into triggered (id, n) values (2, 2)", [permit("insert", "ins", { applies_to: ["public.triggered"] })]);
  assert.equal(d.code, "untracked_write_trigger");
});

test("INSERT proceeds when the rule sets allow_triggers", async () => {
  const d = await run("insert into triggered (id, n) values (3, 3)", [permit("insert", "ins", { applies_to: ["public.triggered"], allow_triggers: true })]);
  assert.equal(d.allowed, true, `${d.code}: ${d.reason}`);
});

test("L17: a PostgreSQL rewrite rule counts as a side effect like a trigger", async () => {
  await db.exec(`
    create table ruled (id int primary key, n int);
    create table ruled_log (id int, n int);
    create rule ruled_copy as on insert to ruled do also insert into ruled_log values (new.id, new.n);
  `);
  const rule = permit("insert", "ins", { applies_to: ["public.ruled"] });
  const d = await run("insert into ruled values (1, 1)", [rule]);
  assert.equal(d.code, "untracked_write_trigger");
  assert.match(d.reason, /rule ruled_copy/);
  const ok = await run("insert into ruled values (1, 1)", [permit("insert", "ins", { applies_to: ["public.ruled"], allow_triggers: true })]);
  assert.equal(ok.allowed, true, `${ok.code}: ${ok.reason}`);
});

test("L17: the side-effect cache is keyed by database target", async () => {
  const { readSideEffects } = await import("../../src/guard/side-effects.ts");
  clearSideEffectCache();
  const fake = (trigger: string) => ({
    sideEffects: async () => ({ cascade: [], triggers: trigger ? [trigger] : [] }),
  }) as never;
  const first = await readSideEffects(fake(""), "mysql", "shop", "orders", "db-a");
  const second = await readSideEffects(fake("audit_ai"), "mysql", "shop", "orders", "db-b");
  assert.deepEqual(first.triggers, []);
  assert.deepEqual(second.triggers, ["audit_ai"]);
  const uncached = await readSideEffects(fake("other_ai"), "mysql", "shop", "orders");
  assert.deepEqual(uncached.triggers, ["other_ai"]);
});
