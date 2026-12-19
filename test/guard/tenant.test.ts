import assert from "node:assert/strict";
import test from "node:test";
import { PGlite } from "@electric-sql/pglite";
import { check, type StoredRule } from "../../src/guard/check.ts";
import { pgSession } from "../../src/guard/session.ts";
import { compileScopeDocument, type CompiledScope } from "../../src/retrieve/scope-rewrite.ts";
import { resolveGuardTenant } from "../../src/guard/tenant.ts";
import type { Expr, GuardOperation } from "../../src/guard/policy.ts";

const db = new PGlite();
await db.exec(`
  create table invoices (
    id int primary key,
    tenant_id int not null,
    amount numeric(12,2) not null
  );
  insert into invoices values (1, 7, 10), (2, 8, 20);
`);

function permit(operation: GuardOperation, title: string): StoredRule {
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
      applies_to: ["public.invoices"],
      deny_when,
      effect: "allow",
      on_unknown: "deny",
      deny_message: title,
      needs_approval_when: null,
      needs_approval_message: null,
      examples: { denied: [], allowed: [] },
      source_text: null,
    },
  };
}

const compiled = compileScopeDocument({
  rules: [{ tables: ["public.invoices"], any_of: [{ tenant_id: 7 }] }],
});
if (!compiled || compiled === "invalid") throw new Error("scope");
const scope: CompiledScope = compiled;

async function run(sql: string, rules: StoredRule[], tenant: CompiledScope = scope) {
  return await check({
    dialect: "postgres",
    sql,
    params: [],
    rules,
    unmatched: "deny",
    sessionSchema: "public",
    now: "2026-12-19T12:00:00.000Z",
    recent: () => Promise.resolve(0),
    tenant,
    open: (work) =>
      db.transaction(async (tx) => {
        await tx.exec("set transaction read only");
        const result = await work(pgSession(async (q, p) => (await tx.query(q, p)).rows as Record<string, unknown>[]));
        await tx.rollback();
        return result;
      }) as never,
  });
}

test("tenant headers bind the same way Retrieve does", () => {
  const bound = resolveGuardTenant(
    { rules: [{ tables: ["public.invoices"], any_of: [{ tenant_id: "$tenant" }] }] },
    { vars: { tenant: 7 }, varsPresent: true },
  );
  assert.equal(bound.ok, true);
  if (bound.ok) assert.ok(bound.scope);
});

test("UPDATE of another tenant is denied", async () => {
  const d = await run("update invoices set amount = 11 where id = 2", [permit("update", "upd")]);
  assert.equal(d.code, "tenant_mismatch");
});

test("UPDATE of the session tenant is allowed", async () => {
  const d = await run("update invoices set amount = 11 where id = 1", [permit("update", "upd")]);
  assert.equal(d.allowed, true, `${d.code}: ${d.reason}`);
  assert.equal(d.rowCount, 1);
});

test("reassigning a row to another tenant is denied", async () => {
  const d = await run("update invoices set tenant_id = 8 where id = 1", [permit("update", "upd")]);
  assert.equal(d.code, "tenant_mismatch");
});

test("INSERT for another tenant is denied", async () => {
  const d = await run("insert into invoices (id, tenant_id, amount) values (3, 8, 5)", [permit("insert", "ins")]);
  assert.equal(d.code, "tenant_mismatch");
});

test("INSERT for the session tenant is allowed", async () => {
  const d = await run("insert into invoices (id, tenant_id, amount) values (3, 7, 5)", [permit("insert", "ins")]);
  assert.equal(d.allowed, true, `${d.code}: ${d.reason}`);
});

test("DELETE of another tenant is denied", async () => {
  const d = await run("delete from invoices where id = 2", [permit("delete", "del")]);
  assert.equal(d.code, "tenant_mismatch");
});
