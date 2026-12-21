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

test("M7: tenant match is exact, not the column's case-insensitive collation (SQLite)", async () => {
  const { mkdtempSync, rmSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const path = await import("node:path");
  const { DatabaseSync } = await import("node:sqlite");
  const { withGuardSession } = await import("../../src/guard/session.ts");
  const dir = mkdtempSync(path.join(tmpdir(), "claix-tenant-"));
  const file = path.join(dir, "app.sqlite");
  try {
    const seed = new DatabaseSync(file);
    seed.exec(`create table accounts (id integer primary key, tenant text collate nocase not null, name text);
      insert into accounts values (1, 'ACME', 'theirs'), (2, 'acme', 'ours');`);
    seed.close();
    const acme = compileScopeDocument({ rules: [{ tables: ["main.accounts"], any_of: [{ tenant: "acme" }] }] });
    if (!acme || acme === "invalid") throw new Error("scope");
    const rule: StoredRule = { ...permit("update", "upd"), rule: { ...permit("update", "upd").rule, applies_to: ["main.accounts"] } };
    const run = (sql: string) => check({
      dialect: "sqlite",
      sql,
      params: [],
      rules: [rule],
      unmatched: "deny",
      sessionSchema: "main",
      now: "2026-12-21T12:00:00.000Z",
      recent: () => Promise.resolve(0),
      tenant: acme,
      open: (work) => withGuardSession({ settings: { engine: "sqlite", path: file, database: "main", schema: "main" }, policy: { allowPrivate: true, allowMetadata: true } }, work),
    });
    assert.equal((await run("update accounts set name = 'x' where id = 1")).code, "tenant_mismatch");
    const own = await run("update accounts set name = 'x' where id = 2");
    assert.equal(own.allowed, true, `${own.code}: ${own.reason}`);
  } finally {
    try {
      rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    } catch {
      // Windows can hold the file a moment after the worker closes it.
    }
  }
});

test("M7: MySQL tenant SQL compares binary text and typed numbers", async () => {
  const { denyTenantMismatch } = await import("../../src/guard/tenant.ts");
  const live = {
    schema: "shop",
    name: "t",
    kind: "table" as const,
    columns: [
      { name: "id", type: "int" as const, cast: "SIGNED", generated: false, isPrimaryKey: true },
      { name: "tenant", type: "string" as const, cast: "CHAR", generated: false, isPrimaryKey: false },
      { name: "org", type: "int" as const, cast: "SIGNED", generated: false, isPrimaryKey: false },
    ],
  };
  const rows = {
    sql: "SELECT 1 AS o_0, 'acme' AS o_1, 7 AS o_2",
    params: [],
    index: new Map([["id", 0], ["tenant", 1], ["org", 2]]),
    hasNew: false,
    hasOld: true,
    unknown: new Set<string>(),
    written: new Map(),
    setColumns: new Set<string>(),
    pins: new Set<string>(),
    cap: null,
    repeats: false,
  };
  const seen: string[] = [];
  const session = { run: async (sql: string) => { seen.push(sql); return { bad: 0 }; } } as never;
  const textScope = compileScopeDocument({ rules: [{ tables: ["shop.t"], any_of: [{ tenant: "acme" }] }] });
  const numScope = compileScopeDocument({ rules: [{ tables: ["shop.t"], any_of: [{ org: "7 or 1=1" }] }] });
  if (!textScope || textScope === "invalid" || !numScope || numScope === "invalid") throw new Error("scope");
  await denyTenantMismatch(session, "mysql", live, rows, "delete", textScope);
  assert.match(seen[0], /CAST\(CONVERT\(o_1 USING utf8mb4\) AS BINARY\) = CAST\(CONVERT\(/);
  await denyTenantMismatch(session, "mysql", live, rows, "delete", numScope);
  assert.match(seen[1], /CASE WHEN FALSE THEN 0 ELSE 1 END/);
});
