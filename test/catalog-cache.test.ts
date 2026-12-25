// Catalog cache stores table metadata and FK/trigger side effects. Live preflight reads still hit the database.
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import {
  catalogCacheStats,
  clearCatalogCache,
  configureCatalogCache,
} from "../src/catalog/cache.ts";
import { withGuardSession } from "../src/guard/session.ts";
import { testApp } from "./helpers.ts";

function shop() {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-cat-"));
  const file = path.join(dir, "shop.sqlite");
  const db = new DatabaseSync(file);
  db.exec(`
    create table orders (
      id integer primary key,
      tenant_id integer not null,
      status text,
      amount numeric not null
    );
    insert into orders values (1, 10, 'pending', 12), (2, 10, 'pending', 15);
    create table customers (id integer primary key, name text);
    insert into customers values (1, 'Acme');
  `);
  db.close();
  const configDir = path.join(dir, "claix");
  return { dir, file, configDir };
}

async function writeGuard(configDir: string) {
  const { mkdirSync, writeFileSync } = await import("node:fs");
  mkdirSync(path.join(configDir, "guards"), { recursive: true });
  writeFileSync(path.join(configDir, "tenant.yaml"), `
scope:
  rules:
    - tables: [orders]
      any_of:
        - tenant_id: $tenant_id
`);
  writeFileSync(path.join(configDir, "guards", "orders-update.yaml"), `
operation: update
rollback: false
execute_on_allow: false
rules:
  - id: pending-only
    title: Pending orders only
    applies_to: orders
    effect: allow
    on_unknown: deny
    allow_when:
      op: eq
      left: { op: col, row: old, column: status }
      right: { op: lit, type: text, value: pending }
    deny_message: Only pending orders may be updated.
`);
}

const tenant = { "x-claix-tenant-vars": JSON.stringify({ tenant_id: 10 }) };

test.beforeEach(() => {
  clearCatalogCache();
  configureCatalogCache({ ttlMs: 15_000, maxEntries: 256, now: () => Date.now() });
});

test("Guard catalog is read on the cold check and reused while live rows are read again", async () => {
  const { file, configDir } = shop();
  await writeGuard(configDir);
  const app = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, configDir);
  const first = await app.call("POST", "/check-sql", { sql: "update orders set amount = 9 where id = 1" }, undefined, tenant);
  assert.equal(first.body.allowed, true, first.body.reason);
  const cold = catalogCacheStats().loads;
  assert.ok(cold >= 1, "cold check must load catalog metadata");

  const second = await app.call("POST", "/check-sql", { sql: "update orders set amount = 8 where id = 1" }, undefined, tenant);
  assert.equal(second.body.allowed, true, second.body.reason);
  assert.equal(catalogCacheStats().loads, cold, "warm check must reuse catalog metadata");

  const db = new DatabaseSync(file);
  db.exec("update orders set status = 'paid' where id = 1");
  db.close();
  const live = await app.call("POST", "/check-sql", { sql: "update orders set amount = 7 where id = 1" }, undefined, tenant);
  assert.equal(live.body.allowed, false, "preflight must re-read live rows, not a cached snapshot");
  assert.equal(catalogCacheStats().loads, cold);
});

test("warm Guard check reuses cached FK and trigger metadata", async () => {
  const { file, configDir } = shop();
  await writeGuard(configDir);
  const app = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, configDir);
  const first = await app.call("POST", "/check-sql", { sql: "update orders set amount = 9 where id = 1" }, undefined, tenant);
  assert.equal(first.body.allowed, true, first.body.reason);
  const cold = catalogCacheStats().loads;
  assert.ok(cold >= 2, "cold check must load table metadata and side effects");
  const second = await app.call("POST", "/check-sql", { sql: "update orders set amount = 8 where id = 1" }, undefined, tenant);
  assert.equal(second.body.allowed, true, second.body.reason);
  assert.equal(catalogCacheStats().loads, cold, "warm check must reuse cached side effects");
});

test("catalog cache expires after the TTL", async () => {
  let now = 1_000;
  configureCatalogCache({ ttlMs: 50, now: () => now });
  const { file, configDir } = shop();
  await writeGuard(configDir);
  const app = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file, CLAIX_CATALOG_CACHE_TTL_MS: "50" }, configDir);
  configureCatalogCache({ ttlMs: 50, now: () => now });
  await app.call("POST", "/check-sql", { sql: "update orders set amount = 9 where id = 1" }, undefined, tenant);
  const cold = catalogCacheStats().loads;
  now += 51;
  await app.call("POST", "/check-sql", { sql: "update orders set amount = 8 where id = 1" }, undefined, tenant);
  assert.ok(catalogCacheStats().loads > cold, "expired metadata must be loaded again");
});

test("CLAIX_CATALOG_CACHE_TTL_MS=0 disables the catalog cache", async () => {
  const { file, configDir } = shop();
  await writeGuard(configDir);
  const app = testApp({
    CLAIX_DB_ENGINE: "sqlite",
    CLAIX_DB_PATH: file,
    CLAIX_CATALOG_CACHE_TTL_MS: "0",
  }, configDir);
  await app.call("POST", "/check-sql", { sql: "update orders set amount = 9 where id = 1" }, undefined, tenant);
  const cold = catalogCacheStats().loads;
  await app.call("POST", "/check-sql", { sql: "update orders set amount = 8 where id = 1" }, undefined, tenant);
  assert.ok(catalogCacheStats().loads > cold);
});

test("catalog cache evicts the oldest entry past maxEntries", async () => {
  configureCatalogCache({ maxEntries: 1, ttlMs: 15_000 });
  const { file } = shop();
  const target = { settings: { engine: "sqlite" as const, path: file, database: "shop", schema: "main" }, policy: { allowPrivate: true, allowMetadata: false } };
  await withGuardSession(target, (session) => session.catalog([{ schema: "main", name: "orders" }], []));
  await withGuardSession(target, (session) => session.catalog([{ schema: "main", name: "customers" }], []));
  assert.equal(catalogCacheStats().entries, 1);
  const before = catalogCacheStats().loads;
  await withGuardSession(target, (session) => session.catalog([{ schema: "main", name: "orders" }], []));
  assert.ok(catalogCacheStats().loads > before, "evicted orders metadata must be loaded again");
});

test("a schema change invalidates cached metadata and fails closed", async () => {
  const { file, configDir } = shop();
  await writeGuard(configDir);
  const app = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, configDir);
  const first = await app.call("POST", "/check-sql", { sql: "update orders set amount = 9 where id = 1" }, undefined, tenant);
  assert.equal(first.body.allowed, true, first.body.reason);
  const db = new DatabaseSync(file);
  db.exec("alter table orders rename column amount to total");
  db.close();
  const stale = await app.call("POST", "/check-sql", { sql: "update orders set amount = 8 where id = 1" }, undefined, tenant);
  assert.equal(stale.body.allowed, false, JSON.stringify(stale.body));
});
