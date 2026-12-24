// Live PostgreSQL: a quoted camelCase column must keep its catalog name after mask rewrite.
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { loadConfig } from "../../src/config/index.ts";
import { enforceScope } from "../../src/retrieve/answer.ts";
import { validateRetrieveSql } from "../../src/retrieve/sql-guard.ts";

const enabled = process.env.CLAIX_E2E === "1";

test("e2e postgres mask rewrite keeps quoted camelCase customerEmail", { skip: !enabled }, async () => {
  const postgres = (await import("postgres")).default;
  const sql = postgres({
    host: "127.0.0.1",
    port: 5432,
    database: "postgres",
    username: "shop_owner",
    password: "shop_owner_dev",
    max: 1,
    prepare: false,
  });
  try {
    await sql.unsafe("drop table if exists claix_camel_probe");
    await sql.unsafe('create table claix_camel_probe (id int primary key, "customerEmail" text)');
    await sql.unsafe(`insert into claix_camel_probe (id, "customerEmail") values (1, 'alice@example.com')`);
    const live = await sql`
      select a.attname as name
      from pg_attribute a
      join pg_class c on c.oid = a.attrelid
      join pg_namespace n on n.oid = c.relnamespace
      where n.nspname = 'public' and c.relname = 'claix_camel_probe' and a.attnum > 0 and not a.attisdropped
    `;
    const dir = mkdtempSync(path.join(tmpdir(), "claix-camel-"));
    mkdirSync(path.join(dir, "routes"), { recursive: true });
    mkdirSync(path.join(dir, "agents"), { recursive: true });
    writeFileSync(path.join(dir, "routes", "orders.yaml"), `
kind: open
tables:
  - name: claix_camel_probe
    columns: [id, customerEmail]
    masks:
      customerEmail: email
`);
    writeFileSync(path.join(dir, "agents", "portal.yaml"), "routes: [orders]\nresponse_mode: raw\n");
    const config = loadConfig(dir, "public");
    const checked = validateRetrieveSql('select "customerEmail" from public.claix_camel_probe', {
      label: "orders",
      tables: config.routes[0].tables.map((table) => ({ name: table.name, columns: table.columns.map((column) => column.name) })),
    });
    assert.equal(checked.ok, true, checked.ok ? "" : checked.reason);
    if (!checked.ok) return;
    const liveColumns = new Map([["public.claix_camel_probe", live.map((row) => String(row.name))]]);
    const scoped = enforceScope(checked.sql, config.agents[0], "postgres", "public", config.routes[0], liveColumns);
    assert.equal(scoped.ok, true, scoped.ok ? "" : scoped.reason);
    if (!scoped.ok) return;
    assert.match(scoped.sql, /"customerEmail"/);
    assert.equal(scoped.sql.includes('"customeremail"'), false);
    const rows = await sql.unsafe(scoped.sql) as { customerEmail: string }[];
    assert.equal(rows[0]?.customerEmail, "a***@example.com");
  } finally {
    await sql.unsafe("drop table if exists claix_camel_probe");
    await sql.end({ timeout: 2 });
  }
});
