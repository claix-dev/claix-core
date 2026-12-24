// PostgreSQL EXPLAIN: masks on customer_email must not block index use for unmasked filters.
import assert from "node:assert/strict";
import test from "node:test";
import { loadConfig } from "../../src/config/index.ts";
import { enforceScope } from "../../src/retrieve/answer.ts";
import { validateRetrieveSql } from "../../src/retrieve/sql-guard.ts";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

const enabled = process.env.CLAIX_E2E === "1";

function planText(rows: Record<string, unknown>[]): string {
  return rows.map((row) => String(row["QUERY PLAN"] ?? row["query plan"] ?? Object.values(row)[0] ?? "")).join("\n");
}

test("e2e postgres EXPLAIN keeps index scans when masks wrap customer_email", { skip: !enabled }, async () => {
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
  const dir = mkdtempSync(path.join(tmpdir(), "claix-mask-explain-"));
  mkdirSync(path.join(dir, "routes"), { recursive: true });
  mkdirSync(path.join(dir, "agents"), { recursive: true });
  writeFileSync(path.join(dir, "routes", "orders.yaml"), `
kind: open
tables:
  - name: claix_mask_explain
    columns: [id, status, customer_email]
    masks:
      customer_email: email
`);
  writeFileSync(path.join(dir, "agents", "portal.yaml"), `
routes: [orders]
response_mode: raw
`);
  try {
    await sql.unsafe("drop table if exists claix_mask_explain");
    await sql.unsafe(`
      create table claix_mask_explain (
        id int primary key,
        status text not null,
        customer_email text not null
      )
    `);
    await sql.unsafe("create index claix_mask_explain_status on claix_mask_explain (status)");
    await sql.unsafe(`
      insert into claix_mask_explain (id, status, customer_email)
      select g, case when g % 2 = 0 then 'pending' else 'paid' end, 'alice@example.com'
      from generate_series(1, 10000) as g
    `);
    await sql.unsafe("analyze claix_mask_explain");
    const config = loadConfig(dir, "public");
    const agent = config.agents[0];
    const route = config.routes[0];
    for (const query of [
      "select id, customer_email from public.claix_mask_explain where id = 42",
      "select id from public.claix_mask_explain where status = 'pending'",
    ]) {
      const checked = validateRetrieveSql(query, {
        label: "orders",
        tables: route.tables.map((table) => ({ name: table.name, columns: table.columns.map((column) => column.name) })),
      });
      assert.equal(checked.ok, true, checked.ok ? "" : checked.reason);
      if (!checked.ok) continue;
      const scoped = enforceScope(checked.sql, agent, "postgres", "public", route);
      assert.equal(scoped.ok, true, scoped.ok ? "" : scoped.reason);
      if (!scoped.ok) continue;
      const plan = planText(await sql.unsafe(`explain ${scoped.sql}`) as Record<string, unknown>[]);
      assert.match(plan, /Index Scan|Index Only Scan|Bitmap Index Scan/i, `${query}\n${plan}`);
      assert.doesNotMatch(plan, /alice@example.com/);
    }
  } finally {
    await sql.unsafe("drop table if exists claix_mask_explain");
    await sql.end({ timeout: 2 });
  }
});
