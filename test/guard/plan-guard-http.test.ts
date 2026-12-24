// HTTP /check-sql returns plan_guard deny codes, plan_summary, and the unindexed child FK.
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { testApp } from "../helpers.ts";

function shop() {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-plan-http-"));
  mkdirSync(path.join(dir, "guards"), { recursive: true });
  const file = path.join(dir, "shop.sqlite");
  const db = new DatabaseSync(file);
  db.exec(`
    create table plan_orders (
      id integer primary key,
      tenant_id integer not null,
      status text not null,
      external_ref text not null,
      amount integer not null
    );
    create index plan_orders_tenant_status on plan_orders (tenant_id, status);
    create table plan_notes (
      id integer primary key,
      order_id integer not null references plan_orders(id)
    );
  `);
  const insert = db.prepare("insert into plan_orders (id, tenant_id, status, external_ref, amount) values (?, 1, 'open', ?, 10)");
  db.exec("begin");
  for (let i = 1; i <= 2000; i++) insert.run(i, `ref-${i}`);
  db.exec("commit");
  db.close();
  writeFileSync(path.join(dir, "guards", "plan-update.yaml"), `
operation: update
plan_guard:
  block_full_table_scan: true
  full_scan_min_rows: 1000
  require_fk_indexes: true
rules:
  - title: Permit plan updates
    applies_to: plan_orders
    allow_when: { op: lit, type: boolean, value: true }
    deny_message: no
`);
  writeFileSync(path.join(dir, "guards", "plan-delete.yaml"), `
operation: delete
plan_guard:
  block_full_table_scan: true
  full_scan_min_rows: 1000
  require_fk_indexes: true
rules:
  - title: Permit plan deletes
    applies_to: plan_orders
    allow_when: { op: lit, type: boolean, value: true }
    deny_message: no
`);
  return { dir, file };
}

test("HTTP /check-sql includes plan_summary and the unindexed child FK without secrets", async () => {
  const { dir, file } = shop();
  const app = testApp({
    CLAIX_DB_ENGINE: "sqlite",
    CLAIX_DB_PATH: file,
    CLAIX_DB_SCHEMA: "main",
    CLAIX_DB_PASSWORD: "super-secret-password",
  }, dir);
  try {
    const scan = await app.call("POST", "/check-sql", { sql: "update plan_orders set amount = 11 where external_ref = 'ref-7'" });
    assert.equal(scan.status, 200);
    assert.equal(scan.body.allowed, false);
    assert.equal(scan.body.code, "full_table_scan_blocked");
    assert.ok(scan.body.plan_summary);
    assert.equal(typeof scan.body.plan_summary.scan_type, "string");
    const scanText = JSON.stringify(scan.body);
    assert.doesNotMatch(scanText, /super-secret-password/);
    assert.doesNotMatch(scanText, /claix_agent_dev/);

    const fk = await app.call("POST", "/check-sql", { sql: "delete from plan_orders where id = 7" });
    assert.equal(fk.status, 200);
    assert.equal(fk.body.allowed, false);
    assert.equal(fk.body.code, "unindexed_foreign_key_blocked");
    assert.ok(fk.body.plan_summary);
    assert.match(String(fk.body.reason), /plan_notes\.order_id/);
    const fkText = JSON.stringify(fk.body);
    assert.doesNotMatch(fkText, /super-secret-password/);

    const amount = await app.call("POST", "/check-sql", { sql: "update plan_orders set amount = 50 where id = 7" });
    assert.equal(amount.status, 200);
    assert.equal(amount.body.allowed, true, amount.body.reason);
    assert.ok(amount.body.plan_summary);
  } finally {
    await app.close();
  }
});
