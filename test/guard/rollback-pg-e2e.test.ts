// Live PostgreSQL rollback apply check on a scratch database (audit_rb_*).
// Runs only with CLAIX_E2E=1 plus a login that may create databases:
//   CLAIX_E2E_PG_ADMIN=shop_owner:shop_owner_dev@127.0.0.1:5432
// The scratch database is dropped at the end.
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import postgres from "postgres";
import { applyRollback, postgresApplyScript } from "../../src/guard/rollback/apply.ts";
import { findRollback, markRollbackExecution, readRollbackSql, resolveRollbackRoot } from "../../src/guard/rollback/store.ts";
import { testApp } from "../helpers.ts";

const enabled = process.env.CLAIX_E2E === "1";
const match = /^([^:]+):([^@]*)@([^:]+):(\d+)$/.exec(process.env.CLAIX_E2E_PG_ADMIN ?? "");
const admin = match ? { user: match[1], password: match[2], host: match[3], port: Number(match[4]) } : null;

function configDir(): string {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-rb-pg-cfg-"));
  mkdirSync(path.join(dir, "guards"), { recursive: true });
  writeFileSync(path.join(dir, "guards", "items-update.yaml"), `
operation: update
rollback: true
rules:
  - title: Update qty
    applies_to: items
    effect: allow
    allow_when: { op: lit, type: boolean, value: true }
    deny_message: no
`);
  writeFileSync(path.join(dir, "rollback.yaml"), "allow_apply: true\n");
  return dir;
}

test("e2e postgres apply: a locked row fails fast as busy and changes nothing (M4)", { skip: !enabled || !admin }, async () => {
  const db = `audit_rb_${randomUUID().replaceAll("-", "").slice(0, 12)}`;
  const server = postgres({ ...admin!, database: "postgres", max: 1, onnotice: () => {} });
  await server.unsafe(`create database ${db}`);
  const scratch = postgres({ ...admin!, database: db, max: 2, onnotice: () => {} });
  try {
    await scratch.unsafe("create table items (id int primary key, qty int not null); insert into items values (1, 10), (2, 20)");
    const qty = async () => Number((await scratch.unsafe("select qty from items where id = 2"))[0].qty);
    const { call, callAdmin, ctx, dataDir } = testApp({
      CLAIX_DB_ENGINE: "postgres",
      CLAIX_DB_HOST: admin!.host,
      CLAIX_DB_PORT: String(admin!.port),
      CLAIX_DB_NAME: db,
      CLAIX_DB_USER: admin!.user,
      CLAIX_DB_PASSWORD: admin!.password,
      CLAIX_DB_SSL: "disable",
    }, configDir());
    // Capture through the guard, run the write here, then record it as executed
    // the way the handler does after Core's own verified write.
    const written = await call("POST", "/check-sql", { sql: "update items set qty = 7 where id = 2" });
    assert.equal(written.body.allowed, true, JSON.stringify(written.body));
    await scratch.unsafe("update items set qty = 7 where id = 2");
    assert.equal(await qty(), 7);
    const root = resolveRollbackRoot(dataDir, ".claix/rollbacks");
    markRollbackExecution(root, written.body.decision_id, "executed");

    const held = await scratch.reserve();
    await held.unsafe("begin");
    await held.unsafe("select 1 from items where id = 2 for update");

    // The bounded script on its own: the lock wait ends server-side with 55P03.
    const script = postgresApplyScript(await readRollbackSql(root, findRollback(root, written.body.decision_id)!));
    const direct = postgres({ ...admin!, database: db, max: 1, onnotice: () => {} });
    const scriptStarted = Date.now();
    await assert.rejects(direct.unsafe(script).simple(), (error: { code?: string }) => error.code === "55P03");
    assert.ok(Date.now() - scriptStarted < 4000, `script waited ${Date.now() - scriptStarted} ms`);
    await direct.end({ timeout: 1 });
    assert.equal(await qty(), 7);

    const started = Date.now();
    const busy = await applyRollback(ctx, written.body.decision_id);
    const elapsed = Date.now() - started;
    await held.unsafe("commit");
    held.release();
    assert.ok(!busy.ok);
    assert.equal(busy.code, "rollback_apply_busy", JSON.stringify(busy));
    assert.equal(busy.status, 503);
    assert.doesNotMatch(busy.message, /lock timeout|canceling statement/i);
    assert.ok(elapsed < 8000, `apply waited ${elapsed} ms`);
    assert.equal(await qty(), 7);
    assert.equal(findRollback(root, written.body.decision_id)?.appliedAt, null);

    const applied = await callAdmin("POST", `/rollback/${written.body.decision_id}/apply`);
    assert.equal(applied.status, 200, JSON.stringify(applied.body));
    assert.equal(await qty(), 20);
  } finally {
    await scratch.end({ timeout: 1 });
    await server.unsafe(`drop database if exists ${db} with (force)`);
    await server.end({ timeout: 1 });
  }
});
