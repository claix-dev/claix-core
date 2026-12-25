// dry_run and changes_preview: no writes, no rollback files, no budget, no approval queue.
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";
import { API_KEY, testApp } from "../helpers.ts";

const ALLOW = `    allow_when: { op: lit, type: boolean, value: true }
    deny_message: denied`;

function sqliteFile(ddl: string): string {
  const file = path.join(mkdtempSync(path.join(tmpdir(), "claix-preview-")), "app.sqlite");
  const db = new DatabaseSync(file);
  db.exec(ddl);
  db.close();
  return file;
}

function guardDir(files: Record<string, string>): string {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-preview-cfg-"));
  mkdirSync(path.join(dir, "guards"), { recursive: true });
  mkdirSync(path.join(dir, "routes"), { recursive: true });
  for (const [name, text] of Object.entries(files)) writeFileSync(path.join(dir, name), text);
  return dir;
}

function qty(file: string, id: number): number | null {
  const db = new DatabaseSync(file, { readOnly: true });
  const row = db.prepare("select qty from items where id = ?").get(id) as { qty: number } | undefined;
  db.close();
  return row ? Number(row.qty) : null;
}

function gzCount(dataDir: string): number {
  const root = path.join(dataDir, "rollbacks");
  try {
    const walk = (dir: string): number => readdirSync(dir, { withFileTypes: true }).reduce((n, entry) => {
      const next = path.join(dir, entry.name);
      return n + (entry.isDirectory() ? walk(next) : entry.name.endsWith(".sql.gz") ? 1 : 0);
    }, 0);
    return walk(root);
  } catch {
    return 0;
  }
}

test("dry_run never writes, captures rollback, or consumes recent_actions", async () => {
  const file = sqliteFile("create table items (id integer primary key, qty integer not null); insert into items values (2, 20);");
  const cfg = guardDir({
    "guards/items-update.yaml": `
operation: update
execute_on_allow: true
rollback: true
rules:
  - title: Update qty under a tight budget
    applies_to: items
    effect: allow
    allow_when:
      op: lt
      left: { op: recent_actions, window_seconds: 60, same_table: true }
      right: { op: lit, type: number, value: "2" }
    deny_message: budget
`,
  });
  const { call, dataDir, close } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, cfg);
  try {
    for (let i = 0; i < 10; i++) {
      const preview = await call("POST", "/check-sql", { sql: "update items set qty = 7 where id = 2", dry_run: true });
      assert.equal(preview.status, 200, JSON.stringify(preview.body));
      assert.equal(preview.body.allowed, true);
      assert.equal(preview.body.executed, false);
      assert.equal(preview.body.dry_run, true);
      assert.equal(preview.body.rollback, undefined);
      assert.equal(preview.body.changes_preview.operation, "update");
      assert.equal(preview.body.changes_preview.rows[0].before.qty, 20);
      assert.equal(preview.body.changes_preview.rows[0].after.qty, 7);
    }
    assert.equal(qty(file, 2), 20);
    assert.equal(gzCount(dataDir), 0);
    const written = await call("POST", "/check-sql", { sql: "update items set qty = 7 where id = 2" });
    assert.equal(written.body.allowed, true, JSON.stringify(written.body));
    assert.equal(written.body.executed, true);
    assert.equal(qty(file, 2), 7);
  } finally {
    await close();
  }
});

test("dry_run needs_approval returns the preview and does not open an approval", async () => {
  const file = sqliteFile("create table items (id integer primary key, status text not null); insert into items values (2, 'open');");
  const cfg = guardDir({
    "guards/items-update.yaml": `
operation: update
rules:
  - title: Cancel needs a person
    applies_to: items
    effect: allow
${ALLOW}
    needs_approval_when: { op: lit, type: boolean, value: true }
    needs_approval_message: a person must approve
`,
  });
  const { call, callAdmin, close } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, cfg);
  try {
    const preview = await call("POST", "/check-sql", { sql: "update items set status = 'cancelled' where id = 2", dry_run: true });
    assert.equal(preview.body.needs_approval, true, JSON.stringify(preview.body));
    assert.equal(preview.body.decision_id, null);
    assert.equal(preview.body.dry_run, true);
    assert.ok(preview.body.changes_preview);
    const listed = await callAdmin("GET", "/approvals");
    assert.equal(listed.body.approvals.length, 0);

    const real = await call("POST", "/check-sql", { sql: "update items set status = 'cancelled' where id = 2" });
    assert.equal(real.body.needs_approval, true, JSON.stringify(real.body));
    assert.match(String(real.body.decision_id), /^[0-9a-f-]{36}$/);
    const shown = await callAdmin("GET", `/approvals/${real.body.decision_id}`);
    assert.equal(shown.body.approval.changes_preview.rows[0].after.status, "cancelled");
  } finally {
    await close();
  }
});

test("dry_run plus decision_id is refused and leaves the approval intact", async () => {
  const file = sqliteFile("create table items (id integer primary key, status text not null); insert into items values (2, 'open');");
  const cfg = guardDir({
    "guards/items-update.yaml": `
operation: update
execute_on_allow: true
rules:
  - title: Cancel needs a person
    applies_to: items
    effect: allow
${ALLOW}
    needs_approval_when: { op: lit, type: boolean, value: true }
    needs_approval_message: a person must approve
`,
  });
  const { call, callAdmin, approve, close } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, cfg);
  try {
    const pending = await call("POST", "/check-sql", { sql: "update items set status = 'cancelled' where id = 2" });
    const id = pending.body.decision_id as string;
    await approve(id);
    const conflict = await call("POST", "/check-sql", { sql: "update items set status = 'cancelled' where id = 2", dry_run: true, decision_id: id });
    assert.equal(conflict.status, 400);
    assert.equal(conflict.body.error, "dry_run_decision_conflict");
    const redeem = await call("POST", "/check-sql", { sql: "update items set status = 'cancelled' where id = 2", decision_id: id });
    assert.equal(redeem.body.allowed, true, JSON.stringify(redeem.body));
    assert.equal(redeem.body.executed, true);
    const shown = await callAdmin("GET", `/approvals/${id}`);
    assert.equal(shown.body.approval.status, "redeemed");
  } finally {
    await close();
  }
});

test("changes_preview redacts secrets, masks email, truncates text, and stays out of traces", async () => {
  const long = "x".repeat(1000);
  const file = sqliteFile(`
    create table items (
      id integer primary key,
      status text not null,
      customer_email text not null,
      password_hash text not null,
      note text not null,
      qty integer not null
    );
    insert into items values (2, 'open', 'jane.doe@example.com', 's3cret-hash', '${long}', 4);
  `);
  const cfg = guardDir({
    "routes/items.yaml": `
kind: open
tables:
  - name: items
    columns: [id, status, customer_email, password_hash, note, qty]
    masks:
      customer_email: email
`,
    "guards/items-update.yaml": `
operation: update
rules:
  - title: Update item
    applies_to: items
    effect: allow
${ALLOW}
`,
  });
  const { call, dataDir, close } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, cfg);
  try {
    const res = await call("POST", "/check-sql", {
      sql: "update items set status = 'paid', customer_email = 'other@example.com', password_hash = 'next-hash', note = note, qty = 4 where id = 2",
    });
    assert.equal(res.body.allowed, true, JSON.stringify(res.body));
    const row = res.body.changes_preview.rows[0];
    assert.deepEqual(row.changed_columns.sort(), ["customer_email", "password_hash", "status"]);
    assert.equal(row.after.password_hash, "[REDACTED]");
    assert.equal(row.before.customer_email, "j***@example.com");
    assert.equal(row.after.customer_email, "o***@example.com");
    assert.equal(row.before.status, "open");
    assert.equal("qty" in row.after, false);
    assert.equal("note" in row.after, false);
    const traced = readFileSync(path.join(dataDir, "traces.jsonl"), "utf8");
    assert.equal(traced.includes("jane.doe@example.com"), false);
    assert.equal(traced.includes("s3cret-hash"), false);
    assert.equal(traced.includes(long), false);
    assert.equal(traced.includes("next-hash"), false);

    const note = await call("POST", "/check-sql", { sql: `update items set note = '${"y".repeat(1000)}' where id = 2` });
    const text = String(note.body.changes_preview.rows[0].after.note);
    assert.equal(text.endsWith("…[truncated]"), true);
    assert.equal(text.length, 256 + "…[truncated]".length);
  } finally {
    await close();
  }
});

test("INSERT, UPDATE and DELETE previews stay READ ONLY on SQLite", async () => {
  const file = sqliteFile("create table items (id integer primary key, qty integer not null); insert into items values (2, 20);");
  const cfg = guardDir({
    "guards/items-insert.yaml": `
operation: insert
rules:
  - title: Insert item
    applies_to: items
    effect: allow
${ALLOW}
`,
    "guards/items-update.yaml": `
operation: update
rules:
  - title: Update item
    applies_to: items
    effect: allow
${ALLOW}
`,
    "guards/items-delete.yaml": `
operation: delete
rules:
  - title: Delete item
    applies_to: items
    effect: allow
${ALLOW}
`,
  });
  const { call, close } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, cfg);
  try {
    const inserted = await call("POST", "/check-sql", { sql: "insert into items (id, qty) values (3, 9)", dry_run: true });
    assert.equal(inserted.body.changes_preview.operation, "insert");
    assert.equal(inserted.body.changes_preview.rows[0].before, null);
    assert.equal(inserted.body.changes_preview.rows[0].after.qty, 9);
    const updated = await call("POST", "/check-sql", { sql: "update items set qty = 8 where id = 2", dry_run: true });
    assert.equal(updated.body.changes_preview.rows[0].before.qty, 20);
    assert.equal(updated.body.changes_preview.rows[0].after.qty, 8);
    const deleted = await call("POST", "/check-sql", { sql: "delete from items where id = 2", dry_run: true });
    assert.equal(deleted.body.changes_preview.rows[0].after, null);
    assert.equal(deleted.body.changes_preview.rows[0].before.qty, 20);
    assert.equal(qty(file, 2), 20);
  } finally {
    await close();
  }
});

test("MCP claix_preview_write and dry_run do not mutate SQLite", async () => {
  const file = sqliteFile("create table items (id integer primary key, qty integer not null); insert into items values (2, 20);");
  const cfg = guardDir({
    "guards/items-update.yaml": `
operation: update
execute_on_allow: true
rules:
  - title: Update item
    applies_to: items
    effect: allow
${ALLOW}
`,
  });
  const { app, close } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, cfg);
  const rpc = async (name: string, args: unknown) => {
    const res = await app.request("/mcp", {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${API_KEY}` },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }),
    });
    return (await res.json() as { result: { structuredContent: Record<string, unknown> } }).result.structuredContent;
  };
  try {
    const preview = await rpc("claix_preview_write", { sql: "update items set qty = 1 where id = 2" });
    assert.equal(preview.dry_run, true);
    assert.equal(preview.executed, false);
    assert.equal((preview.changes_preview as { rows: { after: { qty: number } }[] }).rows[0].after.qty, 1);
    const dry = await rpc("claix_guard_check", { sql: "update items set qty = 1 where id = 2", dry_run: true });
    assert.equal(dry.dry_run, true);
    assert.equal(dry.executed, false);
    assert.equal(qty(file, 2), 20);
  } finally {
    await close();
  }
});
