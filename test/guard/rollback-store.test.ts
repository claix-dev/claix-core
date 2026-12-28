import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";
import {
  AmbiguousRollbackId,
  clearRollbacks,
  closeRollbackStore,
  findRollback,
  formatRollbackTable,
  listRollbacks,
  pruneRollbacks,
  readRollbackSql,
  removeRollback,
  saveRollback,
} from "../../src/guard/rollback/store.ts";
import { stampArtifact } from "../../src/guard/rollback/meta.ts";

test("rollback store saves gzip SQL, lists, shows, prunes and clears", async () => {
  const root = mkdtempSync(path.join(tmpdir(), "claix-rb-"));
  try {
    const first = await saveRollback({
      root,
      decisionId: "dec-aaaa1111-bbbb-cccc-dddd-eeeeeeeeeeee",
      capturedAt: "2020-01-01T11:30:45.000Z",
      operation: "update",
      table: "public.orders",
      dialect: "postgres",
      artifact: { sql: "UPDATE public.orders SET amount = 1 WHERE id = 2;", scope: "rows", rowCount: 1 },
    });
    const second = await saveRollback({
      root,
      decisionId: "dec-bbbb2222-bbbb-cccc-dddd-eeeeeeeeeeee",
      capturedAt: "2020-01-01T11:42:10.000Z",
      operation: "delete",
      table: "public.users",
      dialect: "postgres",
      artifact: { sql: "INSERT INTO public.users(id) VALUES (1);", scope: "rows", rowCount: 3 },
    });
    assert.equal(first.id.length, 8);
    assert.match(first.relativePath, /^2020-01-01\/113045_update_public_orders_/);
    assert.equal(listRollbacks(root).length, 2);
    assert.equal(listRollbacks(root, { table: "users", last: 10 }).length, 1);
    const found = findRollback(root, second.id);
    assert.ok(found);
    assert.equal(await readRollbackSql(root, found), "INSERT INTO public.users(id) VALUES (1);");
    assert.match(formatRollbackTable([found]), /DELETE/);
    assert.equal(removeRollback(root, first.id), true);
    assert.equal(listRollbacks(root).length, 1);
    assert.equal(pruneRollbacks(root, { olderThan: "1s" }), 1);
    assert.equal(listRollbacks(root).length, 0);

    await saveRollback({
      root,
      decisionId: "dec-cccc3333",
      capturedAt: new Date().toISOString(),
      operation: "insert",
      table: "public.orders",
      dialect: "mysql",
      artifact: { sql: "DELETE FROM orders WHERE id = 9;", scope: "rows", rowCount: 1 },
    });
    assert.equal(clearRollbacks(root), 1);
    assert.equal(listRollbacks(root).length, 0);
  } finally {
    closeRollbackStore(root);
    rmSync(root, { recursive: true, force: true });
  }
});

test("rollback store keys by full decision_id, stamps metadata and writes atomically", async () => {
  const root = mkdtempSync(path.join(tmpdir(), "claix-rb-meta-"));
  try {
    const decisionId = "11111111-2222-3333-4444-555555555555";
    const artifact = stampArtifact({
      sql: "-- CLAIX SURGICAL ROLLBACK SCRIPT\n-- Decision ID: x\nBEGIN;\nCOMMIT;\n",
      scope: "rows_only",
      rowCount: 1,
      probes: {
        dialect: "sqlite",
        schema: "main",
        table: "items",
        columns: ["id", "name"],
        pk: ["id"],
        rows: [{ key: ["i:2"], before: ["i:2", "t:62"], after: null }],
      },
    }, {
      statementHash: "abc123",
      expectedRowCount: 1,
      pksHash: "pkhash",
      tenant: "acme",
      actor: "agent-1",
      scope: "rows_only",
    });
    const record = await saveRollback({
      root,
      decisionId,
      capturedAt: "2020-01-02T03:04:05.000Z",
      operation: "delete",
      table: "main.items",
      dialect: "sqlite",
      artifact,
      statementHash: "abc123",
      expectedRowCount: 1,
      pksHash: "pkhash",
      tenant: "acme",
      actor: "agent-1",
    });
    assert.equal(record.decisionId, decisionId);
    assert.equal(record.statementHash, "abc123");
    assert.equal(record.expectedRowCount, 1);
    assert.equal(record.pksHash, "pkhash");
    assert.equal(record.tenant, "acme");
    assert.equal(record.actor, "agent-1");
    assert.equal(record.scope, "rows_only");
    assert.equal(record.probes?.rows[0].key[0], "i:2");
    const found = findRollback(root, decisionId.slice(0, 12));
    assert.equal(found?.decisionId, decisionId);
    const sql = await readRollbackSql(root, record);
    assert.match(sql, /Statement Hash: abc123/);
    assert.match(sql, /Expected Row Count: 1/);
    assert.match(sql, /PKs Hash: pkhash/);
    assert.match(sql, /Tenant: acme/);
    assert.match(sql, /Actor: agent-1/);
    assert.match(sql, /rows_only/);
    const day = path.join(root, "2020-01-02");
    assert.equal(readdirSync(day).some((name) => name.includes(".tmp.")), false);

    await saveRollback({
      root,
      decisionId: "11111111-9999-3333-4444-555555555555",
      capturedAt: "2020-01-02T03:04:06.000Z",
      operation: "delete",
      table: "main.items",
      dialect: "sqlite",
      artifact: { sql: "SELECT 1;", scope: "rows", rowCount: 1 },
    });
    assert.throws(() => findRollback(root, "11111111"), AmbiguousRollbackId);
  } finally {
    closeRollbackStore(root);
    rmSync(root, { recursive: true, force: true });
  }
});

test("rollback store deletes the gzip file when the index insert fails", async () => {
  const root = mkdtempSync(path.join(tmpdir(), "claix-rb-orphan-"));
  try {
    mkdirSync(path.join(root, "index.sqlite"));
    await assert.rejects(() => saveRollback({
      root,
      decisionId: "orphan-decision",
      capturedAt: "2020-01-03T01:02:03.000Z",
      operation: "delete",
      table: "main.items",
      dialect: "sqlite",
      artifact: { sql: "SELECT 1;", scope: "rows", rowCount: 1 },
    }));
    const day = path.join(root, "2020-01-03");
    if (existsSync(day)) {
      assert.deepEqual(readdirSync(day).filter((name) => name.endsWith(".sql.gz")), []);
    }
  } finally {
    closeRollbackStore(root);
    rmSync(root, { recursive: true, force: true });
  }
});

const sample = (root: string, decisionId: string) =>
  saveRollback({
    root,
    decisionId,
    capturedAt: new Date().toISOString(),
    operation: "update",
    table: "public.orders",
    dialect: "postgres",
    artifact: { sql: "UPDATE public.orders SET amount = 1 WHERE id = 2;", scope: "rows", rowCount: 1 },
  });

function editIndex(root: string, sql: string, ...params: (string | null)[]) {
  const db = new DatabaseSync(path.join(root, "index.sqlite"));
  db.prepare(sql).run(...params);
  db.close();
}

test("index rows are MAC-protected; tampered rows are flagged and their paths never followed (L10)", async () => {
  const root = mkdtempSync(path.join(tmpdir(), "claix-rb-mac-"));
  const outside = mkdtempSync(path.join(tmpdir(), "claix-rb-outside-"));
  try {
    const id = "aaaa1111-0000-4000-8000-000000000001";
    const saved = await sample(root, id);
    assert.equal(findRollback(root, id)?.integrity, "ok");
    const victim = path.join(outside, "victim.sql.gz");
    writeFileSync(victim, "keep");
    const escape = path.relative(root, victim).split(path.sep).join("/");
    editIndex(root, "update rollbacks set relative_path = ? where decision_id = ?", escape, id);
    const tampered = findRollback(root, id)!;
    assert.equal(tampered.integrity, "invalid");
    await assert.rejects(() => readRollbackSql(root, tampered));
    assert.match(formatRollbackTable([tampered]), /tampered/);
    removeRollback(root, id);
    assert.equal(readFileSync(victim, "utf8"), "keep");

    const legacy = "aaaa2222-0000-4000-8000-000000000002";
    await sample(root, legacy);
    editIndex(root, "update rollbacks set mac = null where decision_id = ?", legacy);
    assert.equal(findRollback(root, legacy)?.integrity, "missing");
    assert.ok(saved.relativePath);

    const claimed = "aaaa3333-0000-4000-8000-000000000003";
    await saveRollback({
      root,
      decisionId: claimed,
      capturedAt: "2020-01-01T12:00:00.000Z",
      operation: "update",
      table: "public.orders",
      dialect: "postgres",
      artifact: { sql: "UPDATE public.orders SET amount = 1 WHERE id = 2;", scope: "rows", rowCount: 1 },
      principal: "user_a",
      agent: "support-bot",
      claims: { plan: "pro" },
    });
    assert.equal(findRollback(root, claimed)?.integrity, "ok");
    editIndex(root, "update rollbacks set claims_json = ? where decision_id = ?", JSON.stringify({ plan: "admin" }), claimed);
    assert.equal(findRollback(root, claimed)?.integrity, "invalid");
  } finally {
    closeRollbackStore(root);
    rmSync(root, { recursive: true, force: true });
    rmSync(outside, { recursive: true, force: true });
  }
});

test("store writes leave no temp files and the index key is private (L11)", async () => {
  const root = mkdtempSync(path.join(tmpdir(), "claix-rb-atomic-"));
  try {
    await sample(root, "bbbb2222-0000-4000-8000-000000000001");
    await sample(root, "bbbb3333-0000-4000-8000-000000000002");
    const key = readFileSync(path.join(root, "index.key"), "utf8").trim();
    assert.match(key, /^[0-9a-f]{64}$/);
    if (process.platform !== "win32") {
      assert.equal(statSync(path.join(root, "index.key")).mode & 0o777, 0o600);
    }
    const all = readdirSync(root, { recursive: true }).map(String);
    assert.deepEqual(all.filter((name) => /\.tmp/.test(name)), []);
  } finally {
    closeRollbackStore(root);
    rmSync(root, { recursive: true, force: true });
  }
});

test("lookups treat LIKE metacharacters literally and prefixes can be disabled (M1)", async () => {
  const root = mkdtempSync(path.join(tmpdir(), "claix-rb-like-"));
  try {
    const id = "cccc3333-0000-4000-8000-000000000001";
    await sample(root, id);
    for (const raw of ["%", "%%%%%%%%", "________", "cccc%", "cccc3333-%"]) {
      assert.equal(findRollback(root, raw), null, raw);
    }
    assert.equal(findRollback(root, id.slice(0, 12))?.decisionId, id);
    assert.equal(findRollback(root, id.slice(0, 12), { prefix: false }), null);
    assert.equal(findRollback(root, id, { prefix: false })?.decisionId, id);
    assert.equal(listRollbacks(root, { table: "%" }).length, 0);
  } finally {
    closeRollbackStore(root);
    rmSync(root, { recursive: true, force: true });
  }
});

test("two captures in the same second that share the short id keep separate archives", async () => {
  const root = mkdtempSync(path.join(tmpdir(), "claix-rb-"));
  try {
    const base = { root, capturedAt: "2020-01-01T11:30:45.000Z", operation: "update", table: "public.orders", dialect: "postgres" as const };
    const a = await saveRollback({ ...base, decisionId: "abcd1234-0000-4000-8000-000000000001", artifact: { sql: "UPDATE a;", scope: "rows", rowCount: 1 } });
    const b = await saveRollback({ ...base, decisionId: "abcd1234-0000-4000-8000-000000000002", artifact: { sql: "UPDATE b;", scope: "rows", rowCount: 1 } });
    assert.equal(a.id, b.id, "same short id");
    assert.notEqual(a.relativePath, b.relativePath);
    assert.equal(await readRollbackSql(root, findRollback(root, a.decisionId)!), "UPDATE a;");
    assert.equal(await readRollbackSql(root, findRollback(root, b.decisionId)!), "UPDATE b;");
    assert.equal(removeRollback(root, b.decisionId), true);
    assert.equal(await readRollbackSql(root, findRollback(root, a.decisionId)!), "UPDATE a;", "removing one keeps the other archive");
  } finally {
    closeRollbackStore(root);
    rmSync(root, { recursive: true, force: true });
  }
});

const MAC_V4 = [
  "decision_id", "id", "created_at", "operation", "table_name", "scope", "row_count", "bytes",
  "dialect", "sha256", "relative_path", "statement_hash", "expected_row_count", "pks_hash",
  "tenant", "actor", "probes_json", "expires_at", "invariants_json", "tenant_id",
  "task_id", "task_seq", "target_key", "principal_id", "agent_id", "claims_json",
];

test("MAC v4 DML rows still verify, and tampering v5 fields fails closed", async () => {
  const root = mkdtempSync(path.join(tmpdir(), "claix-rb-mac-v4-"));
  try {
    const id = "dddd4444-0000-4000-8000-000000000001";
    await sample(root, id);
    const db = new DatabaseSync(path.join(root, "index.sqlite"));
    const row = db.prepare("select * from rollbacks where decision_id = ?").get(id) as Record<string, unknown>;
    const key = Buffer.from(readFileSync(path.join(root, "index.key"), "utf8").trim(), "hex");
    const fields = MAC_V4.map((name) => row[name] == null ? null : String(row[name]));
    const mac = createHmac("sha256", key).update(JSON.stringify(["claix-rollback-v4", ...fields])).digest("hex");
    db.prepare("update rollbacks set mac = ? where decision_id = ?").run(mac, id);
    db.close();
    closeRollbackStore(root);
    assert.equal(findRollback(root, id)?.integrity, "ok");
    const tampers: [string, string][] = [
      ["rollback_fidelity", "full"],
      ["pre_catalog_witness", "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],
      ["post_catalog_witness", "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"],
      ["non_transactional_ddl", "1"],
      ["scope", "schema"],
    ];
    for (const [column, value] of tampers) {
      const tamper = new DatabaseSync(path.join(root, "index.sqlite"));
      tamper.prepare("update rollbacks set rollback_fidelity = null, pre_catalog_witness = null, post_catalog_witness = null, non_transactional_ddl = null, scope = ?, mac = ? where decision_id = ?")
        .run(String(row.scope), mac, id);
      tamper.prepare(`update rollbacks set ${column} = ? where decision_id = ?`).run(value, id);
      tamper.close();
      closeRollbackStore(root);
      assert.equal(findRollback(root, id)?.integrity, "invalid", column);
    }
  } finally {
    closeRollbackStore(root);
    rmSync(root, { recursive: true, force: true });
  }
});