// Local rollback archive: gzip SQL under .claix/rollbacks/YYYY-MM-DD/ plus a
// tiny SQLite index. No encryption — this lives on the developer's machine.
import { createHash } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import path from "node:path";
import { gunzipSync, gzipSync } from "node:zlib";
import { loadNodeSqlite } from "../../sqlite-load.ts";

type DatabaseSync = import("node:sqlite").DatabaseSync;
function openSqliteIndex(file: string): DatabaseSync {
  const { DatabaseSync } = loadNodeSqlite();
  return new DatabaseSync(file);
}
import type { RollbackArtifact } from "./types.ts";
import { DEFAULT_WEBHOOK, type RollbackWebhookConfig } from "./webhook.ts";

export type RollbackDefaults = {
  enabled: boolean;
  dir: string;
  maxRows: number;
  retentionDays: number;
  maxStorageMb: number;
  webhook: RollbackWebhookConfig;
};

export { DEFAULT_WEBHOOK };

export type RollbackRecord = {
  id: string;
  decisionId: string;
  createdAt: string;
  operation: string;
  tableName: string;
  scope: string;
  rowCount: number;
  bytes: number;
  dialect: string;
  sha256: string;
  relativePath: string;
};

const SCHEMA = `
create table if not exists rollbacks (
  id text primary key,
  decision_id text not null,
  created_at text not null,
  operation text not null,
  table_name text not null,
  scope text not null,
  row_count integer not null,
  bytes integer not null,
  dialect text not null,
  sha256 text not null,
  relative_path text not null unique
);
create index if not exists rollbacks_created_at on rollbacks (created_at);
create index if not exists rollbacks_table on rollbacks (table_name);
`;

const DAY = /^\d{4}-\d{2}-\d{2}$/;
let lastPruneAt = 0;

function openIndex(root: string): DatabaseSync {
  mkdirSync(root, { recursive: true });
  const db = openSqliteIndex(path.join(root, "index.sqlite"));
  db.exec(SCHEMA);
  return db;
}

function sanitize(value: string): string {
  return value.replace(/[^a-zA-Z0-9._-]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 48) || "x";
}

function shortId(decisionId: string): string {
  return decisionId.replace(/[^a-zA-Z0-9]/g, "").slice(0, 8) || "dec";
}

function dayFolder(iso: string): string {
  return iso.slice(0, 10);
}

function timeStamp(iso: string): string {
  const d = new Date(iso);
  const hh = String(d.getUTCHours()).padStart(2, "0");
  const mm = String(d.getUTCMinutes()).padStart(2, "0");
  const ss = String(d.getUTCSeconds()).padStart(2, "0");
  return `${hh}${mm}${ss}`;
}

function rowOf(raw: Record<string, unknown>): RollbackRecord {
  return {
    id: String(raw.id),
    decisionId: String(raw.decision_id),
    createdAt: String(raw.created_at),
    operation: String(raw.operation),
    tableName: String(raw.table_name),
    scope: String(raw.scope),
    rowCount: Number(raw.row_count),
    bytes: Number(raw.bytes),
    dialect: String(raw.dialect),
    sha256: String(raw.sha256),
    relativePath: String(raw.relative_path),
  };
}

/** Absolute `configured` wins; otherwise resolve under `base` (CLAIX_DATA_DIR for the server). */
export function resolveRollbackRoot(base: string, configured: string): string {
  return path.isAbsolute(configured) ? configured : path.resolve(base, configured);
}

export function saveRollback(input: {
  root: string;
  decisionId: string;
  capturedAt: string;
  operation: string;
  table: string | null;
  dialect: string;
  artifact: RollbackArtifact;
}): RollbackRecord {
  const root = input.root;
  mkdirSync(root, { recursive: true });
  const day = dayFolder(input.capturedAt);
  const tablePart = sanitize((input.table ?? "unknown").replace(".", "_"));
  const op = sanitize(input.operation.toLowerCase());
  const id = shortId(input.decisionId);
  const fileName = `${timeStamp(input.capturedAt)}_${op}_${tablePart}_${id}.sql.gz`;
  const relativePath = path.join(day, fileName).split(path.sep).join("/");
  const absolute = path.join(root, day, fileName);
  mkdirSync(path.dirname(absolute), { recursive: true });

  const plain = Buffer.from(input.artifact.sql, "utf8");
  const sha256 = createHash("sha256").update(plain).digest("hex");
  writeFileSync(absolute, gzipSync(plain, { level: 6 }));

  const record: RollbackRecord = {
    id,
    decisionId: input.decisionId,
    createdAt: input.capturedAt,
    operation: input.operation.toLowerCase(),
    tableName: input.table ?? "",
    scope: input.artifact.scope,
    rowCount: input.artifact.rowCount,
    bytes: plain.byteLength,
    dialect: input.dialect,
    sha256,
    relativePath,
  };

  const db = openIndex(root);
  try {
    db.prepare(`
      insert into rollbacks (
        id, decision_id, created_at, operation, table_name, scope,
        row_count, bytes, dialect, sha256, relative_path
      ) values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      on conflict(id) do update set
        decision_id=excluded.decision_id,
        created_at=excluded.created_at,
        operation=excluded.operation,
        table_name=excluded.table_name,
        scope=excluded.scope,
        row_count=excluded.row_count,
        bytes=excluded.bytes,
        dialect=excluded.dialect,
        sha256=excluded.sha256,
        relative_path=excluded.relative_path
    `).run(
      record.id,
      record.decisionId,
      record.createdAt,
      record.operation,
      record.tableName,
      record.scope,
      record.rowCount,
      record.bytes,
      record.dialect,
      record.sha256,
      record.relativePath,
    );
  } finally {
    db.close();
  }
  return record;
}

export function listRollbacks(
  root: string,
  options: { table?: string; last?: number } = {},
): RollbackRecord[] {
  if (!existsSync(path.join(root, "index.sqlite"))) return [];
  const db = openIndex(root);
  try {
    const limit = options.last && options.last > 0 ? options.last : 100;
    const rows = options.table
      ? db.prepare(`
          select * from rollbacks
          where lower(table_name) like lower(?)
          order by created_at desc
          limit ?
        `).all(`%${options.table}%`, limit)
      : db.prepare(`select * from rollbacks order by created_at desc limit ?`).all(limit);
    return (rows as Record<string, unknown>[]).map(rowOf);
  } finally {
    db.close();
  }
}

export function findRollback(root: string, idOrDecision: string): RollbackRecord | null {
  if (!existsSync(path.join(root, "index.sqlite"))) return null;
  const db = openIndex(root);
  try {
    const row = db.prepare(`
      select * from rollbacks
      where id = ? or decision_id = ? or decision_id like ?
      order by created_at desc
      limit 1
    `).get(idOrDecision, idOrDecision, `${idOrDecision}%`) as Record<string, unknown> | undefined;
    return row ? rowOf(row) : null;
  } finally {
    db.close();
  }
}

export function readRollbackSql(root: string, record: RollbackRecord): string {
  const absolute = path.join(root, record.relativePath);
  const gz = readFileSync(absolute);
  const plain = gunzipSync(gz);
  const sha256 = createHash("sha256").update(plain).digest("hex");
  if (sha256 !== record.sha256) throw new Error("rollback digest mismatch");
  return plain.toString("utf8");
}

function removeFileAndEmptyDay(root: string, relativePath: string) {
  const absolute = path.join(root, relativePath);
  try {
    unlinkSync(absolute);
  } catch {
    // Missing file is fine — index is the source of truth for cleanup.
  }
  const day = path.dirname(absolute);
  try {
    if (existsSync(day) && readdirSync(day).length === 0) rmSync(day, { recursive: true, force: true });
  } catch {
    // Ignore races on the day folder.
  }
}

export function removeRollback(root: string, idOrDecision: string): boolean {
  const record = findRollback(root, idOrDecision);
  if (!record) return false;
  const db = openIndex(root);
  try {
    db.prepare(`delete from rollbacks where id = ?`).run(record.id);
  } finally {
    db.close();
  }
  removeFileAndEmptyDay(root, record.relativePath);
  return true;
}

export function clearRollbacks(root: string): number {
  const records = listRollbacks(root, { last: 100_000 });
  for (const record of records) removeRollback(root, record.id);
  return records.length;
}

function parseOlderThan(raw: string): number {
  const match = /^(\d+)([dhms])$/i.exec(raw.trim());
  if (!match) throw new Error(`invalid duration "${raw}" (use e.g. 1d, 12h, 30m)`);
  const n = Number(match[1]);
  const unit = match[2].toLowerCase();
  const ms = unit === "d" ? 86_400_000 : unit === "h" ? 3_600_000 : unit === "m" ? 60_000 : 1_000;
  return n * ms;
}

export function pruneRollbacks(
  root: string,
  options: { olderThanMs?: number; olderThan?: string; maxStorageMb?: number } = {},
): number {
  if (!existsSync(path.join(root, "index.sqlite"))) return 0;
  const olderThanMs = options.olderThanMs
    ?? (options.olderThan ? parseOlderThan(options.olderThan) : undefined);
  const records = listRollbacks(root, { last: 100_000 });
  let removed = 0;
  const now = Date.now();

  if (olderThanMs !== undefined) {
    for (const record of records) {
      if (now - Date.parse(record.createdAt) >= olderThanMs) {
        if (removeRollback(root, record.id)) removed += 1;
      }
    }
  }

  if (options.maxStorageMb !== undefined && options.maxStorageMb > 0) {
    const budget = options.maxStorageMb * 1024 * 1024;
    let remaining = listRollbacks(root, { last: 100_000 });
    let total = remaining.reduce((sum, row) => sum + row.bytes, 0);
    // FIFO by created_at ascending.
    remaining = remaining.slice().sort((a, b) => a.createdAt.localeCompare(b.createdAt));
    for (const record of remaining) {
      if (total <= budget) break;
      if (removeRollback(root, record.id)) {
        total -= record.bytes;
        removed += 1;
      }
    }
  }

  // Drop orphan day folders not referenced by the index.
  if (existsSync(root)) {
    for (const entry of readdirSync(root)) {
      if (!DAY.test(entry)) continue;
      const folder = path.join(root, entry);
      if (!statSync(folder).isDirectory()) continue;
      if (readdirSync(folder).length === 0) rmSync(folder, { recursive: true, force: true });
    }
  }
  return removed;
}

export function maybeAutoPrune(root: string, defaults: Pick<RollbackDefaults, "retentionDays" | "maxStorageMb">): number {
  const now = Date.now();
  if (now - lastPruneAt < 6 * 3_600_000) return 0;
  lastPruneAt = now;
  return pruneRollbacks(root, {
    olderThanMs: defaults.retentionDays * 86_400_000,
    maxStorageMb: defaults.maxStorageMb,
  });
}

export function formatRollbackTable(records: RollbackRecord[]): string {
  if (records.length === 0) return "(no rollbacks)";
  const header = ["ID", "TIME", "OP", "TABLE", "SCOPE", "ROWS", "SIZE"];
  const rows = records.map((r) => [
    r.id,
    r.createdAt.replace("T", " ").replace(/\.\d+Z$/, "Z"),
    r.operation.toUpperCase(),
    r.tableName || "-",
    r.scope,
    String(r.rowCount),
    r.bytes < 1024 ? `${r.bytes} B` : `${(r.bytes / 1024).toFixed(1)} KB`,
  ]);
  const widths = header.map((h, i) => Math.max(h.length, ...rows.map((row) => row[i].length)));
  const line = (cols: string[]) => cols.map((c, i) => c.padEnd(widths[i])).join("  ");
  return [line(header), ...rows.map(line)].join("\n");
}
