// Local rollback archive: gzip SQL under .claix/rollbacks/YYYY-MM-DD/ plus a
// tiny SQLite index. No encryption — this lives on the developer's machine.
import { createHash, randomBytes } from "node:crypto";
import {
  chmodSync,
  closeSync,
  existsSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import path from "node:path";
import { gunzipSync, gzipSync } from "node:zlib";
import { loadNodeSqlite } from "../../sqlite-load.ts";

type DatabaseSync = import("node:sqlite").DatabaseSync;
function openSqliteIndex(file: string): DatabaseSync {
  const { DatabaseSync } = loadNodeSqlite();
  return new DatabaseSync(file);
}
import type { RollbackArtifact, RollbackVerifyPlan } from "./types.ts";
import { DEFAULT_WEBHOOK, type RollbackWebhookConfig } from "./webhook.ts";

export type RollbackDefaults = {
  enabled: boolean;
  dir: string;
  maxRows: number;
  retentionDays: number;
  maxStorageMb: number;
  webhook: RollbackWebhookConfig;
  /** When true, HTTP/MCP may apply a stored rollback. CLI still requires --yes. */
  allowApply: boolean;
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
  statementHash: string | null;
  expectedRowCount: number | null;
  pksHash: string | null;
  tenant: string | null;
  actor: string | null;
  probes: RollbackVerifyPlan | null;
  appliedAt: string | null;
  executionStatus: string | null;
};

export class AmbiguousRollbackId extends Error {
  constructor(readonly query: string, readonly matches: string[]) {
    super(`rollback id "${query}" matches more than one record`);
  }
}

const SCHEMA = `
create table if not exists rollbacks (
  decision_id text primary key,
  id text not null,
  created_at text not null,
  operation text not null,
  table_name text not null,
  scope text not null,
  row_count integer not null,
  bytes integer not null,
  dialect text not null,
  sha256 text not null,
  relative_path text not null unique,
  statement_hash text,
  expected_row_count integer,
  pks_hash text,
  tenant text,
  actor text,
  probes_json text,
  applied_at text,
  execution_status text,
  applying_at text
);
create index if not exists rollbacks_created_at on rollbacks (created_at);
create index if not exists rollbacks_table on rollbacks (table_name);
create index if not exists rollbacks_short_id on rollbacks (id);
`;

const DAY = /^\d{4}-\d{2}-\d{2}$/;
let lastPruneAt = 0;

function ensureDir(dir: string) {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  try {
    chmodSync(dir, 0o700);
  } catch {
    // Windows ignores POSIX modes.
  }
}

function atomicWrite(absolute: string, data: Buffer) {
  ensureDir(path.dirname(absolute));
  const tmp = `${absolute}.tmp.${process.pid}.${randomBytes(6).toString("hex")}`;
  const fd = openSync(tmp, "w", 0o600);
  try {
    writeSync(fd, data);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  try {
    chmodSync(tmp, 0o600);
  } catch {
    // Windows ignores POSIX modes.
  }
  renameSync(tmp, absolute);
  try {
    chmodSync(absolute, 0o600);
  } catch {
    // Windows ignores POSIX modes.
  }
}

function tableColumns(db: DatabaseSync): { name: string; pk: number }[] {
  return db.prepare("pragma table_info(rollbacks)").all() as { name: string; pk: number }[];
}

function ensureApplyColumns(db: DatabaseSync) {
  const names = new Set(tableColumns(db).map((column) => column.name));
  if (names.size === 0) return;
  if (!names.has("applied_at")) db.exec("alter table rollbacks add column applied_at text");
  if (!names.has("execution_status")) db.exec("alter table rollbacks add column execution_status text");
  if (!names.has("applying_at")) db.exec("alter table rollbacks add column applying_at text");
}

const APPLYING_STALE_MS = 60_000;

function staleApplyingBefore(): string {
  return new Date(Date.now() - APPLYING_STALE_MS).toISOString();
}

function recoverStaleApplying(db: DatabaseSync) {
  db.prepare(`
    update rollbacks
    set execution_status = 'executed', applying_at = null
    where execution_status = 'applying'
      and applied_at is null
      and (applying_at is null or applying_at <= ?)
  `).run(staleApplyingBefore());
}

function migrateIndex(db: DatabaseSync) {
  const columns = tableColumns(db);
  if (columns.length === 0) {
    db.exec(SCHEMA);
    return;
  }
  const names = new Set(columns.map((column) => column.name));
  const decisionPk = columns.some((column) => column.name === "decision_id" && Number(column.pk) === 1);
  if (decisionPk && names.has("probes_json") && names.has("statement_hash")) {
    db.exec(SCHEMA);
    ensureApplyColumns(db);
    return;
  }
  db.exec(`
    create table rollbacks_v2 (
      decision_id text primary key,
      id text not null,
      created_at text not null,
      operation text not null,
      table_name text not null,
      scope text not null,
      row_count integer not null,
      bytes integer not null,
      dialect text not null,
      sha256 text not null,
      relative_path text not null unique,
      statement_hash text,
      expected_row_count integer,
      pks_hash text,
      tenant text,
      actor text,
      probes_json text,
      applied_at text,
      execution_status text,
      applying_at text
    );
  `);
  const short = names.has("id") ? "id" : "substr(replace(decision_id, '-', ''), 1, 8)";
  db.exec(`
    insert into rollbacks_v2 (
      decision_id, id, created_at, operation, table_name, scope, row_count, bytes,
      dialect, sha256, relative_path, statement_hash, expected_row_count, pks_hash, tenant, actor, probes_json
    )
    select decision_id, ${short}, created_at, operation, table_name, scope, row_count, bytes,
      dialect, sha256, relative_path, null, row_count, null, null, null, null
    from rollbacks;
    drop table rollbacks;
    alter table rollbacks_v2 rename to rollbacks;
  `);
  db.exec(SCHEMA);
  ensureApplyColumns(db);
}

function openIndex(root: string): DatabaseSync {
  ensureDir(root);
  const file = path.join(root, "index.sqlite");
  const db = openSqliteIndex(file);
  try {
    chmodSync(file, 0o600);
  } catch {
    // Windows ignores POSIX modes.
  }
  db.exec("PRAGMA busy_timeout = 5000");
  migrateIndex(db);
  recoverStaleApplying(db);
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

function parseProbes(raw: unknown): RollbackVerifyPlan | null {
  if (typeof raw !== "string" || !raw) return null;
  try {
    return JSON.parse(raw) as RollbackVerifyPlan;
  } catch {
    return null;
  }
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
    statementHash: raw.statement_hash == null ? null : String(raw.statement_hash),
    expectedRowCount: raw.expected_row_count == null ? null : Number(raw.expected_row_count),
    pksHash: raw.pks_hash == null ? null : String(raw.pks_hash),
    tenant: raw.tenant == null ? null : String(raw.tenant),
    actor: raw.actor == null ? null : String(raw.actor),
    probes: parseProbes(raw.probes_json),
    appliedAt: raw.applied_at == null ? null : String(raw.applied_at),
    executionStatus: raw.execution_status == null ? null : String(raw.execution_status),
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
  statementHash?: string | null;
  expectedRowCount?: number | null;
  pksHash?: string | null;
  tenant?: string | null;
  actor?: string | null;
}): RollbackRecord {
  const root = input.root;
  ensureDir(root);
  const day = dayFolder(input.capturedAt);
  const tablePart = sanitize((input.table ?? "unknown").replace(".", "_"));
  const op = sanitize(input.operation.toLowerCase());
  const id = shortId(input.decisionId);
  const fileName = `${timeStamp(input.capturedAt)}_${op}_${tablePart}_${id}.sql.gz`;
  const relativePath = path.join(day, fileName).split(path.sep).join("/");
  const absolute = path.join(root, day, fileName);

  const plain = Buffer.from(input.artifact.sql, "utf8");
  const sha256 = createHash("sha256").update(plain).digest("hex");
  atomicWrite(absolute, gzipSync(plain, { level: 6 }));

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
    statementHash: input.statementHash ?? null,
    expectedRowCount: input.expectedRowCount ?? input.artifact.rowCount,
    pksHash: input.pksHash ?? null,
    tenant: input.tenant ?? null,
    actor: input.actor ?? null,
    probes: input.artifact.probes ?? null,
    appliedAt: null,
    executionStatus: null,
  };

  let db: DatabaseSync | undefined;
  try {
    db = openIndex(root);
    db.prepare(`
      insert into rollbacks (
        decision_id, id, created_at, operation, table_name, scope,
        row_count, bytes, dialect, sha256, relative_path,
        statement_hash, expected_row_count, pks_hash, tenant, actor, probes_json
      ) values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      on conflict(decision_id) do update set
        id=excluded.id,
        created_at=excluded.created_at,
        operation=excluded.operation,
        table_name=excluded.table_name,
        scope=excluded.scope,
        row_count=excluded.row_count,
        bytes=excluded.bytes,
        dialect=excluded.dialect,
        sha256=excluded.sha256,
        relative_path=excluded.relative_path,
        statement_hash=excluded.statement_hash,
        expected_row_count=excluded.expected_row_count,
        pks_hash=excluded.pks_hash,
        tenant=excluded.tenant,
        actor=excluded.actor,
        probes_json=excluded.probes_json
    `).run(
      record.decisionId,
      record.id,
      record.createdAt,
      record.operation,
      record.tableName,
      record.scope,
      record.rowCount,
      record.bytes,
      record.dialect,
      record.sha256,
      record.relativePath,
      record.statementHash,
      record.expectedRowCount,
      record.pksHash,
      record.tenant,
      record.actor,
      record.probes ? JSON.stringify(record.probes) : null,
    );
  } catch (error) {
    try {
      unlinkSync(absolute);
    } catch {
      // The index is the source of truth; a leftover file is cleaned on the next prune.
    }
    throw error;
  } finally {
    db?.close();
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
    const exact = db.prepare(`select * from rollbacks where decision_id = ? or id = ?`).all(idOrDecision, idOrDecision) as Record<string, unknown>[];
    if (exact.length === 1) return rowOf(exact[0]);
    if (exact.length > 1) throw new AmbiguousRollbackId(idOrDecision, exact.map((row) => String(row.decision_id)));
    const prefix = db.prepare(`
      select * from rollbacks
      where decision_id like ? or id like ?
      order by created_at desc
    `).all(`${idOrDecision}%`, `${idOrDecision}%`) as Record<string, unknown>[];
    if (prefix.length === 0) return null;
    if (prefix.length > 1) throw new AmbiguousRollbackId(idOrDecision, prefix.map((row) => String(row.decision_id)));
    return rowOf(prefix[0]);
  } finally {
    db.close();
  }
}

/** Atomically marks a rollback as applying. Returns false when it was already applied. */
export function claimRollbackApply(root: string, decisionId: string): boolean {
  const db = openIndex(root);
  try {
    const now = new Date().toISOString();
    const result = db.prepare(`
      update rollbacks
      set execution_status = 'applying', applying_at = ?
      where decision_id = ? and applied_at is null
        and (
          ifnull(execution_status, '') != 'applying'
          or applying_at is null
          or applying_at <= ?
        )
    `).run(now, decisionId, staleApplyingBefore()) as { changes?: number };
    return Number(result.changes ?? 0) === 1;
  } finally {
    db.close();
  }
}

export function unclaimRollbackApply(root: string, decisionId: string) {
  const db = openIndex(root);
  try {
    db.prepare(`
      update rollbacks
      set applied_at = null, execution_status = 'executed', applying_at = null
      where decision_id = ? and execution_status = 'applying'
    `).run(decisionId);
  } finally {
    db.close();
  }
}

export function markRollbackApplied(root: string, decisionId: string, appliedAt: string) {
  const db = openIndex(root);
  try {
    db.prepare(`
      update rollbacks
      set applied_at = ?, execution_status = 'applied', applying_at = null
      where decision_id = ?
    `).run(appliedAt, decisionId);
  } finally {
    db.close();
  }
}

export function markRollbackExecution(root: string, decisionId: string, status: "executed" | "not_applied") {
  if (!existsSync(path.join(root, "index.sqlite"))) return;
  const db = openIndex(root);
  try {
    db.prepare(`update rollbacks set execution_status = ? where decision_id = ?`).run(status, decisionId);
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
    db.prepare(`delete from rollbacks where decision_id = ?`).run(record.decisionId);
  } finally {
    db.close();
  }
  removeFileAndEmptyDay(root, record.relativePath);
  return true;
}

export function clearRollbacks(root: string): number {
  const records = listRollbacks(root, { last: 100_000 });
  for (const record of records) removeRollback(root, record.decisionId);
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
        if (removeRollback(root, record.decisionId)) removed += 1;
      }
    }
  }

  if (options.maxStorageMb !== undefined && options.maxStorageMb > 0) {
    const budget = options.maxStorageMb * 1024 * 1024;
    let remaining = listRollbacks(root, { last: 100_000 });
    let total = remaining.reduce((sum, row) => sum + row.bytes, 0);
    remaining = remaining.slice().sort((a, b) => a.createdAt.localeCompare(b.createdAt));
    for (const record of remaining) {
      if (total <= budget) break;
      if (removeRollback(root, record.decisionId)) {
        total -= record.bytes;
        removed += 1;
      }
    }
  }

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
  const header = ["ID", "TIME", "OP", "TABLE", "SCOPE", "ROWS", "SIZE", "STATE"];
  const rows = records.map((r) => [
    r.id,
    r.createdAt.replace("T", " ").replace(/\.\d+Z$/, "Z"),
    r.operation.toUpperCase(),
    r.tableName || "-",
    r.scope,
    String(r.rowCount),
    r.bytes < 1024 ? `${r.bytes} B` : `${(r.bytes / 1024).toFixed(1)} KB`,
    r.appliedAt ? "applied" : (r.executionStatus ?? "captured"),
  ]);
  const widths = header.map((h, i) => Math.max(h.length, ...rows.map((row) => row[i].length)));
  const line = (cols: string[]) => cols.map((c, i) => c.padEnd(widths[i])).join("  ");
  return [line(header), ...rows.map(line)].join("\n");
}
