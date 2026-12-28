// Local rollback archive: gzip SQL under .claix/rollbacks/YYYY-MM-DD/ plus a
// tiny SQLite index. No encryption — this lives on the operator's machine.
//
// Integrity: every index row carries an HMAC-SHA256 over its fields (including
// the SQL digest and the probes JSON). The key is `index.key` in the same root,
// 32 random bytes created on first use with mode 0600. It protects against an
// index that was edited or copied without that key; it is not a defence
// against someone who can read the whole root.
//
// Windows: POSIX modes are ignored, so the files inherit the ACLs of the parent
// directory. Put the rollback dir under a directory only the service account
// can read.
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import {
  chmodSync,
  closeSync,
  existsSync,
  fsyncSync,
  linkSync,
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
import { mkdir, open, readFile, rename, unlink } from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";
import { gunzip, gzip } from "node:zlib";
import { loadNodeSqlite } from "../../sqlite-load.ts";
import { splitSqlStatements } from "../ddl/split-sql.ts";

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
  maxCaptureBytes: number;
  retentionDays: number;
  maxStorageMb: number;
  webhook: RollbackWebhookConfig;
  /** When true, HTTP/MCP may apply a stored rollback. CLI still requires --yes. */
  allowApply: boolean;
  ignoreColumns?: string[];
  /** Hard cap on executed steps of one task_id. Default 100. */
  maxTaskSteps?: number;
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
  principal: string | null;
  agent: string | null;
  claims: Record<string, string | number | boolean>;
  probes: RollbackVerifyPlan | null;
  appliedAt: string | null;
  executionStatus: string | null;
  expiresAt: string | null;
  invariants: import("./invariants.ts").RollbackInvariant[] | null;
  tenantId: string | null;
  taskId: string | null;
  taskSeq: number | null;
  targetKey: string | null;
  rollbackFidelity: "full" | "schema_only" | null;
  preCatalogWitness: string | null;
  postCatalogWitness: string | null;
  nonTransactionalDdl: boolean;
  catalogProbesJson: string | null;
  affectedObjectsJson: string | null;
  relaxedNotNullForLossyRestore: boolean;
  /** True only after Core executed the write itself and re-verified the pre-image under lock. */
  preimageVerified: boolean;
  /** "missing" for rows written before the index carried a MAC. */
  integrity: "ok" | "missing" | "invalid";
};

export type TaskWriteRecord = {
  taskId: string;
  taskSeq: number;
  decisionId: string;
  targetKey: string | null;
  tenantKey: string | null;
  operation: string | null;
  tableName: string | null;
  kind: "artifact" | "gap";
  reason: string | null;
  createdAt: string;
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
  principal_id text,
  agent_id text,
  claims_json text,
  probes_json text,
  applied_at text,
  execution_status text,
  applying_at text,
  expires_at text,
  preimage_verified text,
  mac text,
  invariants_json text,
  tenant_id text,
  task_id text,
  task_seq integer,
  target_key text,
  rollback_fidelity text,
  pre_catalog_witness text,
  post_catalog_witness text,
  non_transactional_ddl text,
  catalog_probes_json text,
  affected_objects_json text,
  relaxed_not_null text
);
create index if not exists rollbacks_created_at on rollbacks (created_at);
create index if not exists rollbacks_table on rollbacks (table_name);
create index if not exists rollbacks_short_id on rollbacks (id);
create index if not exists rollbacks_task on rollbacks (task_id, task_seq);
create table if not exists task_writes (
  task_id text not null,
  task_seq integer not null,
  decision_id text not null,
  target_key text,
  tenant_key text not null default '',
  operation text,
  table_name text,
  kind text not null,
  reason text,
  created_at text not null,
  primary key (task_id, tenant_key, task_seq)
);
create index if not exists task_writes_decision on task_writes (decision_id);
`;

const DAY = /^\d{4}-\d{2}-\d{2}$/;
const RELATIVE_PATH = /^\d{4}-\d{2}-\d{2}\/[A-Za-z0-9._-]{1,200}\.sql\.gz$/;
/** Decision ids are UUIDs; short ids are their first 8 hex digits. */
export const ROLLBACK_ID_PATTERN = /^[0-9a-f][0-9a-f-]{7,63}$/i;
const KEY_FILE = "index.key";
const posix = process.platform !== "win32";
let lastPruneAt = 0;
const gzipAsync = promisify(gzip);
const gunzipAsync = promisify(gunzip);
const indexes = new Map<string, DatabaseSync>();

function restrict(target: string, mode: number) {
  if (!posix) return;
  try {
    chmodSync(target, mode);
  } catch {
    // Best effort on filesystems without POSIX modes.
  }
}

function ensureDir(dir: string) {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  restrict(dir, 0o700);
}

function fsyncDir(dir: string) {
  // Windows cannot open a directory for fsync.
  if (!posix) return;
  let fd: number | undefined;
  try {
    fd = openSync(dir, "r");
    fsyncSync(fd);
  } catch {
    // Some filesystems refuse directory fsync; the rename itself already happened.
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

/** Writes a fully synced temp file, then renames it into place (or hard-links it when `exclusive`). */
function atomicWrite(absolute: string, data: Buffer, exclusive = false) {
  const dir = path.dirname(absolute);
  ensureDir(dir);
  const tmp = `${absolute}.tmp.${process.pid}.${randomBytes(6).toString("hex")}`;
  try {
    const fd = openSync(tmp, "wx", 0o600);
    try {
      writeSync(fd, data);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    restrict(tmp, 0o600);
    if (exclusive) {
      linkSync(tmp, absolute);
      unlinkSync(tmp);
    } else renameSync(tmp, absolute);
  } catch (error) {
    try {
      unlinkSync(tmp);
    } catch {
      // Already renamed or never created.
    }
    throw error;
  }
  restrict(absolute, 0o600);
  fsyncDir(dir);
}

const keys = new Map<string, Buffer>();

function indexKey(root: string): Buffer {
  const file = path.join(root, KEY_FILE);
  const cached = keys.get(file);
  if (cached) return cached;
  const read = () => {
    const text = readFileSync(file, "utf8").trim();
    if (!/^[0-9a-f]{64}$/.test(text)) throw new Error("rollback index key is malformed");
    return Buffer.from(text, "hex");
  };
  let key: Buffer;
  if (existsSync(file)) key = read();
  else {
    try {
      atomicWrite(file, Buffer.from(randomBytes(32).toString("hex")), true);
    } catch (error) {
      if ((error as { code?: string }).code !== "EEXIST") throw error;
    }
    key = read();
  }
  keys.set(file, key);
  return key;
}

const MAC_FIELDS = [
  "decision_id", "id", "created_at", "operation", "table_name", "scope", "row_count", "bytes",
  "dialect", "sha256", "relative_path", "statement_hash", "expected_row_count", "pks_hash",
  "tenant", "actor", "probes_json", "expires_at",
] as const;

const MAC_FIELDS_V2 = [...MAC_FIELDS, "invariants_json", "tenant_id"] as const;
const MAC_FIELDS_V3 = [...MAC_FIELDS_V2, "task_id", "task_seq", "target_key"] as const;
const MAC_FIELDS_V4 = [...MAC_FIELDS_V3, "principal_id", "agent_id", "claims_json"] as const;
const MAC_FIELDS_V5 = [...MAC_FIELDS_V4, "rollback_fidelity", "pre_catalog_witness", "post_catalog_witness", "non_transactional_ddl", "catalog_probes_json", "affected_objects_json", "relaxed_not_null"] as const;

function macOf(key: Buffer, raw: Record<string, unknown>, version: 1 | 2 | 3 | 4 | 5 = 1): string {
  const names = version === 5 ? MAC_FIELDS_V5 : version === 4 ? MAC_FIELDS_V4 : version === 3 ? MAC_FIELDS_V3 : version === 2 ? MAC_FIELDS_V2 : MAC_FIELDS;
  const fields = names.map((name) => raw[name] == null ? null : String(raw[name]));
  const label = version === 5 ? "claix-rollback-v5" : version === 4 ? "claix-rollback-v4" : version === 3 ? "claix-rollback-v3" : version === 2 ? "claix-rollback-v2" : "claix-rollback-v1";
  return createHmac("sha256", key).update(JSON.stringify([label, ...fields])).digest("hex");
}

function preimageToken(key: Buffer, decisionId: string): string {
  return createHmac("sha256", key).update(`claix-rollback-preimage-verified\0${decisionId}`).digest("hex");
}

function sameHex(a: string, b: string): boolean {
  const left = Buffer.from(a, "hex");
  const right = Buffer.from(b, "hex");
  return left.length === right.length && left.length > 0 && timingSafeEqual(left, right);
}

function tableColumns(db: DatabaseSync): { name: string; pk: number }[] {
  return db.prepare("pragma table_info(rollbacks)").all() as { name: string; pk: number }[];
}

function ensureApplyColumns(db: DatabaseSync) {
  const names = new Set(tableColumns(db).map((column) => column.name));
  if (names.size === 0) return;
  for (const name of ["applied_at", "execution_status", "applying_at", "expires_at", "preimage_verified", "mac", "invariants_json", "tenant_id", "task_id", "target_key", "principal_id", "agent_id", "claims_json", "rollback_fidelity", "pre_catalog_witness", "post_catalog_witness", "non_transactional_ddl", "catalog_probes_json", "affected_objects_json", "relaxed_not_null"]) {
    if (!names.has(name)) db.exec(`alter table rollbacks add column ${name} text`);
  }
  if (!names.has("task_seq")) db.exec("alter table rollbacks add column task_seq integer");
  db.exec(`
    create index if not exists rollbacks_task on rollbacks (task_id, task_seq);
    create table if not exists task_writes (
      task_id text not null,
      task_seq integer not null,
      decision_id text not null,
      target_key text,
      tenant_key text not null default '',
      operation text,
      table_name text,
      kind text not null,
      reason text,
      created_at text not null,
      primary key (task_id, tenant_key, task_seq)
    );
    create index if not exists task_writes_decision on task_writes (decision_id);
  `);
  migrateTaskWrites(db);
}

function migrateTaskWrites(db: DatabaseSync) {
  const columns = db.prepare("pragma table_info(task_writes)").all() as { name: string; pk: number }[];
  if (columns.length === 0) return;
  const names = new Set(columns.map((column) => column.name));
  const pk = columns.filter((column) => Number(column.pk) > 0).map((column) => column.name);
  if (names.has("tenant_key") && pk.includes("tenant_key")) return;
  db.exec(`
    create table task_writes_v2 (
      task_id text not null,
      task_seq integer not null,
      decision_id text not null,
      target_key text,
      tenant_key text not null default '',
      operation text,
      table_name text,
      kind text not null,
      reason text,
      created_at text not null,
      primary key (task_id, tenant_key, task_seq)
    );
    insert into task_writes_v2 (task_id, task_seq, decision_id, target_key, tenant_key, operation, table_name, kind, reason, created_at)
      select task_id, task_seq, decision_id, target_key, ${names.has("tenant_key") ? "coalesce(tenant_key, '')" : "''"}, operation, table_name, kind, reason, created_at
      from task_writes;
    drop table task_writes;
    alter table task_writes_v2 rename to task_writes;
    create index if not exists task_writes_decision on task_writes (decision_id);
  `);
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
    ensureApplyColumns(db);
    db.exec(SCHEMA);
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
      applying_at text,
      expires_at text,
      preimage_verified text,
      mac text,
      invariants_json text,
      tenant_id text,
      task_id text,
      task_seq integer,
      target_key text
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
  const cached = indexes.get(root);
  if (cached) return cached;
  ensureDir(root);
  const file = path.join(root, "index.sqlite");
  const db = openSqliteIndex(file);
  restrict(file, 0o600);
  db.exec("PRAGMA journal_mode = WAL");
  db.exec("PRAGMA busy_timeout = 5000");
  db.exec("PRAGMA synchronous = NORMAL");
  migrateIndex(db);
  recoverStaleApplying(db);
  indexes.set(root, db);
  return db;
}

/** Closes the pooled index for one rollback root so Windows can delete the directory. */
export function closeRollbackStore(root: string) {
  const db = indexes.get(root);
  if (!db) return;
  indexes.delete(root);
  db.close();
}

/** Closes every pooled rollback index. Call on server/MCP shutdown and in tests that delete temp dirs. */
export function closeRollbackStores() {
  for (const root of [...indexes.keys()]) closeRollbackStore(root);
}

async function atomicWriteAsync(absolute: string, data: Buffer) {
  const dir = path.dirname(absolute);
  await mkdir(dir, { recursive: true, mode: 0o700 });
  restrict(dir, 0o700);
  const tmp = `${absolute}.tmp.${randomBytes(6).toString("hex")}`;
  try {
    const fh = await open(tmp, "wx", 0o600);
    try {
      await fh.writeFile(data);
      await fh.sync();
    } finally {
      await fh.close();
    }
    restrict(tmp, 0o600);
    await rename(tmp, absolute);
  } catch (error) {
    await unlink(tmp).catch(() => {});
    throw error;
  }
  restrict(absolute, 0o600);
  fsyncDir(dir);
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

function parseClaimsJson(raw: unknown): Record<string, string | number | boolean> {
  if (typeof raw !== "string" || !raw) return {};
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return {};
    const out: Record<string, string | number | boolean> = {};
    for (const [key, value] of Object.entries(parsed as Record<string, unknown>)) {
      if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") out[key] = value;
    }
    return out;
  } catch {
    return {};
  }
}

function parseInvariants(raw: unknown): import("./invariants.ts").RollbackInvariant[] | null {
  if (typeof raw !== "string" || !raw) return null;
  try {
    const parsed = JSON.parse(raw) as unknown;
    return Array.isArray(parsed) ? parsed as import("./invariants.ts").RollbackInvariant[] : null;
  } catch {
    return null;
  }
}

function rowOf(raw: Record<string, unknown>, key: Buffer): RollbackRecord {
  const decisionId = String(raw.decision_id);
  const mac = typeof raw.mac === "string" ? raw.mac : null;
  const macRawRow = {
    ...raw,
    claims_json: raw.claims_json == null || raw.claims_json === "" ? "{}" : raw.claims_json,
    non_transactional_ddl: raw.non_transactional_ddl == null || raw.non_transactional_ddl === "" ? "0" : raw.non_transactional_ddl,
    relaxed_not_null: raw.relaxed_not_null == null || raw.relaxed_not_null === "" ? "0" : raw.relaxed_not_null,
  };
  const v5Present = ["rollback_fidelity", "pre_catalog_witness", "post_catalog_witness", "catalog_probes_json", "affected_objects_json"]
    .some((name) => raw[name] != null && raw[name] !== "")
    || raw.non_transactional_ddl === "1" || raw.non_transactional_ddl === "true"
    || raw.relaxed_not_null === "1" || raw.relaxed_not_null === "true";
  const integrity = mac === null
    ? "missing"
    : sameHex(mac, macOf(key, macRawRow, 5))
      || (!v5Present && sameHex(mac, macOf(key, macRawRow, 4)))
      || sameHex(mac, macOf(key, raw, 3)) || sameHex(mac, macOf(key, raw, 2)) || sameHex(mac, macOf(key, raw, 1))
      ? "ok"
      : "invalid";
  const verified = typeof raw.preimage_verified === "string" &&
    integrity === "ok" && sameHex(raw.preimage_verified, preimageToken(key, decisionId));
  return {
    id: String(raw.id),
    decisionId,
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
    principal: raw.principal_id == null ? null : String(raw.principal_id),
    agent: raw.agent_id == null ? null : String(raw.agent_id),
    claims: parseClaimsJson(raw.claims_json),
    probes: integrity === "invalid" ? null : parseProbes(raw.probes_json),
    appliedAt: raw.applied_at == null ? null : String(raw.applied_at),
    executionStatus: raw.execution_status == null ? null : String(raw.execution_status),
    expiresAt: raw.expires_at == null ? null : String(raw.expires_at),
    invariants: integrity === "invalid" ? null : parseInvariants(raw.invariants_json),
    tenantId: raw.tenant_id == null ? null : String(raw.tenant_id),
    taskId: raw.task_id == null ? null : String(raw.task_id),
    taskSeq: raw.task_seq == null ? null : Number(raw.task_seq),
    targetKey: raw.target_key == null ? null : String(raw.target_key),
    rollbackFidelity: raw.rollback_fidelity === "schema_only" || raw.rollback_fidelity === "full" ? raw.rollback_fidelity : null,
    preCatalogWitness: raw.pre_catalog_witness == null ? null : String(raw.pre_catalog_witness),
    postCatalogWitness: raw.post_catalog_witness == null ? null : String(raw.post_catalog_witness),
    nonTransactionalDdl: raw.non_transactional_ddl === "1" || raw.non_transactional_ddl === "true",
    catalogProbesJson: raw.catalog_probes_json == null ? null : String(raw.catalog_probes_json),
    affectedObjectsJson: raw.affected_objects_json == null ? null : String(raw.affected_objects_json),
    relaxedNotNullForLossyRestore: raw.relaxed_not_null === "1" || raw.relaxed_not_null === "true",
    preimageVerified: verified,
    integrity,
  };
}

/** Absolute `configured` wins; otherwise resolve under `base` (CLAIX_DATA_DIR for the server). */
export function resolveRollbackRoot(base: string, configured: string): string {
  return path.isAbsolute(configured) ? configured : path.resolve(base, configured);
}

/** The archive file of a record, or null when the stored path would leave the root. */
function archivePath(root: string, relativePath: string): string | null {
  if (!RELATIVE_PATH.test(relativePath)) return null;
  const base = path.resolve(root);
  const absolute = path.resolve(base, relativePath);
  const inside = path.relative(base, absolute);
  if (!inside || inside.startsWith("..") || path.isAbsolute(inside)) return null;
  return absolute;
}

export async function saveRollback(input: {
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
  tenantId?: string | null;
  actor?: string | null;
  principal?: string | null;
  agent?: string | null;
  claims?: Record<string, string | number | boolean> | null;
  expiresAt?: string | null;
}): Promise<RollbackRecord> {
  const root = input.root;
  await mkdir(root, { recursive: true, mode: 0o700 });
  restrict(root, 0o700);
  const key = indexKey(root);
  const day = dayFolder(input.capturedAt);
  const tablePart = sanitize((input.table ?? "unknown").replace(".", "_"));
  const op = sanitize(input.operation.toLowerCase());
  const id = shortId(input.decisionId);
  // The full decision id keeps two captures in the same second from sharing a file.
  const fileName = `${timeStamp(input.capturedAt)}_${op}_${tablePart}_${sanitize(input.decisionId)}.sql.gz`;
  const relativePath = path.join(day, fileName).split(path.sep).join("/");
  const absolute = archivePath(root, relativePath);
  if (!absolute) throw new Error("rollback archive path is not valid");

  const plain = Buffer.from(encodeRollbackArchive(input.artifact), "utf8");
  const sha256 = createHash("sha256").update(plain).digest("hex");
  await atomicWriteAsync(absolute, await gzipAsync(plain, { level: 1 }));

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
    principal: input.principal ?? null,
    agent: input.agent ?? null,
    claims: input.claims ?? {},
    probes: input.artifact.probes ?? null,
    appliedAt: null,
    executionStatus: null,
    expiresAt: input.expiresAt ?? input.artifact.expiresAt ?? null,
    invariants: input.artifact.invariants ?? null,
    tenantId: input.tenantId ?? input.artifact.tenantId ?? null,
    taskId: null,
    taskSeq: null,
    targetKey: null,
    rollbackFidelity: input.artifact.rollbackFidelity ?? null,
    preCatalogWitness: input.artifact.preCatalogWitness ?? null,
    postCatalogWitness: input.artifact.postCatalogWitness ?? null,
    nonTransactionalDdl: input.artifact.nonTransactionalDdl === true,
    catalogProbesJson: input.artifact.catalogProbes ? JSON.stringify(input.artifact.catalogProbes) : null,
    affectedObjectsJson: input.artifact.affectedObjects ? JSON.stringify(input.artifact.affectedObjects) : null,
    relaxedNotNullForLossyRestore: input.artifact.relaxedNotNullForLossyRestore === true,
    preimageVerified: false,
    integrity: "ok",
  };
  const probesJson = record.probes ? JSON.stringify(record.probes) : null;
  const invariantsJson = record.invariants ? JSON.stringify(record.invariants) : null;
  const mac = macOf(key, {
    decision_id: record.decisionId,
    id: record.id,
    created_at: record.createdAt,
    operation: record.operation,
    table_name: record.tableName,
    scope: record.scope,
    row_count: record.rowCount,
    bytes: record.bytes,
    dialect: record.dialect,
    sha256: record.sha256,
    relative_path: record.relativePath,
    statement_hash: record.statementHash,
    expected_row_count: record.expectedRowCount,
    pks_hash: record.pksHash,
    tenant: record.tenant,
    actor: record.actor,
    probes_json: probesJson,
    expires_at: record.expiresAt,
    invariants_json: invariantsJson,
    tenant_id: record.tenantId,
    task_id: record.taskId,
    task_seq: record.taskSeq,
    target_key: record.targetKey,
    principal_id: record.principal,
    agent_id: record.agent,
    claims_json: JSON.stringify(record.claims ?? {}),
    rollback_fidelity: record.rollbackFidelity,
    pre_catalog_witness: record.preCatalogWitness,
    post_catalog_witness: record.postCatalogWitness,
    non_transactional_ddl: record.nonTransactionalDdl ? "1" : "0",
    catalog_probes_json: record.catalogProbesJson,
    affected_objects_json: record.affectedObjectsJson,
    relaxed_not_null: record.relaxedNotNullForLossyRestore ? "1" : "0",
  }, 5);

  try {
    const db = openIndex(root);
    db.prepare(`
      insert into rollbacks (
        decision_id, id, created_at, operation, table_name, scope,
        row_count, bytes, dialect, sha256, relative_path,
        statement_hash, expected_row_count, pks_hash, tenant, actor, probes_json,
        expires_at, mac, invariants_json, tenant_id, task_id, task_seq, target_key
      ) values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
        probes_json=excluded.probes_json,
        expires_at=excluded.expires_at,
        mac=excluded.mac,
        invariants_json=excluded.invariants_json,
        tenant_id=excluded.tenant_id,
        task_id=excluded.task_id,
        task_seq=excluded.task_seq,
        target_key=excluded.target_key,
        preimage_verified=null,
        execution_status=null,
        applied_at=null,
        applying_at=null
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
      probesJson,
      record.expiresAt,
      mac,
      invariantsJson,
      record.tenantId,
      record.taskId,
      record.taskSeq,
      record.targetKey,
    );
    db.prepare("update rollbacks set principal_id = ?, agent_id = ?, claims_json = ?, rollback_fidelity = ?, pre_catalog_witness = ?, post_catalog_witness = ?, non_transactional_ddl = ?, catalog_probes_json = ?, affected_objects_json = ?, relaxed_not_null = ? where decision_id = ?")
      .run(record.principal, record.agent, JSON.stringify(record.claims ?? {}), record.rollbackFidelity, record.preCatalogWitness, record.postCatalogWitness, record.nonTransactionalDdl ? "1" : "0", record.catalogProbesJson, record.affectedObjectsJson, record.relaxedNotNullForLossyRestore ? "1" : "0", record.decisionId);
  } catch (error) {
    try {
      unlinkSync(absolute);
    } catch {
      // The index is the source of truth; a leftover file is cleaned on the next prune.
    }
    throw error;
  }
  return record;
}

export function listRollbacks(
  root: string,
  options: { table?: string; last?: number } = {},
): RollbackRecord[] {
  if (!existsSync(path.join(root, "index.sqlite"))) return [];
  const key = indexKey(root);
  const db = openIndex(root);
  const limit = options.last && options.last > 0 ? options.last : 100;
  const rows = options.table
    ? db.prepare(`
        select * from rollbacks
        where lower(table_name) like lower(?) escape '\\'
        order by created_at desc
        limit ?
      `).all(`%${escapeLike(options.table)}%`, limit)
    : db.prepare(`select * from rollbacks order by created_at desc limit ?`).all(limit);
  return (rows as Record<string, unknown>[]).map((row) => rowOf(row, key));
}

const escapeLike = (value: string) => value.replace(/[\\%_]/g, (ch) => `\\${ch}`);

/**
 * Exact decision_id or short id. With `prefix` (CLI), a unique prefix of at
 * least 8 characters also matches. Anything that does not look like a UUID or
 * hex id matches nothing.
 */
export function findRollback(
  root: string,
  idOrDecision: string,
  options: { prefix?: boolean } = {},
): RollbackRecord | null {
  if (!ROLLBACK_ID_PATTERN.test(idOrDecision)) return null;
  if (!existsSync(path.join(root, "index.sqlite"))) return null;
  const key = indexKey(root);
  const db = openIndex(root);
  const exact = db.prepare(`select * from rollbacks where decision_id = ? or id = ?`).all(idOrDecision, idOrDecision) as Record<string, unknown>[];
  if (exact.length === 1) return rowOf(exact[0], key);
  if (exact.length > 1) throw new AmbiguousRollbackId(idOrDecision, exact.map((row) => String(row.decision_id)));
  if (options.prefix === false) return null;
  const pattern = `${escapeLike(idOrDecision)}%`;
  const prefix = db.prepare(`
    select * from rollbacks
    where decision_id like ? escape '\\' or id like ? escape '\\'
    order by created_at desc
  `).all(pattern, pattern) as Record<string, unknown>[];
  if (prefix.length === 0) return null;
  if (prefix.length > 1) throw new AmbiguousRollbackId(idOrDecision, prefix.map((row) => String(row.decision_id)));
  return rowOf(prefix[0], key);
}

/**
 * Atomically marks a rollback as applying. Returns false when it was already
 * applied or claimed, when the write was not executed and re-verified by Core,
 * or when the rollback expired.
 */
export function claimRollbackApply(root: string, decisionId: string): boolean {
  const key = indexKey(root);
  const db = openIndex(root);
  const now = new Date().toISOString();
  const result = db.prepare(`
    update rollbacks
    set execution_status = 'applying', applying_at = ?
    where decision_id = ? and applied_at is null
      and preimage_verified = ?
      and ifnull(execution_status, '') != 'not_applied'
      and (expires_at is null or expires_at > ?)
      and (
        ifnull(execution_status, '') != 'applying'
        or applying_at is null
        or applying_at <= ?
      )
  `).run(now, decisionId, preimageToken(key, decisionId), now, staleApplyingBefore()) as { changes?: number };
  return Number(result.changes ?? 0) === 1;
}

export function unclaimRollbackApply(root: string, decisionId: string) {
  const db = openIndex(root);
  db.prepare(`
    update rollbacks
    set applied_at = null, execution_status = 'executed', applying_at = null
    where decision_id = ? and execution_status = 'applying'
  `).run(decisionId);
}

export function markRollbackApplied(root: string, decisionId: string, appliedAt: string) {
  const db = openIndex(root);
  db.prepare(`
    update rollbacks
    set applied_at = ?, execution_status = 'applied', applying_at = null
    where decision_id = ?
  `).run(appliedAt, decisionId);
}

/**
 * "executed" must only be recorded by Core's own execute_on_allow transaction,
 * after it locked the rows and re-verified the pre-image. It is what makes a
 * rollback applicable automatically.
 */
export function sealCatalogWitness(root: string, decisionId: string, postCatalogWitness: string) {
  if (!existsSync(path.join(root, "index.sqlite"))) return;
  const key = indexKey(root);
  const db = openIndex(root);
  const raw = db.prepare("select * from rollbacks where decision_id = ?").get(decisionId) as Record<string, unknown> | undefined;
  if (!raw) return;
  const record = rowOf(raw, key);
  if (record.integrity !== "ok") return;
  record.postCatalogWitness = postCatalogWitness;
  const probesJson = record.probes ? JSON.stringify(record.probes) : (raw.probes_json == null ? null : String(raw.probes_json));
  const invariantsJson = record.invariants ? JSON.stringify(record.invariants) : (raw.invariants_json == null ? null : String(raw.invariants_json));
  db.prepare("update rollbacks set post_catalog_witness = ?, mac = ? where decision_id = ?")
    .run(postCatalogWitness, macOf(key, macRaw(record, probesJson, invariantsJson), 5), decisionId);
}

export function markRollbackExecution(root: string, decisionId: string, status: "executed" | "not_applied" | "pending") {
  if (!existsSync(path.join(root, "index.sqlite"))) return;
  const key = indexKey(root);
  const db = openIndex(root);
  db.prepare(`update rollbacks set execution_status = ?, preimage_verified = ? where decision_id = ?`)
    .run(status, status === "executed" ? preimageToken(key, decisionId) : null, decisionId);
}

function encodeRollbackArchive(artifact: RollbackArtifact): string {
  if (!artifact.statements?.length && !artifact.statementFingerprint) return artifact.sql;
  return JSON.stringify({
    v: 1,
    sql: artifact.sql,
    statements: artifact.statements ?? splitSqlStatements(artifact.sql),
    statementFingerprint: artifact.statementFingerprint ?? null,
  });
}

function decodeRollbackArchive(plain: string): { sql: string; statements: string[]; statementFingerprint: string | null } {
  const text = plain.trim();
  if (text.startsWith("{")) {
    try {
      const parsed = JSON.parse(text) as { v?: number; sql?: unknown; statements?: unknown; statementFingerprint?: unknown };
      if (parsed.v === 1 && typeof parsed.sql === "string") {
        const statements = Array.isArray(parsed.statements)
          ? parsed.statements.filter((item): item is string => typeof item === "string" && item.trim().length > 0)
          : splitSqlStatements(parsed.sql);
        return {
          sql: parsed.sql,
          statements,
          statementFingerprint: typeof parsed.statementFingerprint === "string" ? parsed.statementFingerprint : null,
        };
      }
    } catch {
      // Older archives store the inverse SQL as plain text.
    }
  }
  return { sql: plain, statements: splitSqlStatements(plain), statementFingerprint: null };
}

export async function readRollbackSql(root: string, record: RollbackRecord): Promise<string> {
  return (await readRollbackArchive(root, record)).sql;
}

export async function readRollbackStatements(root: string, record: RollbackRecord): Promise<string[]> {
  return (await readRollbackArchive(root, record)).statements;
}

export async function readRollbackArchive(root: string, record: RollbackRecord): Promise<{ sql: string; statements: string[]; statementFingerprint: string | null }> {
  if (record.integrity === "invalid") throw new Error("rollback index entry failed its integrity check");
  const absolute = archivePath(root, record.relativePath);
  if (!absolute) throw new Error("rollback archive path is outside the rollback directory");
  const gz = await readFile(absolute);
  const plain = await gunzipAsync(gz);
  const sha256 = createHash("sha256").update(plain).digest("hex");
  if (sha256 !== record.sha256) throw new Error("rollback digest mismatch");
  return decodeRollbackArchive(plain.toString("utf8"));
}

function removeFileAndEmptyDay(root: string, relativePath: string) {
  const absolute = archivePath(root, relativePath);
  if (!absolute) return;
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
  db.prepare(`delete from rollbacks where decision_id = ?`).run(record.decisionId);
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
    r.integrity === "invalid" ? "tampered" : r.appliedAt ? "applied" : (r.executionStatus ?? "captured"),
  ]);
  const widths = header.map((h, i) => Math.max(h.length, ...rows.map((row) => row[i].length)));
  const line = (cols: string[]) => cols.map((c, i) => c.padEnd(widths[i])).join("  ");
  return [line(header), ...rows.map(line)].join("\n");
}

function macRaw(record: RollbackRecord, probesJson: string | null, invariantsJson: string | null) {
  return {
    decision_id: record.decisionId,
    id: record.id,
    created_at: record.createdAt,
    operation: record.operation,
    table_name: record.tableName,
    scope: record.scope,
    row_count: record.rowCount,
    bytes: record.bytes,
    dialect: record.dialect,
    sha256: record.sha256,
    relative_path: record.relativePath,
    statement_hash: record.statementHash,
    expected_row_count: record.expectedRowCount,
    pks_hash: record.pksHash,
    tenant: record.tenant,
    actor: record.actor,
    probes_json: probesJson,
    expires_at: record.expiresAt,
    invariants_json: invariantsJson,
    tenant_id: record.tenantId,
    task_id: record.taskId,
    task_seq: record.taskSeq,
    target_key: record.targetKey,
    principal_id: record.principal,
    agent_id: record.agent,
    claims_json: JSON.stringify(record.claims ?? {}),
    rollback_fidelity: record.rollbackFidelity,
    pre_catalog_witness: record.preCatalogWitness,
    post_catalog_witness: record.postCatalogWitness,
    non_transactional_ddl: record.nonTransactionalDdl ? "1" : "0",
    catalog_probes_json: record.catalogProbesJson,
    affected_objects_json: record.affectedObjectsJson,
    relaxed_not_null: record.relaxedNotNullForLossyRestore ? "1" : "0",
  };
}

function tenantScope(tenantKey: string | null | undefined): string {
  return tenantKey ?? "";
}

function nextTaskSeq(db: DatabaseSync, taskId: string, tenantKey: string | null): number {
  const row = db.prepare("select coalesce(max(task_seq), 0) as n from task_writes where task_id = ? and tenant_key = ?").get(taskId, tenantScope(tenantKey)) as { n: number };
  return Number(row.n) + 1;
}

function mapTaskWrite(row: Record<string, unknown>): TaskWriteRecord {
  return {
    taskId: String(row.task_id),
    taskSeq: Number(row.task_seq),
    decisionId: String(row.decision_id),
    targetKey: row.target_key == null ? null : String(row.target_key),
    tenantKey: row.tenant_key == null || row.tenant_key === "" ? null : String(row.tenant_key),
    operation: row.operation == null ? null : String(row.operation),
    tableName: row.table_name == null ? null : String(row.table_name),
    kind: row.kind === "gap" ? "gap" : "artifact",
    reason: row.reason == null ? null : String(row.reason),
    createdAt: String(row.created_at),
  };
}

export function listTaskWrites(root: string, taskId: string, tenantKey?: string | null): TaskWriteRecord[] {
  if (!existsSync(path.join(root, "index.sqlite"))) return [];
  const db = openIndex(root);
  const rows = tenantKey === undefined
    ? db.prepare("select * from task_writes where task_id = ? order by task_seq asc").all(taskId)
    : db.prepare("select * from task_writes where task_id = ? and tenant_key = ? order by task_seq asc").all(taskId, tenantScope(tenantKey));
  return (rows as Record<string, unknown>[]).map(mapTaskWrite);
}

export function listTaskTenants(root: string, taskId: string): (string | null)[] {
  if (!existsSync(path.join(root, "index.sqlite"))) return [];
  const db = openIndex(root);
  const rows = db.prepare("select distinct tenant_key from task_writes where task_id = ?").all(taskId) as { tenant_key: string }[];
  return rows.map((row) => row.tenant_key === "" ? null : row.tenant_key);
}

export function listTaskRollbacks(root: string, taskId: string, tenantKey?: string | null): RollbackRecord[] {
  if (!existsSync(path.join(root, "index.sqlite"))) return [];
  const key = indexKey(root);
  const db = openIndex(root);
  const rows = tenantKey === undefined
    ? db.prepare("select * from rollbacks where task_id = ? order by task_seq asc").all(taskId)
    : db.prepare("select * from rollbacks where task_id = ? and ifnull(tenant, '') = ? order by task_seq asc").all(taskId, tenantScope(tenantKey));
  return (rows as Record<string, unknown>[]).map((row) => rowOf(row, key));
}

export function taskHasApplied(root: string, taskId: string, tenantKey?: string | null): boolean {
  return listTaskRollbacks(root, taskId, tenantKey).some((record) => !!record.appliedAt);
}

/** Records one executed task step. Artifact steps also stamp the rollback index row. */
export function recordTaskWrite(root: string, input: {
  taskId: string;
  decisionId: string;
  targetKey: string | null;
  tenantKey?: string | null;
  operation: string | null;
  tableName: string | null;
  kind: "artifact" | "gap";
  reason?: string | null;
}): TaskWriteRecord {
  const key = indexKey(root);
  const db = openIndex(root);
  db.exec("begin immediate");
  try {
    const existing = db.prepare("select * from task_writes where decision_id = ?").get(input.decisionId) as Record<string, unknown> | undefined;
    if (existing) {
      db.exec("commit");
      return {
        taskId: String(existing.task_id),
        taskSeq: Number(existing.task_seq),
        decisionId: String(existing.decision_id),
        targetKey: existing.target_key == null ? null : String(existing.target_key),
        tenantKey: existing.tenant_key == null || existing.tenant_key === "" ? null : String(existing.tenant_key),
        operation: existing.operation == null ? null : String(existing.operation),
        tableName: existing.table_name == null ? null : String(existing.table_name),
        kind: existing.kind === "gap" ? "gap" : "artifact",
        reason: existing.reason == null ? null : String(existing.reason),
        createdAt: String(existing.created_at),
      };
    }
    const tenantKey = input.tenantKey ?? null;
    const taskSeq = nextTaskSeq(db, input.taskId, tenantKey);
    const createdAt = new Date().toISOString();
    db.prepare(`
      insert into task_writes (task_id, task_seq, decision_id, target_key, tenant_key, operation, table_name, kind, reason, created_at)
      values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(input.taskId, taskSeq, input.decisionId, input.targetKey, tenantScope(tenantKey), input.operation, input.tableName, input.kind, input.reason ?? null, createdAt);
    if (input.kind === "artifact") {
      const raw = db.prepare("select * from rollbacks where decision_id = ?").get(input.decisionId) as Record<string, unknown> | undefined;
      if (raw) {
        const record = rowOf(raw, key);
        record.taskId = input.taskId;
        record.taskSeq = taskSeq;
        record.targetKey = input.targetKey;
        const probesJson = record.probes ? JSON.stringify(record.probes) : (raw.probes_json == null ? null : String(raw.probes_json));
        const invariantsJson = record.invariants ? JSON.stringify(record.invariants) : (raw.invariants_json == null ? null : String(raw.invariants_json));
        db.prepare("update rollbacks set task_id = ?, task_seq = ?, target_key = ?, mac = ? where decision_id = ?")
          .run(input.taskId, taskSeq, input.targetKey, macOf(key, macRaw(record, probesJson, invariantsJson), 5), input.decisionId);
      }
    }
    db.exec("commit");
    return {
      taskId: input.taskId,
      taskSeq,
      decisionId: input.decisionId,
      targetKey: input.targetKey,
      tenantKey,
      operation: input.operation,
      tableName: input.tableName,
      kind: input.kind,
      reason: input.reason ?? null,
      createdAt,
    };
  } catch (error) {
    db.exec("rollback");
    throw error;
  }
}

export function claimTaskRollback(root: string, decisionIds: string[]): boolean {
  if (decisionIds.length === 0) return false;
  const key = indexKey(root);
  const db = openIndex(root);
  const now = new Date().toISOString();
  db.exec("begin immediate");
  try {
    for (const decisionId of decisionIds) {
      const result = db.prepare(`
        update rollbacks
        set execution_status = 'applying', applying_at = ?
        where decision_id = ? and applied_at is null
          and preimage_verified = ?
          and ifnull(execution_status, '') != 'not_applied'
          and (expires_at is null or expires_at > ?)
          and (
            ifnull(execution_status, '') != 'applying'
            or applying_at is null
            or applying_at <= ?
          )
      `).run(now, decisionId, preimageToken(key, decisionId), now, staleApplyingBefore()) as { changes?: number };
      if (Number(result.changes ?? 0) !== 1) {
        db.exec("rollback");
        return false;
      }
    }
    db.exec("commit");
    return true;
  } catch (error) {
    db.exec("rollback");
    throw error;
  }
}

export function unclaimTaskRollback(root: string, decisionIds: string[]) {
  const db = openIndex(root);
  db.exec("begin immediate");
  try {
    const stmt = db.prepare(`
      update rollbacks
      set applied_at = null, execution_status = 'executed', applying_at = null
      where decision_id = ? and execution_status = 'applying'
    `);
    for (const decisionId of decisionIds) stmt.run(decisionId);
    db.exec("commit");
  } catch (error) {
    db.exec("rollback");
    throw error;
  }
}

export function markTaskRollbackApplied(root: string, decisionIds: string[], appliedAt: string) {
  const db = openIndex(root);
  db.exec("begin immediate");
  try {
    const stmt = db.prepare(`
      update rollbacks
      set applied_at = ?, execution_status = 'applied', applying_at = null
      where decision_id = ?
    `);
    for (const decisionId of decisionIds) stmt.run(appliedAt, decisionId);
    db.exec("commit");
  } catch (error) {
    db.exec("rollback");
    throw error;
  }
}
