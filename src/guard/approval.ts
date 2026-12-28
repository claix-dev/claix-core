// Approvals. A check that returns needs_approval opens a PENDING approval. Only the
// operator (CLAIX_ADMIN_KEY, POST /approvals/:id/approve) can move it to APPROVED;
// the agent can then redeem the decision_id exactly once. The record is bound to the
// tenant, actor, guard revision and the rules that asked for approval, and is kept
// in <data dir>/approvals.sqlite so a restart or a second replica sharing the data
// dir does not lose or duplicate it.
import { createHash } from "node:crypto";
import { mkdirSync } from "node:fs";
import path from "node:path";
import { loadNodeSqlite } from "../sqlite-load.ts";
import type { Dialect, LiveTable, RowSet } from "./types.ts";
import { ROWS } from "./types.ts";
import type { Session } from "./session.ts";

/** A pending or approved decision stops being redeemable after this long. */
const TTL_MS = 60 * 60 * 1000;
/** Redeemed/rejected/expired rows are kept this long for audit, then deleted. */
const RETAIN_MS = 7 * 24 * 60 * 60 * 1000;
/** Pending approvals an agent can pile up before new needs_approval checks are denied. */
export const MAX_PENDING_APPROVALS = 500;
const STATEMENT_KEEP = 8_000;

export type ApprovalStatus = "pending" | "approved" | "rejected" | "redeemed";

export type ApprovalSnapshot = {
  statementHash: string;
  rowCount: number;
  pksHash: string | null;
  createdAt: number;
  /** Canonical tenant key (hashed), null when the check carried no tenant. */
  tenantKey: string | null;
  actorId: string | null;
  principalId?: string | null;
  agentId?: string | null;
  /** Hash of the active guard rules at the time of the check. A guard edit invalidates the approval. */
  revision: string;
  /** The rules that asked for approval, sorted. */
  ruleIds: string[];
  operation: string;
  table: string | null;
  reason: string;
  /** What the approver reviews. Truncated; parameters are JSON. */
  sql: string;
  params: string;
  preview?: import("./preview.ts").ChangesPreview | null;
  stateWitness?: string | null;
  witness?: import("./witness.ts").StateWitness | null;
  taskId?: string | null;
};

export type ApprovalRecord = ApprovalSnapshot & {
  id: string;
  status: ApprovalStatus;
  decidedBy: string | null;
  decidedAt: number | null;
  note: string | null;
  redeemedAt: number | null;
  taskId: string | null;
};

export type ApprovalView = {
  id: string;
  status: ApprovalStatus;
  operation: string;
  table: string | null;
  reason: string;
  rows: number;
  rule_ids: string[];
  actor: string | null;
  principal: string | null;
  agent: string | null;
  sql: string;
  params: string;
  changes_preview?: import("./preview.ts").ChangesPreview;
  created_at: string;
  expires_at: string;
  decided_by: string | null;
  decided_at: string | null;
  note: string | null;
  redeemed_at: string | null;
};

export type ApprovalLookup =
  | { ok: true; record: ApprovalRecord }
  | { ok: false; code: "approval_unknown" | "approval_pending" | "approval_rejected" };

type Row = Record<string, unknown>;

export class ApprovalStore {
  private db: import("node:sqlite").DatabaseSync;
  readonly persistent: boolean;

  /** `file` null keeps approvals in memory (tests, or a data dir that cannot be written). */
  constructor(file: string | null = null) {
    const { DatabaseSync } = loadNodeSqlite();
    let db: import("node:sqlite").DatabaseSync;
    let persistent = false;
    if (file) {
      try {
        mkdirSync(path.dirname(file), { recursive: true });
        db = new DatabaseSync(file, { timeout: 2_000 });
        db.exec("PRAGMA journal_mode = WAL");
        persistent = true;
      } catch {
        db = new DatabaseSync(":memory:");
      }
    } else {
      db = new DatabaseSync(":memory:");
    }
    db.exec(`CREATE TABLE IF NOT EXISTS approvals (
      id TEXT PRIMARY KEY,
      status TEXT NOT NULL,
      statement_hash TEXT NOT NULL,
      row_count INTEGER NOT NULL,
      pks_hash TEXT,
      created_at INTEGER NOT NULL,
      tenant_key TEXT,
      actor_id TEXT,
      revision TEXT NOT NULL,
      rule_ids TEXT NOT NULL,
      operation TEXT NOT NULL,
      table_name TEXT,
      reason TEXT NOT NULL,
      sql_text TEXT NOT NULL,
      params_text TEXT NOT NULL,
      decided_by TEXT,
      decided_at INTEGER,
      note TEXT,
      redeemed_at INTEGER,
      preview_json TEXT,
      state_witness TEXT,
      witness_json TEXT
    )`);
    db.exec("CREATE INDEX IF NOT EXISTS approvals_status ON approvals (status, created_at)");
    const columns = db.prepare("PRAGMA table_info(approvals)").all() as { name: string }[];
    if (!columns.some((column) => column.name === "preview_json")) {
      db.exec("ALTER TABLE approvals ADD COLUMN preview_json TEXT");
    }
    if (!columns.some((column) => column.name === "state_witness")) {
      db.exec("ALTER TABLE approvals ADD COLUMN state_witness TEXT");
    }
    if (!columns.some((column) => column.name === "witness_json")) {
      db.exec("ALTER TABLE approvals ADD COLUMN witness_json TEXT");
    }
    if (!columns.some((column) => column.name === "task_id")) {
      db.exec("ALTER TABLE approvals ADD COLUMN task_id TEXT");
    }
    if (!columns.some((column) => column.name === "principal_id")) {
      db.exec("ALTER TABLE approvals ADD COLUMN principal_id TEXT");
    }
    if (!columns.some((column) => column.name === "agent_id")) {
      db.exec("ALTER TABLE approvals ADD COLUMN agent_id TEXT");
    }
    this.db = db;
    this.persistent = persistent;
  }

  close() {
    try {
      this.db.close();
    } catch {
      // already closed
    }
  }

  /** False when too many approvals are pending: the caller denies instead of queueing more. */
  create(id: string, snapshot: ApprovalSnapshot): boolean {
    this.prune();
    const pending = Number((this.db.prepare("SELECT COUNT(*) AS n FROM approvals WHERE status = 'pending'").get() as Row).n ?? 0);
    if (pending >= MAX_PENDING_APPROVALS) return false;
    this.db.prepare(`INSERT INTO approvals
      (id, status, statement_hash, row_count, pks_hash, created_at, tenant_key, actor_id, revision, rule_ids, operation, table_name, reason, sql_text, params_text, preview_json, state_witness, witness_json, task_id, principal_id, agent_id)
      VALUES (?, 'pending', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`).run(
      id,
      snapshot.statementHash,
      snapshot.rowCount,
      snapshot.pksHash,
      snapshot.createdAt,
      snapshot.tenantKey,
      snapshot.actorId,
      snapshot.revision,
      JSON.stringify(snapshot.ruleIds),
      snapshot.operation,
      snapshot.table,
      snapshot.reason.slice(0, 500),
      snapshot.sql.slice(0, STATEMENT_KEEP),
      snapshot.params.slice(0, STATEMENT_KEEP),
      snapshot.preview ? JSON.stringify(snapshot.preview).slice(0, 32_000) : null,
      snapshot.stateWitness ?? null,
      snapshot.witness ? JSON.stringify(snapshot.witness).slice(0, 64_000) : null,
      snapshot.taskId ?? null,
      snapshot.principalId ?? null,
      snapshot.agentId ?? null,
    );
    return true;
  }

  get(id: string): ApprovalRecord | null {
    this.prune();
    const row = this.db.prepare("SELECT * FROM approvals WHERE id = ?").get(id) as Row | undefined;
    return row ? toRecord(row) : null;
  }

  list(status?: ApprovalStatus, limit = 100): ApprovalRecord[] {
    this.prune();
    const rows = status
      ? this.db.prepare("SELECT * FROM approvals WHERE status = ? ORDER BY created_at DESC LIMIT ?").all(status, limit)
      : this.db.prepare("SELECT * FROM approvals ORDER BY created_at DESC LIMIT ?").all(limit);
    return (rows as Row[]).map(toRecord);
  }

  /** Looks the decision up for a redeem without consuming it. */
  lookupForRedeem(id: string): ApprovalLookup {
    const record = this.get(id);
    if (!record || record.status === "redeemed") return { ok: false, code: "approval_unknown" };
    if (record.createdAt < Date.now() - TTL_MS) return { ok: false, code: "approval_unknown" };
    if (record.status === "pending") return { ok: false, code: "approval_pending" };
    if (record.status === "rejected") return { ok: false, code: "approval_rejected" };
    return { ok: true, record };
  }

  /** pending -> approved. False when the id is unknown, expired or not pending. */
  approve(id: string, by: string, note: string | null = null): boolean {
    return this.decide(id, "approved", by, note);
  }

  /** pending -> rejected. */
  reject(id: string, by: string, note: string | null = null): boolean {
    return this.decide(id, "rejected", by, note);
  }

  private decide(id: string, status: "approved" | "rejected", by: string, note: string | null): boolean {
    const result = this.db.prepare(
      "UPDATE approvals SET status = ?, decided_by = ?, decided_at = ?, note = ? WHERE id = ? AND status = 'pending' AND created_at >= ?",
    ).run(status, by.slice(0, 200), Date.now(), note?.slice(0, 500) ?? null, id, Date.now() - TTL_MS);
    return Number(result.changes) === 1;
  }

  /** approved -> redeemed, atomically: of two concurrent redeems exactly one gets the record. */
  redeem(id: string): ApprovalRecord | null {
    const result = this.db.prepare(
      "UPDATE approvals SET status = 'redeemed', redeemed_at = ? WHERE id = ? AND status = 'approved' AND created_at >= ?",
    ).run(Date.now(), id, Date.now() - TTL_MS);
    if (Number(result.changes) !== 1) return null;
    const row = this.db.prepare("SELECT * FROM approvals WHERE id = ?").get(id) as Row | undefined;
    return row ? toRecord(row) : null;
  }

  private prune() {
    this.db.prepare("DELETE FROM approvals WHERE created_at < ?").run(Date.now() - RETAIN_MS);
  }
}

function parseWitness(raw: unknown): ApprovalRecord["witness"] {
  if (raw == null || raw === "") return null;
  try {
    const parsed = JSON.parse(String(raw));
    if (parsed && typeof parsed === "object" && typeof parsed.hash === "string" && Array.isArray(parsed.rows)) return parsed;
  } catch {
    return null;
  }
  return null;
}

function parsePreview(raw: unknown): ApprovalRecord["preview"] {
  if (raw == null || raw === "") return null;
  try {
    const parsed = JSON.parse(String(raw));
    if (parsed && typeof parsed === "object" && Array.isArray(parsed.rows)) return parsed;
  } catch {
    return null;
  }
  return null;
}

function toRecord(row: Row): ApprovalRecord {
  let ruleIds: string[] = [];
  try {
    const parsed = JSON.parse(String(row.rule_ids ?? "[]"));
    if (Array.isArray(parsed)) ruleIds = parsed.map(String);
  } catch {
    ruleIds = [];
  }
  return {
    id: String(row.id),
    status: String(row.status) as ApprovalStatus,
    statementHash: String(row.statement_hash),
    rowCount: Number(row.row_count),
    pksHash: row.pks_hash === null || row.pks_hash === undefined ? null : String(row.pks_hash),
    createdAt: Number(row.created_at),
    tenantKey: row.tenant_key === null || row.tenant_key === undefined ? null : String(row.tenant_key),
    actorId: row.actor_id === null || row.actor_id === undefined ? null : String(row.actor_id),
    principalId: row.principal_id === null || row.principal_id === undefined ? null : String(row.principal_id),
    agentId: row.agent_id === null || row.agent_id === undefined ? null : String(row.agent_id),
    revision: String(row.revision),
    ruleIds,
    operation: String(row.operation),
    table: row.table_name === null || row.table_name === undefined ? null : String(row.table_name),
    reason: String(row.reason),
    sql: String(row.sql_text),
    params: String(row.params_text),
    preview: parsePreview(row.preview_json),
    stateWitness: row.state_witness === null || row.state_witness === undefined ? null : String(row.state_witness),
    witness: parseWitness(row.witness_json),
    decidedBy: row.decided_by === null || row.decided_by === undefined ? null : String(row.decided_by),
    decidedAt: row.decided_at === null || row.decided_at === undefined ? null : Number(row.decided_at),
    note: row.note === null || row.note === undefined ? null : String(row.note),
    redeemedAt: row.redeemed_at === null || row.redeemed_at === undefined ? null : Number(row.redeemed_at),
    taskId: row.task_id === null || row.task_id === undefined ? null : String(row.task_id),
  };
}

export function approvalView(record: ApprovalRecord): ApprovalView {
  const iso = (value: number | null) => (value === null ? null : new Date(value).toISOString());
  return {
    id: record.id,
    status: record.status,
    operation: record.operation,
    table: record.table,
    reason: record.reason,
    rows: record.rowCount,
    rule_ids: record.ruleIds,
    actor: record.actorId,
    principal: record.principalId ?? null,
    agent: record.agentId ?? null,
    sql: record.sql,
    params: record.params,
    ...(record.preview ? { changes_preview: record.preview } : {}),
    created_at: new Date(record.createdAt).toISOString(),
    expires_at: new Date(record.createdAt + TTL_MS).toISOString(),
    decided_by: record.decidedBy,
    decided_at: iso(record.decidedAt),
    note: record.note,
    redeemed_at: iso(record.redeemedAt),
  };
}

export function hashStatement(sql: string, params: unknown[]): string {
  return createHash("sha256").update(JSON.stringify({ sql, params })).digest("hex");
}

export function hashPks(lines: string[]): string {
  return createHash("sha256").update([...lines].sort().join("\n")).digest("hex");
}

/** Identity of the active guards: any edit to a rule, an operation or an execution flag changes it. */
export function guardRevision(rules: unknown[]): string {
  let text: string;
  try {
    text = JSON.stringify(rules);
  } catch {
    text = String(rules.length);
  }
  return createHash("sha256").update(text).digest("hex").slice(0, 32);
}

export async function readPksHash(
  session: Session,
  dialect: Dialect,
  live: LiveTable,
  rows: RowSet,
  operation: "insert" | "update" | "delete",
): Promise<string | null> {
  const pks = live.columns.filter((col) => col.isPrimaryKey);
  if (pks.length === 0 || !session.rollbackRead || rows.cap !== null) return null;
  const prefix = operation === "insert" ? "n" : "o";
  if (prefix === "n" && !rows.hasNew) return null;
  if (prefix === "o" && !rows.hasOld) return null;
  const indexes: number[] = [];
  for (const col of pks) {
    const i = rows.index.get(col.name);
    if (i === undefined) return null;
    if (rows.unknown.has(col.name)) return null;
    indexes.push(i);
  }
  const select = indexes.map((i) => `${prefix}_${i}`).join(", ");
  const cte = dialect === "postgres" ? `${ROWS} AS MATERIALIZED` : `${ROWS} AS`;
  const records = await session.rollbackRead(`WITH ${cte} (${rows.sql}) SELECT ${select} FROM ${ROWS}`, rows.params);
  const lines = records.map((row) => indexes.map((i) => String(row[`${prefix}_${i}`] ?? "")).join("\t"));
  if (lines.some((line) => line.split("\t").some((cell) => cell === ""))) return null;
  return hashPks(lines);
}
