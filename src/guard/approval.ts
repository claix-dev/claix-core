// Approval snapshots: when a check returns needs_approval, keep the statement
// hash, row count and PK hash. Redeeming that decision re-runs the read-only
// preflight and denies if the affected set drifted.
import { createHash } from "node:crypto";
import type { Dialect, LiveTable, RowSet } from "./types.ts";
import { ROWS } from "./types.ts";
import type { Session } from "./session.ts";

const TTL_MS = 60 * 60 * 1000;

export type ApprovalSnapshot = {
  statementHash: string;
  rowCount: number;
  pksHash: string | null;
  createdAt: number;
};

export class ApprovalStore {
  private readonly items = new Map<string, ApprovalSnapshot>();

  save(decisionId: string, snapshot: ApprovalSnapshot) {
    this.prune();
    this.items.set(decisionId, snapshot);
  }

  get(decisionId: string): ApprovalSnapshot | null {
    this.prune();
    return this.items.get(decisionId) ?? null;
  }

  /** Single-use: the first caller wins and later or concurrent redeems see nothing. */
  take(decisionId: string): ApprovalSnapshot | null {
    this.prune();
    const snapshot = this.items.get(decisionId) ?? null;
    if (snapshot) this.items.delete(decisionId);
    return snapshot;
  }

  private prune() {
    const cutoff = Date.now() - TTL_MS;
    for (const [id, item] of this.items) {
      if (item.createdAt < cutoff) this.items.delete(id);
    }
  }
}

export function hashStatement(sql: string, params: unknown[]): string {
  return createHash("sha256").update(JSON.stringify({ sql, params })).digest("hex");
}

export function hashPks(lines: string[]): string {
  return createHash("sha256").update([...lines].sort().join("\n")).digest("hex");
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
