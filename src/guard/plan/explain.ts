import type { Session } from "../session.ts";
import type { Dialect } from "../types.ts";
import type { PlanSummary } from "./types.ts";

async function readAll(session: Session, sql: string, params: unknown[]): Promise<Record<string, unknown>[]> {
  if (!session.planRead) throw new Error("plan_read_unavailable");
  return await session.planRead(sql, params);
}

function asObject(value: unknown): Record<string, unknown> | null {
  if (value && typeof value === "object" && !Array.isArray(value)) return value as Record<string, unknown>;
  if (typeof value === "string") {
    try {
      const parsed = JSON.parse(value) as unknown;
      return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed as Record<string, unknown> : Array.isArray(parsed) ? { Plan: (parsed[0] as Record<string, unknown>)?.Plan ?? parsed[0] } : null;
    } catch {
      return null;
    }
  }
  if (Array.isArray(value) && value[0] && typeof value[0] === "object") {
    const first = value[0] as Record<string, unknown>;
    return (first.Plan as Record<string, unknown> | undefined) ?? first;
  }
  return null;
}

function walkPg(node: Record<string, unknown>, table: string, found: PlanSummary[]): void {
  const type = String(node["Node Type"] ?? "");
  const rel = String(node["Relation Name"] ?? "");
  if (rel.toLowerCase() === table.toLowerCase() || type.toLowerCase().includes("scan")) {
    found.push({
      scan_type: type || "unknown",
      index_used: typeof node["Index Name"] === "string" ? node["Index Name"] : null,
      estimated_rows: Number.isFinite(Number(node["Plan Rows"])) ? Number(node["Plan Rows"]) : null,
      total_cost: Number.isFinite(Number(node["Total Cost"])) ? Number(node["Total Cost"]) : null,
    });
  }
  const plans = node.Plans;
  if (Array.isArray(plans)) for (const child of plans) if (child && typeof child === "object") walkPg(child as Record<string, unknown>, table, found);
}

export async function explainSelect(
  session: Session,
  dialect: Dialect,
  sql: string,
  params: unknown[],
  table: string,
): Promise<PlanSummary> {
  if (dialect === "postgres") {
    const rows = await readAll(session, `EXPLAIN (FORMAT JSON) ${sql}`, params);
    const raw = rows[0]?.["QUERY PLAN"] ?? rows[0]?.["query plan"] ?? Object.values(rows[0] ?? {})[0];
    const root = asObject(raw);
    const plan = root && root.Plan && typeof root.Plan === "object" ? root.Plan as Record<string, unknown> : root;
    if (!plan) throw new Error("plan_unreadable");
    const found: PlanSummary[] = [];
    walkPg(plan, table, found);
    const target = found.find((item) => /seq scan/i.test(item.scan_type)) ?? found[0];
    if (!target) throw new Error("plan_unreadable");
    return {
      ...target,
      total_cost: Number.isFinite(Number(plan["Total Cost"])) ? Number(plan["Total Cost"]) : target.total_cost,
      estimated_rows: target.estimated_rows ?? (Number.isFinite(Number(plan["Plan Rows"])) ? Number(plan["Plan Rows"]) : null),
    };
  }
  if (dialect === "mysql") {
    try {
      const rows = await readAll(session, `EXPLAIN FORMAT=JSON ${sql}`, params);
      const raw = rows[0]?.EXPLAIN ?? rows[0]?.explain ?? Object.values(rows[0] ?? {})[0];
      const root = asObject(raw);
      if (!root) throw new Error("plan_unreadable");
      const block = (root.query_block ?? root) as Record<string, unknown>;
      const tableNode = findMysqlTable(block, table);
      if (!tableNode) throw new Error("plan_unreadable");
      const access = String(tableNode.access_type ?? tableNode.type ?? "");
      const costInfo = tableNode.cost_info && typeof tableNode.cost_info === "object" ? tableNode.cost_info as Record<string, unknown> : null;
      return {
        scan_type: access || "unknown",
        index_used: typeof tableNode.key === "string" ? tableNode.key : null,
        estimated_rows: Number.isFinite(Number(tableNode.rows_examined_per_scan ?? tableNode.rows)) ? Number(tableNode.rows_examined_per_scan ?? tableNode.rows) : null,
        total_cost: costInfo && Number.isFinite(Number(costInfo.query_cost ?? costInfo.prefix_cost)) ? Number(costInfo.query_cost ?? costInfo.prefix_cost) : null,
      };
    } catch {
      const rows = await readAll(session, `EXPLAIN ${sql}`, params);
      const hit = rows.find((row) => String(row.table ?? row.TABLE ?? "").toLowerCase() === table.toLowerCase()) ?? rows[0];
      if (!hit) throw new Error("plan_unreadable");
      const access = String(hit.type ?? hit.TYPE ?? "");
      const key = hit.key ?? hit.KEY;
      return {
        scan_type: access || "unknown",
        index_used: typeof key === "string" && key ? key : null,
        estimated_rows: Number.isFinite(Number(hit.rows ?? hit.ROWS)) ? Number(hit.rows ?? hit.ROWS) : null,
        total_cost: null,
      };
    }
  }
  const rows = await readAll(session, `EXPLAIN QUERY PLAN ${sql}`, params);
  const details = rows.map((row) => String(row.detail ?? row.DETAIL ?? Object.values(row).at(-1) ?? ""));
  const scan = details.find((line) => new RegExp(`\\bSCAN\\b.*\\b${table}\\b`, "i").test(line) && !/USING INDEX|USING INTEGER PRIMARY KEY|USING COVERING INDEX/i.test(line));
  const search = details.find((line) => new RegExp(`\\bSEARCH\\b.*\\b${table}\\b`, "i").test(line));
  const line = scan ?? search ?? details[0] ?? "";
  const index = /USING (?:COVERING )?INDEX ([^ ]+)/i.exec(line)?.[1] ?? (/INTEGER PRIMARY KEY/i.test(line) ? "PRIMARY" : null);
  return {
    scan_type: scan ? "SCAN" : search ? "SEARCH" : line || "unknown",
    index_used: index,
    estimated_rows: null,
    total_cost: null,
  };
}

function findMysqlTable(node: unknown, table: string): Record<string, unknown> | null {
  if (!node || typeof node !== "object") return null;
  if (Array.isArray(node)) {
    for (const item of node) {
      const found = findMysqlTable(item, table);
      if (found) return found;
    }
    return null;
  }
  const record = node as Record<string, unknown>;
  if (typeof record.table_name === "string" && record.table_name.toLowerCase() === table.toLowerCase()) return record;
  for (const value of Object.values(record)) {
    const found = findMysqlTable(value, table);
    if (found) return found;
  }
  return null;
}

export function isFullScan(summary: PlanSummary, dialect: Dialect): boolean {
  const type = summary.scan_type.toLowerCase();
  if (dialect === "postgres") return type === "seq scan";
  if (dialect === "mysql") return type === "all";
  if (dialect === "sqlite") return type === "scan";
  return type === "scan" || type === "all" || type === "seq scan";
}
