import type { Session } from "../session.ts";
import type { Dialect, LiveTable, RowSet } from "../types.ts";
import { explainSelect, isFullScan } from "./explain.ts";
import { probeTableRows, readInboundFks, readIndexCatalog } from "./indexes.ts";
import { indexFkCovers, predicateBranches, predicateCovered } from "./sql.ts";
import { planGuardActive, type PlanGuardConfig, type PlanSummary, type PlanVerdict } from "./types.ts";

function failClosed(guard: PlanGuardConfig, detail: string, summary: PlanSummary | null): PlanVerdict {
  if (guard.require_fk_indexes && !guard.block_full_table_scan && guard.max_estimated_rows == null && guard.max_plan_cost == null) {
    return { deny: { code: "unindexed_foreign_key_blocked", reason: `Guard could not verify inbound foreign-key indexes (${detail}).` }, summary };
  }
  if (guard.max_estimated_rows != null && !guard.block_full_table_scan) {
    return { deny: { code: "estimated_rows_exceeded", reason: `Guard could not verify the estimated scan rows (${detail}).` }, summary };
  }
  if (guard.max_plan_cost != null && !guard.block_full_table_scan) {
    return { deny: { code: "plan_cost_exceeded", reason: `Guard could not verify the plan cost (${detail}).` }, summary };
  }
  return { deny: { code: "full_table_scan_blocked", reason: `Guard could not verify the execution plan (${detail}).` }, summary };
}

function probeLimit(guard: PlanGuardConfig): number {
  const floor = Math.max(guard.full_scan_min_rows, 1);
  const estimateCap = guard.max_estimated_rows != null ? guard.max_estimated_rows + 1 : 0;
  return Math.max(floor + 1, estimateCap);
}

async function resolvedRows(
  session: Session,
  dialect: Dialect,
  table: LiveTable,
  estimated: number | null,
  guard: PlanGuardConfig,
): Promise<{ rows: number | null; exact: boolean }> {
  const catalogEnough = estimated != null
    && estimated >= guard.full_scan_min_rows
    && (guard.max_estimated_rows == null || estimated > guard.max_estimated_rows);
  if (catalogEnough) return { rows: estimated, exact: false };
  const limit = probeLimit(guard);
  const probed = await probeTableRows(session, dialect, table.schema, table.name, limit);
  if (probed != null) return { rows: probed, exact: probed < limit };
  return { rows: estimated, exact: false };
}

export async function inspectPlanGuard(input: {
  session: Session;
  dialect: Dialect;
  sql: string;
  operation: string;
  table: LiveTable;
  rows: RowSet;
  written: string[];
  guard: PlanGuardConfig;
  targetKey?: string | null;
}): Promise<PlanVerdict> {
  if (!planGuardActive(input.guard)) return { deny: null, summary: null };
  try {
    const catalog = await readIndexCatalog(input.session, input.dialect, input.table.schema, input.table.name, input.targetKey);
    let summary: PlanSummary | null = null;
    if (input.operation !== "insert") {
      const branches = predicateBranches(input.sql);
      if (branches == null) {
        return { deny: { code: "full_table_scan_blocked", reason: "Guard could not read the write predicate, so the plan check fails closed." }, summary: null };
      }
      const covered = predicateCovered(catalog.indexes, branches);
      if (input.dialect === "sqlserver") {
        summary = {
          scan_type: covered ? "index" : "scan",
          index_used: covered ? "catalog" : null,
          estimated_rows: catalog.tableRows,
          total_cost: null,
        };
      } else {
        summary = await explainSelect(input.session, input.dialect, input.rows.sql, input.rows.params, input.table.name);
      }

      const tableRows = (await resolvedRows(input.session, input.dialect, input.table, catalog.tableRows ?? summary.estimated_rows, input.guard)).rows;
      const full = input.dialect === "sqlserver" ? !covered : (isFullScan(summary, input.dialect) || !covered);
      const scanned = full ? (tableRows ?? summary.estimated_rows) : summary.estimated_rows;
      if (scanned != null) summary = { ...summary, estimated_rows: scanned };

      if (input.guard.max_estimated_rows != null) {
        if (scanned == null) {
          return { deny: { code: "estimated_rows_exceeded", reason: "Guard could not read the estimated scan rows." }, summary };
        }
        if (scanned > input.guard.max_estimated_rows) {
          return { deny: { code: "estimated_rows_exceeded", reason: `The planner estimates scanning ${scanned} rows, above max_estimated_rows ${input.guard.max_estimated_rows}.` }, summary };
        }
      }
      if (input.guard.max_plan_cost != null) {
        if (summary.total_cost == null) {
          return { deny: { code: "plan_cost_exceeded", reason: "Guard could not read the plan cost on this engine." }, summary };
        }
        if (summary.total_cost > input.guard.max_plan_cost) {
          return { deny: { code: "plan_cost_exceeded", reason: `The planner cost ${summary.total_cost} exceeds max_plan_cost ${input.guard.max_plan_cost}.` }, summary };
        }
      }
      if (input.guard.block_full_table_scan) {
        if (tableRows == null) {
          return { deny: { code: "full_table_scan_blocked", reason: "Guard could not read the table row estimate." }, summary };
        }
        const tiny = input.guard.full_scan_min_rows > 0 && tableRows < input.guard.full_scan_min_rows;
        if (full && !tiny) {
          return { deny: { code: "full_table_scan_blocked", reason: `This write would scan ${input.table.schema}.${input.table.name} without a usable index.` }, summary };
        }
      }
    }

    if (input.guard.require_fk_indexes && (input.operation === "delete" || input.operation === "update")) {
      const fks = await readInboundFks(input.session, input.dialect, input.table.schema, input.table.name, input.targetKey);
      const touchesReferenced = input.operation === "delete" || input.written.some((column) =>
        fks.some((fk) => fk.referenced.some((name) => name.toLowerCase() === column.toLowerCase())));
      if (touchesReferenced) {
        for (const fk of fks) {
          const child = await readIndexCatalog(input.session, input.dialect, fk.schema, fk.table, input.targetKey);
          if (!indexFkCovers(child.indexes, fk.columns)) {
            const label = `${fk.table}.${fk.columns.join(",")}`;
            return {
              deny: { code: "unindexed_foreign_key_blocked", reason: `Inbound foreign key ${label} has no supporting index prefix.` },
              summary,
            };
          }
        }
      }
    }
    return { deny: null, summary };
  } catch (error) {
    const detail = error instanceof Error ? error.message : "unknown";
    return failClosed(input.guard, detail, null);
  }
}
