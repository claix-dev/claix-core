// `claix validate` for routes: every table and column exists and the read-only role
// can SELECT it. Nothing returns data: open tables are probed with WHERE 1 = 0 and
// fixed SQL runs with every variable bound to NULL.
import type { RouteConfig } from "../config/routes.ts";
import type { Target } from "../db/target.ts";
import { bindFixedSql } from "./fixed-sql.ts";
import { describeTables, RetrieveDbError, runSelect } from "./run.ts";

export type RouteReport = { route: string; ok: boolean; issues: string[] };

function quote(name: string, target: Target) {
  const engine = target.settings.engine;
  if (engine === "mysql" || engine === "mariadb") return `\`${name.replace(/`/g, "``")}\``;
  if (engine === "sqlserver") return `[${name.replace(/]/g, "]]")}]`;
  return `"${name.replace(/"/g, '""')}"`;
}

async function probe(target: Target, sql: string, issues: string[], label: string) {
  try {
    await runSelect(target, sql);
  } catch (error) {
    issues.push(`${label}: ${error instanceof RetrieveDbError ? error.message : "the query failed"}`);
  }
}

export async function validateRoutes(target: Target, routes: RouteConfig[]): Promise<RouteReport[]> {
  const reports: RouteReport[] = [];
  for (const route of routes) {
    const issues: string[] = [];
    if (route.kind === "fixed") {
      const bound = bindFixedSql(route.fixedSql, route.variables.map((item) => item.name), Object.fromEntries(route.variables.map((item) => [item.name, null])));
      if (!bound.ok) issues.push(bound.reason);
      else await probe(target, bound.sql, issues, "fixed_sql");
    } else {
      const names = route.tables.map((table) => {
        const [schema, name] = table.name.split(".");
        return { schema, name };
      });
      let live: Awaited<ReturnType<typeof describeTables>> = [];
      try {
        live = await describeTables(target, names);
      } catch (error) {
        issues.push(`catalog: ${error instanceof Error ? error.message.slice(0, 200) : "unavailable"}`);
      }
      for (const table of route.tables) {
        const found = live.find((item) => `${item.schema}.${item.name}`.toLowerCase() === table.name.toLowerCase());
        if (!found) {
          issues.push(`table ${table.name} does not exist or the role cannot see it.`);
          continue;
        }
        const columns = new Set(found.columns.map((column) => column.name.toLowerCase()));
        const absent = table.columns.filter((column) => !columns.has(column.name.toLowerCase())).map((column) => column.name);
        if (absent.length) {
          issues.push(`${table.name} has no column ${absent.join(", ")}.`);
          continue;
        }
        const [schema, name] = table.name.split(".");
        const list = table.columns.map((column) => quote(column.name, target)).join(", ");
        await probe(target, `select ${list} from ${quote(schema, target)}.${quote(name, target)} where 1 = 0`, issues, table.name);
      }
    }
    reports.push({ route: route.name, ok: issues.length === 0, issues });
  }
  return reports;
}
