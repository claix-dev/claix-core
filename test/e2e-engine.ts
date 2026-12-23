/** Engine helpers shared by live E2E suites. */
export const e2eEngine = (process.env.CLAIX_DB_ENGINE ?? "postgres").toLowerCase();
export const e2ePostgres = e2eEngine === "postgres";
export const e2eSqlServer = e2eEngine === "sqlserver";
export const e2eMysql = !e2ePostgres && !e2eSqlServer;

export function e2eParam(n: number): string {
  if (e2eSqlServer) return `@p${n}`;
  if (e2eMysql) return "?";
  return `$${n}`;
}

export function e2eSchema(): string {
  if (e2ePostgres) return "public";
  if (e2eSqlServer) return process.env.CLAIX_DB_SCHEMA ?? "dbo";
  return process.env.CLAIX_DB_NAME ?? "shop";
}

/** Captured rollback probe key for integer primary key 2. */
export function e2ePk2(): string {
  if (e2ePostgres) return "32";
  return "2";
}
