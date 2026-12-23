// Admin access to the local SQL Server E2E container. Tests never log the password.
import { execFileSync } from "node:child_process";

export const MSSQL_CONTAINER = "claix-e2e-mssql";
export const MSSQL_SA_PASSWORD = process.env.MSSQL_SA_PASSWORD ?? "ClaixLocal_Mssql1!";

function sqlcmdArgs(database: string, extra: string[] = []): string[] {
  return ["exec", "-i", MSSQL_CONTAINER, "/opt/mssql-tools18/bin/sqlcmd", "-C", "-S", "localhost", "-U", "sa", "-P", MSSQL_SA_PASSWORD, "-d", database, "-b", "-I", ...extra];
}

function sqlcmdFallback(database: string, extra: string[] = []): string[] {
  return ["exec", "-i", MSSQL_CONTAINER, "/opt/mssql-tools/bin/sqlcmd", "-S", "localhost", "-U", "sa", "-P", MSSQL_SA_PASSWORD, "-d", database, "-b", "-I", ...extra];
}

export function mssqlHealthy(): boolean {
  try {
    const status = execFileSync("docker", ["inspect", "-f", "{{.State.Health.Status}}", MSSQL_CONTAINER], { encoding: "utf8" }).trim();
    return status === "healthy";
  } catch {
    return false;
  }
}

export function mssqlAdmin(sql: string, database = "master") {
  const input = sql.endsWith("\n") ? sql : `${sql}\n`;
  try {
    execFileSync("docker", sqlcmdArgs(database), { input, stdio: ["pipe", "pipe", "pipe"] });
  } catch (first) {
    try {
      execFileSync("docker", sqlcmdFallback(database), { input, stdio: ["pipe", "pipe", "pipe"] });
    } catch {
      const output = first && typeof first === "object" && "stdout" in first ? String((first as { stdout?: unknown }).stdout ?? "") : "";
      throw new Error(`sqlcmd failed${output ? `:\n${output}` : ""}`);
    }
  }
}

export function dropMssqlDatabase(name: string) {
  mssqlAdmin(`
    IF DB_ID(N'${name}') IS NOT NULL
    BEGIN
      ALTER DATABASE [${name}] SET SINGLE_USER WITH ROLLBACK IMMEDIATE;
      DROP DATABASE [${name}];
    END
  `);
}

export function dropMssqlLogin(name: string) {
  mssqlAdmin(`
    IF SUSER_ID(N'${name}') IS NOT NULL DROP LOGIN [${name}];
  `);
}
