// CLI side of `claix doctor --audit`: DSN parse, READ ONLY session, optional file writes.
import { existsSync, mkdirSync, readdirSync, statSync, writeFileSync } from "node:fs";
import path from "node:path";
import type { DbSettings, Engine, SslMode } from "./env.ts";
import { sqlServerSslFromUrl } from "./env.ts";
import type { Target } from "./db/target.ts";
import { withDoctorQuery } from "./doctor/adapter.ts";
import { runAudit } from "./doctor/audit.ts";
import { emitAuditConfig, emitAuditSql, type EmittedFile } from "./doctor/audit-emit.ts";
import type { AuditReport } from "./doctor/audit-types.ts";
import { maskSecrets } from "./guard/session.ts";

export type AuditDsn = {
  settings: DbSettings;
  secrets: string[];
  redacted: string;
};

const SQLITE_FILE = /\.(db|sqlite|sqlite3)$/i;

export function redactAuditText(text: string, secrets: string[]): string {
  let out = maskSecrets(text);
  for (const secret of secrets) {
    if (secret && secret.length > 0) out = out.split(secret).join("***");
  }
  return out
    .replace(/([?&](?:password|pwd|passwd|pass|sslpassword|secret|token)=)[^&\s]*/gi, "$1***")
    .replace(/\b([a-z][a-z0-9+.-]*:\/\/)([^:@/\s]+)(?::[^@/\s]*)?@/gi, "$1***@");
}

function sqlitePathFromDsn(raw: string): string | null {
  if (SQLITE_FILE.test(raw) && !/^(postgres|postgresql|mysql|mariadb|mssql|sqlserver|sqlite|file):/i.test(raw)) return raw;
  if (/^sqlite:/i.test(raw) || /^file:/i.test(raw)) {
    let file = raw.replace(/^sqlite:/i, "").replace(/^file:/i, "");
    if (file.startsWith("///")) file = file.slice(2);
    else if (file.startsWith("//")) file = file.slice(2);
    return decodeURIComponent(file);
  }
  return null;
}

export function parseAuditDsn(raw: string, engineHint?: string): AuditDsn {
  const sqlite = sqlitePathFromDsn(raw);
  if (sqlite || engineHint === "sqlite") {
    const file = sqlite ?? raw;
    const secrets: string[] = [];
    return {
      settings: { engine: "sqlite", path: path.resolve(file), database: path.basename(file).replace(/\.[^.]+$/, "") || "sqlite", schema: "main" },
      secrets,
      redacted: file,
    };
  }
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new Error("audit DSN must be a database URL or a SQLite file path");
  }
  const proto = url.protocol.replace(":", "").toLowerCase();
  const mapped: Record<string, Engine> = {
    postgres: "postgres", postgresql: "postgres", mysql: "mysql", mariadb: "mariadb",
    mssql: "sqlserver", sqlserver: "sqlserver", sqlite: "sqlite",
  };
  const engine = (engineHint as Engine | undefined) ?? mapped[proto];
  if (!engine || engine === "sqlite") throw new Error("audit DSN scheme must be postgres, mysql, mariadb, mssql, sqlserver or sqlite");
  const password = decodeURIComponent(url.password);
  const secrets = [password, raw].filter((value) => value.length > 0);
  for (const [key, value] of url.searchParams) {
    if (/password|pwd|passwd|pass|secret|token|sslpassword/i.test(key) && value) secrets.push(value);
  }
  const ssl: SslMode = engine === "sqlserver"
    ? (sqlServerSslFromUrl(url) ?? "disable")
    : "disable";
  const database = decodeURIComponent(url.pathname.replace(/^\//, "")) || (engine === "sqlserver" ? "master" : "");
  const schema = engine === "postgres" ? "public" : engine === "sqlserver" ? "dbo" : database;
  const settings: DbSettings = {
    engine,
    host: url.hostname,
    port: url.port ? Number(url.port) : engine === "postgres" ? 5432 : engine === "sqlserver" ? 1433 : 3306,
    database,
    user: decodeURIComponent(url.username),
    password,
    ssl,
    ca: null,
    schema,
  };
  return { settings, secrets, redacted: redactAuditText(raw, secrets) };
}

export async function runAuditOnDsn(dsn: AuditDsn): Promise<AuditReport> {
  const target: Target = {
    settings: dsn.settings,
    policy: { allowPrivate: true, allowMetadata: false },
  };
  return withDoctorQuery(target, (query) => runAudit({
    dialect: dsn.settings.engine,
    query,
    defaultSchema: dsn.settings.schema,
  }));
}

const CONFIG_EXT = new Set([".yaml", ".yml", ".json"]);

export function configTargetExists(root: string): boolean {
  if (!existsSync(root)) return false;
  const walk = (dir: string): boolean => {
    for (const entry of readdirSync(dir)) {
      const full = path.join(dir, entry);
      const info = statSync(full);
      if (info.isDirectory()) {
        if (walk(full)) return true;
      } else if (CONFIG_EXT.has(path.extname(entry).toLowerCase())) {
        return true;
      }
    }
    return false;
  };
  return statSync(root).isDirectory() ? walk(root) : true;
}

export function writeAuditFiles(root: string, files: EmittedFile[], force = false): string[] {
  if (!force && configTargetExists(root)) {
    const error = new Error(`config_target_exists: ${root} already contains Claix YAML. Pass --force to overwrite.`);
    (error as { code?: string }).code = "config_target_exists";
    throw error;
  }
  const written: string[] = [];
  for (const file of files) {
    const full = path.join(root, file.path);
    mkdirSync(path.dirname(full), { recursive: true });
    writeFileSync(full, file.content);
    written.push(full);
  }
  return written;
}

export function writeAuditSql(file: string, sql: string) {
  mkdirSync(path.dirname(path.resolve(file)), { recursive: true });
  writeFileSync(file, sql);
}

export { emitAuditConfig, emitAuditSql };
