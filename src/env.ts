// The only place that reads process.env. Everything else receives CoreEnv.
import { readFileSync } from "node:fs";
import path from "node:path";
import { isLocalHost, type SsrfPolicy } from "./db/net.ts";

export type Engine = "postgres" | "mysql" | "mariadb";
export type SslMode = "disable" | "require" | "verify-full";

export type DbSettings = {
  engine: Engine;
  host: string;
  port: number;
  database: string;
  user: string;
  password: string;
  ssl: SslMode;
  ca: string | null;
};

export type LlmSettings = {
  key: string | null;
  baseUrl: string | null;
  model: string | null;
  provider: string | null;
};

export type LogLevel = "debug" | "info" | "warn";

/** When no guard watches the statement's table and operation (and no allow-rule denies it). */
export type GuardUnmatched = "allow" | "deny";

export type CoreEnv = {
  apiKey: string;
  bind: string;
  port: number;
  configDir: string;
  dataDir: string;
  logLevel: LogLevel;
  traces: boolean;
  /** allow: unwatched tables pass (hosted Claix default). deny: fail-closed firewall. */
  guardUnmatched: GuardUnmatched;
  db: DbSettings | null;
  /** Why db is null: missing or invalid CLAIX_DB_* variables. Empty when db is set. */
  dbIssues: string[];
  ssrf: SsrfPolicy;
  llm: LlmSettings;
};

export class EnvError extends Error {
  constructor(readonly issues: string[]) {
    super(issues.join("\n"));
  }
}

type Source = Record<string, string | undefined>;

function value(source: Source, name: string): string | null {
  const raw = source[name];
  if (raw === undefined) return null;
  const trimmed = raw.trim();
  return trimmed === "" ? null : trimmed;
}

/** NAME_FILE wins over NAME, so Docker secrets override a stray plain value. */
function secret(source: Source, name: string, issues: string[]): string | null {
  const file = value(source, `${name}_FILE`);
  if (file) {
    try {
      const text = readFileSync(file, "utf8").replace(/\r?\n$/, "");
      return text.trim() === "" ? null : text;
    } catch {
      issues.push(`${name}_FILE points to ${file}, which cannot be read.`);
      return null;
    }
  }
  return value(source, name);
}

function flag(source: Source, name: string, fallback: boolean, issues: string[]): boolean {
  const raw = value(source, name);
  if (raw === null) return fallback;
  const lower = raw.toLowerCase();
  if (lower === "true" || lower === "on" || lower === "1") return true;
  if (lower === "false" || lower === "off" || lower === "0") return false;
  issues.push(`${name} must be true or false (got "${raw}").`);
  return fallback;
}

const ENGINES: Record<string, Engine> = { postgres: "postgres", postgresql: "postgres", mysql: "mysql", mariadb: "mariadb" };

function readDb(source: Source, issues: string[]): { db: DbSettings | null; dbIssues: string[] } {
  const dbIssues: string[] = [];
  const engineRaw = value(source, "CLAIX_DB_ENGINE");
  const host = value(source, "CLAIX_DB_HOST")?.toLowerCase() ?? null;
  const database = value(source, "CLAIX_DB_NAME");
  const user = value(source, "CLAIX_DB_USER");
  const password = secret(source, "CLAIX_DB_PASSWORD", issues);
  const anySet = [engineRaw, host, database, user, password].some((item) => item !== null);
  if (!anySet) return { db: null, dbIssues: ["No database is configured. Set CLAIX_DB_ENGINE, CLAIX_DB_HOST, CLAIX_DB_NAME, CLAIX_DB_USER and CLAIX_DB_PASSWORD."] };

  const engine = engineRaw ? ENGINES[engineRaw.toLowerCase()] : undefined;
  if (!engineRaw) dbIssues.push("CLAIX_DB_ENGINE is not set (postgres, mysql or mariadb).");
  else if (!engine) dbIssues.push(`CLAIX_DB_ENGINE must be postgres, mysql or mariadb (got "${engineRaw}").`);
  if (!host) dbIssues.push("CLAIX_DB_HOST is not set.");
  if (!database) dbIssues.push("CLAIX_DB_NAME is not set.");
  if (!user) dbIssues.push("CLAIX_DB_USER is not set.");
  if (!password) dbIssues.push("CLAIX_DB_PASSWORD (or CLAIX_DB_PASSWORD_FILE) is not set.");

  const portRaw = value(source, "CLAIX_DB_PORT");
  const port = portRaw === null ? (engine === "postgres" ? 5432 : 3306) : Number(portRaw);
  if (!Number.isInteger(port) || port < 1 || port > 65535) dbIssues.push(`CLAIX_DB_PORT must be a TCP port (got "${portRaw}").`);

  const sslRaw = value(source, "CLAIX_DB_SSL")?.toLowerCase() ?? "require";
  const ssl = (["disable", "require", "verify-full"] as const).find((mode) => mode === sslRaw);
  if (!ssl) dbIssues.push(`CLAIX_DB_SSL must be disable, require or verify-full (got "${sslRaw}").`);
  if (ssl === "disable" && host && !isLocalHost(host)) {
    dbIssues.push(`CLAIX_DB_SSL=disable is only allowed for localhost and single-label hosts such as a compose service name (got "${host}"). Use require.`);
  }

  let ca: string | null = null;
  const caPath = value(source, "CLAIX_DB_SSL_CA");
  if (caPath) {
    try {
      ca = readFileSync(caPath, "utf8");
    } catch {
      dbIssues.push(`CLAIX_DB_SSL_CA points to ${caPath}, which cannot be read.`);
    }
  }
  if (dbIssues.length > 0 || !engine || !host || !database || !user || !password || !ssl) return { db: null, dbIssues };
  return { db: { engine, host, port, database, user, password, ssl, ca }, dbIssues: [] };
}

/** Reads the public environment. Throws EnvError only for what makes serving impossible. */
export function readEnv(source: Source = process.env, cwd = process.cwd()): CoreEnv {
  const issues: string[] = [];
  const apiKey = secret(source, "CLAIX_API_KEY", issues);
  if (!apiKey) issues.push("CLAIX_API_KEY is not set. Run `claix init` to generate one, or set it in the environment.");
  else if (apiKey.length < 16) issues.push("CLAIX_API_KEY must be at least 16 characters.");

  const portRaw = value(source, "CLAIX_PORT");
  const port = portRaw === null ? 8787 : Number(portRaw);
  if (!Number.isInteger(port) || port < 1 || port > 65535) issues.push(`CLAIX_PORT must be a TCP port (got "${portRaw}").`);

  const level = value(source, "CLAIX_LOG_LEVEL")?.toLowerCase() ?? "info";
  const logLevel = (["debug", "info", "warn"] as const).find((item) => item === level);
  if (!logLevel) issues.push(`CLAIX_LOG_LEVEL must be debug, info or warn (got "${level}").`);

  const traces = flag(source, "CLAIX_TRACES", true, issues);
  const unmatchedRaw = value(source, "CLAIX_GUARD_UNMATCHED")?.toLowerCase() ?? "allow";
  let guardUnmatched: GuardUnmatched = "allow";
  if (unmatchedRaw === "deny") guardUnmatched = "deny";
  else if (unmatchedRaw !== "allow") issues.push(`CLAIX_GUARD_UNMATCHED must be allow or deny (got "${unmatchedRaw}").`);

  const ssrf: SsrfPolicy = {
    allowPrivate: flag(source, "CLAIX_ALLOW_PRIVATE_DB", true, issues),
    allowMetadata: flag(source, "CLAIX_ALLOW_DB_METADATA_IP", false, issues),
  };
  const { db, dbIssues } = readDb(source, issues);

  const llm: LlmSettings = {
    key: secret(source, "USER_LLM_KEY", issues),
    baseUrl: value(source, "USER_LLM_BASE_URL")?.replace(/\/+$/, "") ?? null,
    model: value(source, "USER_LLM_MODEL"),
    provider: value(source, "USER_LLM_PROVIDER")?.toLowerCase() ?? null,
  };
  if (llm.baseUrl && !/^https?:\/\//i.test(llm.baseUrl)) issues.push("USER_LLM_BASE_URL must start with http:// or https://.");

  if (issues.length > 0) throw new EnvError(issues);
  return {
    apiKey: apiKey!,
    bind: value(source, "CLAIX_BIND") ?? "127.0.0.1",
    port,
    configDir: path.resolve(cwd, value(source, "CLAIX_CONFIG_DIR") ?? "./claix"),
    dataDir: path.resolve(cwd, value(source, "CLAIX_DATA_DIR") ?? "./data"),
    logLevel: logLevel!,
    traces,
    guardUnmatched,
    db,
    dbIssues,
    ssrf,
    llm,
  };
}
