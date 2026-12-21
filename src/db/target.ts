// The customer database. One configured connection, dialed under the SSRF policy,
// always inside a read-only transaction. Claix never stores anything here.
import { lookup } from "node:dns/promises";
import type { DbSettings, ServerSettings } from "../env.ts";
import type { MysqlConnection } from "./mysql.ts";
import type { SqliteConnection } from "./sqlite.ts";
import type { SqlServerConnection } from "./sqlserver.ts";
import { chooseAddressFor, isHostnameAllowed, isIpLiteral, isLocalHost, type SsrfPolicy } from "./net.ts";

const DNS_TIMEOUT_MS = 3_000;
const CONNECT_TIMEOUT_S = 8;

export class DbError extends Error {
  constructor(readonly code: string, message: string, readonly retryable = false) {
    super(message);
    this.name = "DbError";
  }
}

const ISSUES: Record<string, string> = {
  host_not_allowed: "The database host is not allowed by the SSRF policy (CLAIX_ALLOW_PRIVATE_DB / CLAIX_ALLOW_DB_METADATA_IP).",
  dns_failed: "The database host could not be resolved.",
  ssl_required: "CLAIX_DB_SSL=disable is only allowed for localhost, 127.0.0.1 and single-label hosts such as a compose service name.",
  timeout: "The database did not answer in time.",
  retrieve_only: "This engine is retrieve-only. Guard allows reads and denies writes.",
  unsupported_version: "SQL Server 2017 or newer is required. Azure SQL is accepted from version 12.",
  tls_failed: "The SQL Server did not accept TLS. Use require for a self-signed certificate, or verify-full with CLAIX_DB_SSL_CA.",
};

function fail(code: string): never {
  throw new DbError(code, ISSUES[code] ?? "The database connection could not be used.");
}

export type Target = { settings: DbSettings; policy: SsrfPolicy };

/** Resolves the host and checks every record against the policy, so a rebinding answer cannot slip in. */
export async function resolveAddress(target: Target): Promise<string> {
  if (target.settings.engine === "sqlite") fail("host_not_allowed");
  const { host, ssl } = target.settings;
  if (ssl === "disable" && !isLocalHost(host)) fail("ssl_required");
  if (!isHostnameAllowed(host, target.policy)) fail("host_not_allowed");
  let addresses: string[];
  if (isIpLiteral(host)) addresses = [host.replace(/^\[|\]$/g, "")];
  else {
    try {
      const timer = new Promise<never>((_, reject) => setTimeout(() => reject(new Error("dns timeout")), DNS_TIMEOUT_MS).unref());
      const found = await Promise.race([lookup(host, { all: true, verbatim: true }), timer]);
      addresses = found.map((item) => item.address);
    } catch {
      fail("dns_failed");
    }
  }
  const resolution = chooseAddressFor(addresses, target.policy);
  if (!resolution.ok) fail(resolution.reason);
  return resolution.address;
}

export function withBudget<T>(promise: Promise<T>, ms: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(Object.assign(new Error("budget"), { code: "BUDGET" })), ms);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

function pgSsl(settings: ServerSettings): false | { rejectUnauthorized: boolean; servername?: string; ca?: string } {
  if (settings.ssl === "disable") return false;
  const servername = isIpLiteral(settings.host) ? undefined : settings.host;
  if (settings.ssl === "require") return { rejectUnauthorized: false, ...(servername ? { servername } : {}) };
  return { rejectUnauthorized: true, ...(servername ? { servername } : {}), ...(settings.ca ? { ca: settings.ca } : {}) };
}

export type PgQuery = (sql: string, params?: unknown[]) => Promise<Record<string, unknown>[]>;

export type PgSessionOptions = {
  application: string;
  statementTimeoutMs: number;
  budgetMs: number;
  /** Statements run right after `set transaction read only`. */
  setup: string[];
};

/** One read-only transaction on the configured PostgreSQL database. */
export async function withPostgres<T>(target: Target, options: PgSessionOptions, work: (query: PgQuery) => Promise<T>): Promise<T> {
  if (target.settings.engine !== "postgres") fail("host_not_allowed");
  const address = await resolveAddress(target);
  const settings = target.settings;
  const postgres = (await import("postgres")).default;
  const client = postgres({
    host: address,
    port: settings.port,
    database: settings.database,
    username: settings.user,
    password: settings.password,
    ssl: pgSsl(settings),
    prepare: false,
    fetch_types: false,
    max: 1,
    connect_timeout: CONNECT_TIMEOUT_S,
    idle_timeout: 1,
    max_lifetime: 40,
    connection: { application_name: options.application },
    onnotice: () => {},
  });
  try {
    return await withBudget(client.begin(async (tx) => {
      await tx.unsafe("set transaction read only");
      await tx.unsafe(`set local statement_timeout = ${Math.trunc(options.statementTimeoutMs)}`);
      for (const statement of options.setup) await tx.unsafe(statement);
      return await work((sql, params = []) => tx.unsafe(sql, params as never[]) as unknown as Promise<Record<string, unknown>[]>);
    }) as Promise<T>, options.budgetMs);
  } finally {
    await client.end({ timeout: 1 }).catch(() => {});
  }
}

export type MysqlSessionOptions = {
  statementTimeoutMs: number;
  budgetMs: number;
  /** Session statements run before `start transaction read only`. */
  setup: string[];
};

/** One read-only transaction on the configured MySQL or MariaDB database. */
export async function withMysql<T>(target: Target, options: MysqlSessionOptions, work: (conn: MysqlConnection) => Promise<T>): Promise<T> {
  if (target.settings.engine !== "mysql" && target.settings.engine !== "mariadb") fail("host_not_allowed");
  const address = await resolveAddress(target);
  const settings = target.settings;
  let conn: MysqlConnection | null = null;
  try {
    return await withBudget((async () => {
      const mysql = await import("./mysql.ts");
      conn = await mysql.openMysql({
        host: settings.host,
        address,
        port: settings.port,
        database: settings.database,
        username: settings.user,
        password: settings.password,
        ssl: settings.ssl,
        ca: settings.ca,
      });
      const db = conn;
      await mysql.limitStatementTime(db, options.statementTimeoutMs);
      for (const statement of options.setup) await db.query(statement);
      await db.query("start transaction read only");
      const result = await work(db);
      await db.query("rollback").catch(() => {});
      return result;
    })(), options.budgetMs);
  } finally {
    if (conn) (await import("./mysql.ts")).closeMysql(conn);
  }
}

function sqlServerCode(error: unknown): string {
  const code = typeof (error as { code?: unknown })?.code === "string" ? (error as { code: string }).code : "";
  if (code === "UNSUPPORTED_VERSION") return "unsupported_version";
  if (code === "TLS_FAILED") return "tls_failed";
  if (code === "ECONNREFUSED" || code === "ETIMEDOUT" || code === "BUDGET") return "timeout";
  if (code === "HOST_NOT_ALLOWED") return "host_not_allowed";
  return "";
}

/** One TLS session on the configured SQL Server. Reads only: Guard never plans a write here. */
export async function withSqlServer<T>(target: Target, budgetMs: number, work: (conn: SqlServerConnection) => Promise<T>): Promise<T> {
  if (target.settings.engine !== "sqlserver") fail("host_not_allowed");
  const address = await resolveAddress(target);
  const settings = target.settings;
  if (settings.ssl === "disable") fail("ssl_required");
  const ssl = settings.ssl === "verify-full" ? "verify-full" : "require";
  let conn: SqlServerConnection | null = null;
  try {
    return await withBudget((async () => {
      const sqlserver = await import("./sqlserver.ts");
      conn = await sqlserver.openSqlServer({
        host: settings.host,
        address,
        port: settings.port,
        database: settings.database,
        username: settings.user,
        password: settings.password,
        ssl,
        ca: settings.ca,
        resolveHost: (host) => resolveAddress({ ...target, settings: { ...settings, host } }),
      });
      await sqlserver.limitStatementTime(conn);
      return await work(conn);
    })(), budgetMs);
  } catch (error) {
    const mapped = sqlServerCode(error);
    if (mapped) fail(mapped);
    throw error;
  } finally {
    if (conn) (await import("./sqlserver.ts")).closeSqlServer(conn);
  }
}

/** The configured SQLite file, opened read-only for one call. */
export async function withSqlite<T>(target: Target, work: (conn: SqliteConnection) => Promise<T>): Promise<T> {
  if (target.settings.engine !== "sqlite") fail("host_not_allowed");
  const sqlite = await import("./sqlite.ts");
  const conn = sqlite.openSqliteFile(target.settings.path);
  try {
    return await work(conn);
  } finally {
    sqlite.closeSqlite(conn);
  }
}

const WRITE_LOCK_TIMEOUT_MS = 2_000;
const WRITE_STATEMENT_TIMEOUT_MS = 5_000;
const WRITE_BUDGET_MS = 15_000;
const WRITE_POOL_MAX = 4;

export type PgWrite = (sql: string, params?: unknown[]) => Promise<{ rows: Record<string, unknown>[]; count: number }>;

type PgClient = {
  unsafe: (sql: string, params?: unknown[]) => Promise<unknown> & { simple?: () => Promise<unknown> };
  begin: <T>(work: (tx: PgClient) => Promise<T>) => Promise<T>;
  end: (options?: { timeout?: number }) => Promise<void>;
};

const postgresWritePools = new Map<string, PgClient>();

function postgresOptions(target: Target, address: string, application: string, max: number, idleTimeout: number) {
  const settings = target.settings;
  if (settings.engine !== "postgres") fail("host_not_allowed");
  return {
    host: address,
    port: settings.port,
    database: settings.database,
    username: settings.user,
    password: settings.password,
    ssl: pgSsl(settings),
    prepare: false,
    fetch_types: false,
    max,
    connect_timeout: CONNECT_TIMEOUT_S,
    idle_timeout: idleTimeout,
    max_lifetime: 60 * 30,
    connection: { application_name: application },
    onnotice: () => {},
  };
}

async function postgresWritePool(target: Target): Promise<PgClient> {
  if (target.settings.engine !== "postgres") fail("host_not_allowed");
  const address = await resolveAddress(target);
  const settings = target.settings;
  if (settings.engine !== "postgres") fail("host_not_allowed");
  const key = [address, settings.port, settings.database, settings.user, settings.ssl, settings.password ?? ""].join("\0");
  const existing = postgresWritePools.get(key);
  if (existing) return existing;
  const postgres = (await import("postgres")).default;
  const pool = postgres(postgresOptions(target, address, "claix-guard-write", WRITE_POOL_MAX, 5)) as unknown as PgClient;
  postgresWritePools.set(key, pool);
  return pool;
}

function pgResult(result: unknown): { rows: Record<string, unknown>[]; count: number } {
  const rows = Array.isArray(result) ? result as Record<string, unknown>[] : [];
  const count = Number((result as { count?: number } | undefined)?.count ?? rows.length ?? 0);
  return { rows: [...rows], count };
}

/** Reused PostgreSQL pool. `begin` pins one connection for SET LOCAL + DML and rolls back on throw. */
export async function withPostgresWrite<T>(target: Target, work: (run: PgWrite) => Promise<T>): Promise<T> {
  const pool = await postgresWritePool(target);
  return await withBudget(pool.begin(async (tx) => work(async (sql, params = []) => pgResult(await tx.unsafe(sql, params)))), WRITE_BUDGET_MS);
}

/** Dedicated simple-protocol connection for a stored multi-statement rollback script. */
export async function withPostgresApply<T>(target: Target, work: (client: { unsafe: (sql: string) => Promise<unknown> }) => Promise<T>): Promise<T> {
  if (target.settings.engine !== "postgres") fail("host_not_allowed");
  const address = await resolveAddress(target);
  const postgres = (await import("postgres")).default;
  const client = postgres(postgresOptions(target, address, "claix-guard-apply", 1, 1)) as unknown as PgClient;
  try {
    return await withBudget(work({
      unsafe: (sql) => {
        const query = client.unsafe(sql) as Promise<unknown> & { simple: () => Promise<unknown> };
        return query.simple();
      },
    }), WRITE_BUDGET_MS);
  } catch (error) {
    await client.unsafe("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    await client.end({ timeout: 1 }).catch(() => {});
  }
}

/** Dedicated MySQL/MariaDB connection for writes. multipleStatements stays off. */
export async function withMysqlWrite<T>(target: Target, work: (conn: MysqlConnection) => Promise<T>): Promise<T> {
  if (target.settings.engine !== "mysql" && target.settings.engine !== "mariadb") fail("host_not_allowed");
  const address = await resolveAddress(target);
  const settings = target.settings;
  let conn: MysqlConnection | null = null;
  try {
    return await withBudget((async () => {
      const mysql = await import("./mysql.ts");
      conn = await mysql.openMysql({
        host: settings.host,
        address,
        port: settings.port,
        database: settings.database,
        username: settings.user,
        password: settings.password,
        ssl: settings.ssl,
        ca: settings.ca,
      });
      await mysql.limitStatementTime(conn, WRITE_STATEMENT_TIMEOUT_MS);
      await conn.query(`set session innodb_lock_wait_timeout = ${Math.trunc(WRITE_LOCK_TIMEOUT_MS / 1000)}`);
      return await work(conn);
    })(), WRITE_BUDGET_MS);
  } finally {
    if (conn) (await import("./mysql.ts")).closeMysql(conn);
  }
}

/** Dedicated SQL Server session without read-only intent. */
export async function withSqlServerWrite<T>(target: Target, work: (conn: SqlServerConnection) => Promise<T>): Promise<T> {
  if (target.settings.engine !== "sqlserver") fail("host_not_allowed");
  const address = await resolveAddress(target);
  const settings = target.settings;
  if (settings.ssl === "disable") fail("ssl_required");
  const ssl = settings.ssl === "verify-full" ? "verify-full" : "require";
  let conn: SqlServerConnection | null = null;
  try {
    return await withBudget((async () => {
      const sqlserver = await import("./sqlserver.ts");
      conn = await sqlserver.openSqlServer({
        host: settings.host,
        address,
        port: settings.port,
        database: settings.database,
        username: settings.user,
        password: settings.password,
        ssl,
        ca: settings.ca,
        readOnlyIntent: false,
        resolveHost: (host) => resolveAddress({ ...target, settings: { ...settings, host } }),
      });
      await conn.query(`SET LOCK_TIMEOUT ${WRITE_LOCK_TIMEOUT_MS}`);
      return await work(conn);
    })(), WRITE_BUDGET_MS);
  } catch (error) {
    const mapped = sqlServerCode(error);
    if (mapped) fail(mapped);
    throw error;
  } finally {
    if (conn) (await import("./sqlserver.ts")).closeSqlServer(conn);
  }
}

/** Writable SQLite handle. Retrieve, preflight and verify keep using withSqlite. */
export async function withSqliteWrite<T>(target: Target, work: (conn: import("./sqlite.ts").SqliteWriteConnection) => Promise<T>): Promise<T> {
  if (target.settings.engine !== "sqlite") fail("host_not_allowed");
  const sqlite = await import("./sqlite.ts");
  const conn = sqlite.openSqliteWriteFile(target.settings.path);
  try {
    return await work(conn);
  } finally {
    sqlite.closeSqliteWrite(conn);
  }
}
