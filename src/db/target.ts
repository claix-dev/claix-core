// The customer database. One configured connection, dialed under the SSRF policy,
// always inside a read-only transaction. Claix never stores anything here.
import { lookup } from "node:dns/promises";
import type { DbSettings, ServerSettings } from "../env.ts";
import { sessionSettingsFor } from "./session-settings.ts";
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
  tls_failed: "The SQL Server TLS certificate could not be verified. Use verify-full with a trusted certificate, or set trustServerCertificate=true / CLAIX_DB_SSL=require for a local self-signed certificate.",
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
  const untrack = track(() => client.end({ timeout: 0 }));
  try {
    return await withBudget(client.begin(async (tx) => {
      await tx.unsafe("set transaction read only");
      await tx.unsafe(`set local statement_timeout = ${Math.trunc(options.statementTimeoutMs)}`);
      for (const statement of options.setup) await tx.unsafe(statement);
      return await work((sql, params = []) => tx.unsafe(sql, params as never[]) as unknown as Promise<Record<string, unknown>[]>);
    }) as Promise<T>, options.budgetMs);
  } finally {
    await client.end({ timeout: 1 }).catch(() => {});
    untrack();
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
  let finished = false;
  let untrack = () => {};
  try {
    return await withBudget((async () => {
      const mysql = await import("./mysql.ts");
      const db = await mysql.openMysql({
        host: settings.host,
        address,
        port: settings.port,
        database: settings.database,
        username: settings.user,
        password: settings.password,
        ssl: settings.ssl,
        ca: settings.ca,
      });
      if (finished) {
        mysql.closeMysql(db);
        throw new DbError("timeout", ISSUES.timeout);
      }
      conn = db;
      untrack = track(() => mysql.closeMysql(db));
      await mysql.limitStatementTime(db, options.statementTimeoutMs);
      for (const statement of options.setup) await db.query(statement);
      await db.query("start transaction read only");
      const result = await work(db);
      await db.query("rollback").catch(() => {});
      return result;
    })(), options.budgetMs);
  } finally {
    finished = true;
    if (conn) (await import("./mysql.ts")).closeMysql(conn);
    untrack();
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
  let finished = false;
  let untrack = () => {};
  try {
    return await withBudget((async () => {
      const sqlserver = await import("./sqlserver.ts");
      const open = await sqlserver.openSqlServer({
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
      if (finished) {
        sqlserver.closeSqlServer(open);
        throw new DbError("timeout", ISSUES.timeout);
      }
      conn = open;
      untrack = track(() => sqlserver.closeSqlServer(open));
      await sqlserver.limitStatementTime(open);
      return await work(open);
    })(), budgetMs);
  } catch (error) {
    const mapped = sqlServerCode(error);
    if (mapped) fail(mapped);
    throw error;
  } finally {
    finished = true;
    if (conn) (await import("./sqlserver.ts")).closeSqlServer(conn);
    untrack();
  }
}

/**
 * Guard preflight on SQLite: the file opened read-only in a worker. A statement
 * over `statementMs`, or the whole session over `budgetMs`, abandons the worker
 * instead of blocking the server.
 */
export async function withSqliteReader<T>(
  target: Target,
  options: { statementMs: number; budgetMs: number },
  work: (conn: import("./sqlite.ts").SqliteAsyncConnection) => Promise<T>,
): Promise<T> {
  if (target.settings.engine !== "sqlite") fail("host_not_allowed");
  const sqlite = await import("./sqlite.ts");
  let conn: import("./sqlite.ts").SqliteAsyncConnection | null = null;
  let closing = false;
  // Tracked before the reader starts, so shutdown also stops one still starting.
  const untrack = track(async () => {
    closing = true;
    await conn?.close();
  });
  try {
    conn = await sqlite.openSqliteReader(target.settings.path, { statementMs: options.statementMs, busyMs: 2_000 });
    if (closing) fail("timeout");
    return await withBudget(work(conn), options.budgetMs);
  } finally {
    await conn?.close();
    untrack();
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
/** Server-side ceiling for one rollback script (one simple-protocol message on PostgreSQL). */
const APPLY_STATEMENT_TIMEOUT_MS = 12_000;
const WRITE_IDLE_IN_TX_MS = 5_000;
/** Above every server-side timeout, so the server normally aborts first and reports a definite error. */
const WRITE_BUDGET_MS = 15_000;

export type PgWrite = (sql: string, params?: unknown[]) => Promise<{ rows: Record<string, unknown>[]; count: number }>;

type PgReserved = {
  unsafe: (sql: string, params?: unknown[]) => Promise<unknown> & { simple: () => Promise<unknown> };
  release: () => void;
};

type PgClient = {
  unsafe: (sql: string, params?: unknown[]) => Promise<unknown> & { simple?: () => Promise<unknown> };
  reserve: () => Promise<PgReserved>;
  end: (options?: { timeout?: number }) => Promise<void>;
};

// Every open customer-database connection, so shutdown can drain and close them.
const openSessions = new Set<{ close: () => void | Promise<void>; done: Promise<void> }>();

function track(close: () => void | Promise<void>): () => void {
  let finish!: () => void;
  const entry = { close, done: new Promise<void>((resolve) => { finish = resolve; }) };
  openSessions.add(entry);
  return () => {
    openSessions.delete(entry);
    finish();
  };
}

/**
 * Graceful shutdown: waits up to `drainMs` for sessions in flight to finish, then
 * closes whatever is still open. An unfinished write transaction is rolled back
 * by the server when its connection closes.
 */
export async function closeAllTargets(options: { drainMs?: number } = {}): Promise<void> {
  const pending = [...openSessions];
  if (pending.length === 0) return;
  let timer: ReturnType<typeof setTimeout> | undefined;
  await Promise.race([
    Promise.all(pending.map((entry) => entry.done)),
    new Promise<void>((resolve) => { timer = setTimeout(resolve, options.drainMs ?? 5_000); }),
  ]);
  clearTimeout(timer);
  await Promise.all([...openSessions].map(async (entry) => {
    openSessions.delete(entry);
    try {
      await entry.close();
    } catch {
      // Already closed.
    }
  }));
}

/** COMMIT (or a script that contains it) was sent: from here a lost connection leaves the outcome unknown. */
export type CommitGate = { sent: boolean };

export function noteCommit(gate: CommitGate, sql: string) {
  if (/\bcommit\b/i.test(sql)) gate.sent = true;
}

/**
 * Write budget. On expiry it closes the connection first, so a transaction that
 * never reached COMMIT is rolled back by the server and reported as
 * `write_timeout`. Once COMMIT was sent the result is `outcome_unknown`: Claix
 * cannot tell whether the write landed and must not report that it did not.
 */
export async function withWriteBudget<T>(
  gate: CommitGate,
  abort: () => void | Promise<void>,
  work: Promise<T>,
  budgetMs = WRITE_BUDGET_MS,
): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      const sent = gate.sent;
      Promise.resolve().then(abort).catch(() => {});
      reject(sent
        ? new DbError("outcome_unknown", "The write did not answer in time after COMMIT was sent; it may or may not have been applied.")
        : new DbError("write_timeout", "The write did not finish in time and was rolled back."));
    }, budgetMs);
  });
  try {
    return await Promise.race([work, timeout]);
  } finally {
    clearTimeout(timer);
  }
}

const LOST = new Set(["ECONNRESET", "EPIPE", "ETIMEDOUT", "PROTOCOL_CONNECTION_LOST", "CONNECTION_CLOSED", "CONNECTION_ENDED", "CONNECTION_DESTROYED"]);

/** A COMMIT that failed without a server answer (connection lost) may still have landed. */
export function commitFailure(gate: CommitGate, error: unknown): unknown {
  const code = String((error as { code?: unknown })?.code ?? "");
  if (gate.sent && LOST.has(code)) {
    return new DbError("outcome_unknown", "The connection was lost after COMMIT was sent; the write may or may not have been applied.");
  }
  return error;
}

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

function pgResult(result: unknown): { rows: Record<string, unknown>[]; count: number } {
  const rows = Array.isArray(result) ? result as Record<string, unknown>[] : [];
  const count = Number((result as { count?: number } | undefined)?.count ?? rows.length ?? 0);
  return { rows: [...rows], count };
}

/** Session-level settings of a dedicated PostgreSQL write or apply connection. */
function pgWriteSetup(target: Target, statementMs: number): string[] {
  return [
    `set statement_timeout = ${statementMs}`,
    `set lock_timeout = ${WRITE_LOCK_TIMEOUT_MS}`,
    `set idle_in_transaction_session_timeout = ${WRITE_IDLE_IN_TX_MS}`,
    ...sessionSettingsFor("postgres", { schema: target.settings.schema, scope: "session" }),
  ];
}

/**
 * One dedicated PostgreSQL connection, pinned with reserve() so every statement of
 * the transaction goes to the same backend. The connection is opened before the
 * write budget starts; the caller sends BEGIN/COMMIT through `run`.
 */
async function withPostgresDedicated<T>(
  target: Target,
  application: string,
  statementMs: number,
  work: (run: (sql: string, params?: unknown[], simple?: boolean) => Promise<unknown>, gate: CommitGate) => Promise<T>,
): Promise<T> {
  if (target.settings.engine !== "postgres") fail("host_not_allowed");
  const address = await resolveAddress(target);
  const postgres = (await import("postgres")).default;
  const client = postgres(postgresOptions(target, address, application, 1, 0)) as unknown as PgClient;
  const untrack = track(() => client.end({ timeout: 0 }));
  const gate: CommitGate = { sent: false };
  let reserved: PgReserved | undefined;
  try {
    // postgres.js 3.4 never resolves reserve() on a fresh client with fetch_types
    // off; opening the single connection with a query first avoids that.
    reserved = await withBudget((async () => {
      await client.unsafe("select 1");
      return await client.reserve();
    })(), CONNECT_TIMEOUT_S * 1000 + 1_000);
    for (const statement of pgWriteSetup(target, statementMs)) await reserved.unsafe(statement);
    const run = async (sql: string, params: unknown[] = [], simple = false) => {
      noteCommit(gate, sql);
      try {
        const query = reserved!.unsafe(sql, params);
        return await (simple ? query.simple() : query);
      } catch (error) {
        throw commitFailure(gate, error);
      }
    };
    return await withWriteBudget(gate, () => client.end({ timeout: 0 }), work(run, gate));
  } finally {
    // An unreleased reserve() keeps the socket checked out, so end() waits the
    // full timeout (1s) on every execute_on_allow / rollback apply.
    try {
      reserved?.release();
    } catch {
      // Already released or the connection is gone.
    }
    await client.end({ timeout: 1 }).catch(() => {});
    untrack();
  }
}

/** Dedicated PostgreSQL write connection with the preflight's settings and server-side timeouts. */
export async function withPostgresWrite<T>(target: Target, work: (run: PgWrite) => Promise<T>): Promise<T> {
  return await withPostgresDedicated(target, "claix-guard-write", WRITE_STATEMENT_TIMEOUT_MS, (run) =>
    work(async (sql, params = []) => pgResult(await run(sql, params))));
}

/** Dedicated simple-protocol connection for a stored multi-statement rollback script. */
export async function withPostgresApply<T>(target: Target, work: (client: { unsafe: (sql: string) => Promise<unknown> }) => Promise<T>): Promise<T> {
  return await withPostgresDedicated(target, "claix-guard-apply", APPLY_STATEMENT_TIMEOUT_MS, (run) =>
    work({ unsafe: (sql) => run(sql, [], true) }));
}

/**
 * Dedicated MySQL/MariaDB connection for writes, with the preflight's session
 * settings. multipleStatements stays off. Opened before the write budget starts.
 */
export async function withMysqlWrite<T>(target: Target, work: (conn: MysqlConnection) => Promise<T>): Promise<T> {
  if (target.settings.engine !== "mysql" && target.settings.engine !== "mariadb") fail("host_not_allowed");
  const address = await resolveAddress(target);
  const settings = target.settings;
  const mysql = await import("./mysql.ts");
  const conn = await mysql.openMysql({
    host: settings.host,
    address,
    port: settings.port,
    database: settings.database,
    username: settings.user,
    password: settings.password,
    ssl: settings.ssl,
    ca: settings.ca,
  });
  const untrack = track(() => mysql.closeMysql(conn));
  const gate: CommitGate = { sent: false };
  const guarded = <A extends unknown[], R>(send: (sql: string, ...rest: A) => Promise<R>) =>
    async (sql: string, ...rest: A): Promise<R> => {
      noteCommit(gate, sql);
      try {
        return await send(sql, ...rest);
      } catch (error) {
        throw commitFailure(gate, error);
      }
    };
  const wrapped: MysqlConnection = {
    query: guarded(conn.query),
    write: guarded(conn.write),
    beginTransaction: conn.beginTransaction,
    commit: async () => {
      gate.sent = true;
      try {
        await conn.commit();
      } catch (error) {
        throw commitFailure(gate, error);
      }
    },
    rollback: conn.rollback,
    destroy: conn.destroy,
  };
  try {
    for (const statement of sessionSettingsFor(settings.engine)) await conn.query(statement);
    await mysql.limitStatementTime(conn, WRITE_STATEMENT_TIMEOUT_MS);
    await conn.query(`set session innodb_lock_wait_timeout = ${Math.max(1, Math.trunc(WRITE_LOCK_TIMEOUT_MS / 1000))}`);
    await conn.query(`set session lock_wait_timeout = ${Math.max(1, Math.trunc(WRITE_LOCK_TIMEOUT_MS / 1000))}`);
    return await withWriteBudget(gate, () => mysql.closeMysql(conn), work(wrapped));
  } finally {
    mysql.closeMysql(conn);
    untrack();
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
  let untrack = () => {};
  const sqlserver = await import("./sqlserver.ts");
  try {
    const open = await sqlserver.openSqlServer({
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
    conn = open;
    untrack = track(() => sqlserver.closeSqlServer(open));
    const gate: CommitGate = { sent: false };
    const guarded = <R>(send: (sql: string) => Promise<R>) => async (sql: string): Promise<R> => {
      noteCommit(gate, sql);
      try {
        return await send(sql);
      } catch (error) {
        throw commitFailure(gate, error);
      }
    };
    await open.query([...sessionSettingsFor("sqlserver"), `SET LOCK_TIMEOUT ${WRITE_LOCK_TIMEOUT_MS}`].join("; "));
    const wrapped: SqlServerConnection = { query: guarded(open.query), write: guarded(open.write), exec: guarded(open.exec), destroy: open.destroy };
    return await withWriteBudget(gate, () => sqlserver.closeSqlServer(open), work(wrapped));
  } catch (error) {
    const mapped = error instanceof DbError ? "" : sqlServerCode(error);
    if (mapped) fail(mapped);
    throw error;
  } finally {
    if (conn) sqlserver.closeSqlServer(conn);
    untrack();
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
