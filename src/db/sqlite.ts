// SQLite for Claix Retrieve. The database is a file on this machine, opened
// read-only. Writes, ATTACH and load_extension never run: the engine is
// read-only and query() only prepares a SELECT or WITH.

import { type ChildProcess, spawn } from "node:child_process";
import { closeSync, openSync, readSync } from "node:fs";
import { loadNodeSqlite } from "../sqlite-load.ts";
import { sqliteParam } from "./params.ts";

type DatabaseSync = import("node:sqlite").DatabaseSync;
function DatabaseSync(path: string, options?: ConstructorParameters<typeof import("node:sqlite").DatabaseSync>[1]) {
  const { DatabaseSync: Ctor } = loadNodeSqlite();
  return new Ctor(path, options);
}

const SQLITE_HEADER = "SQLite format 3";

export type SqliteConnection = {
  /** `params` bind as `?`. Mode defaults to select; pass "internal" for PRAGMA used by catalog/rollback. */
  query: (
    sql: string,
    paramsOrMode?: unknown[] | "select" | "internal",
    mode?: "select" | "internal",
  ) => [Record<string, unknown>[]];
  destroy: () => void;
};

function sqliteBind(value: unknown, at: number): string | number | bigint | Uint8Array | null {
  try {
    return sqliteParam(value, at);
  } catch (error) {
    throw withCode(error, "SQLITE_BIND");
  }
}

function withCode(error: unknown, code: string): Error {
  const err = error instanceof Error ? error : new Error(code);
  if (typeof (err as { code?: unknown }).code !== "string") {
    Object.defineProperty(err, "code", { value: code, configurable: true });
  }
  return err;
}

export function isSqliteFile(filePath: string): boolean {
  let fd: number | null = null;
  try {
    fd = openSync(filePath, "r");
    const header = Buffer.alloc(16);
    const n = readSync(fd, header, 0, 16, 0);
    return n === 16 && header.subarray(0, 15).toString("utf8") === SQLITE_HEADER && header[15] === 0;
  } catch {
    return false;
  } finally {
    if (fd !== null) closeSync(fd);
  }
}

function assertReadable(sql: string, mode: "select" | "internal") {
  const text = sql.trim().replace(/^\(+/, "").trim();
  const explainPlan = /^explain\s+query\s+plan\s+(select|with)\b/i.test(text) && !/\banalyze\b/i.test(text);
  const head = /^(select|with|pragma)\b/i.exec(text)?.[1]?.toLowerCase() ?? "";
  const catalogPragma = /^pragma\s+(?:table_xinfo|index_list|index_info|index_xinfo|foreign_key_list|table_list)\b/i.test(text);
  if (mode === "select" && head !== "select" && head !== "with" && !explainPlan && !catalogPragma) throw withCode(new Error("write"), "SQLITE_WRITE");
  if (mode === "internal" && head !== "select" && head !== "with" && head !== "pragma" && !explainPlan) throw withCode(new Error("write"), "SQLITE_WRITE");
  if (/\b(attach|detach|load_extension|vacuum|reindex)\b/i.test(text)) throw withCode(new Error("attach"), "SQLITE_WRITE");
}

export function openSqliteFile(filePath: string): SqliteConnection {
  if (!isSqliteFile(filePath)) throw withCode(new Error("header"), "NOT_SQLITE");
  let db: DatabaseSync | null = null;
  try {
    db = DatabaseSync(filePath, { readOnly: true, timeout: 2_000 });
    db.exec("PRAGMA query_only = ON");
    try {
      db.exec("CREATE TABLE claix_write_probe(id integer)");
      throw withCode(new Error("writable"), "SQLITE_WRITABLE");
    } catch (error) {
      if ((error as { code?: unknown }).code === "SQLITE_WRITABLE") throw error;
    }
  } catch (error) {
    try {
      db?.close();
    } catch {
      // The file may already be closed.
    }
    throw error;
  }
  const database = db;
  let closed = false;
  return {
    query(sql: string, paramsOrMode: unknown[] | "select" | "internal" = [], mode: "select" | "internal" = "select") {
      const params = Array.isArray(paramsOrMode) ? paramsOrMode : [];
      const useMode = paramsOrMode === "select" || paramsOrMode === "internal" ? paramsOrMode : mode;
      const text = sql.trim().replace(/;+\s*$/u, "");
      assertReadable(text, useMode);
      try {
        const rows = database.prepare(text).all(...params.map(sqliteBind)) as Record<string, unknown>[];
        return [rows];
      } catch (error) {
        const code = (error as { code?: unknown }).code;
        if (code === "SQLITE_WRITE" || code === "NOT_SQLITE" || code === "SQLITE_WRITABLE" || code === "SQLITE_BIND") throw error;
        throw withCode(error, "SQLITE_ERROR");
      }
    },
    destroy() {
      if (closed) return;
      closed = true;
      try {
        database.close();
      } catch {
        // The peer may already have closed it.
      }
    },
  };
}

export type SqliteWriteConnection = {
  exec: (sql: string) => void;
  run: (sql: string, params?: unknown[]) => { changes: number };
  /** SELECT/WITH (or "internal" PRAGMA) on the write handle, for the in-transaction recheck. */
  query: SqliteConnection["query"];
  destroy: () => void;
};

/** Writable SQLite handle used only by execute_on_allow and rollback apply. */
export function openSqliteWriteFile(filePath: string): SqliteWriteConnection {
  if (!isSqliteFile(filePath)) throw withCode(new Error("header"), "NOT_SQLITE");
  const db = DatabaseSync(filePath, { timeout: 2_000 });
  db.exec("PRAGMA busy_timeout = 2000");
  let closed = false;
  return {
    exec(sql: string) {
      db.exec(sql);
    },
    query(sql: string, paramsOrMode: unknown[] | "select" | "internal" = [], mode: "select" | "internal" = "select") {
      const params = Array.isArray(paramsOrMode) ? paramsOrMode : [];
      const useMode = paramsOrMode === "select" || paramsOrMode === "internal" ? paramsOrMode : mode;
      const text = sql.trim().replace(/;+\s*$/u, "");
      assertReadable(text, useMode);
      if (useMode === "internal" && /^pragma\b/i.test(text) && !/^pragma\s+(table_info|foreign_key_list|index_list|index_info|index_xinfo|table_xinfo|busy_timeout|foreign_key_check)\b/i.test(text)) {
        throw withCode(new Error("write"), "SQLITE_WRITE");
      }
      try {
        return [db.prepare(text).all(...params.map(sqliteBind)) as Record<string, unknown>[]];
      } catch (error) {
        const code = (error as { code?: unknown }).code;
        if (code === "SQLITE_WRITE" || code === "SQLITE_BIND") throw error;
        throw withCode(error, "SQLITE_ERROR");
      }
    },
    run(sql: string, params: unknown[] = []) {
      const text = sql.trim().replace(/;+\s*$/u, "");
      const result = db.prepare(text).run(...params.map(sqliteBind)) as { changes?: number | bigint };
      return { changes: Number(result.changes ?? 0) };
    },
    destroy() {
      if (closed) return;
      closed = true;
      try {
        db.close();
      } catch {
        // The peer may already have closed it.
      }
    },
  };
}

export function closeSqlite(conn: SqliteConnection | null) {
  conn?.destroy();
}

export function closeSqliteWrite(conn: SqliteWriteConnection | null) {
  conn?.destroy();
}

/** Read-only SQLite session whose statements run off the main thread and can be abandoned. */
export type SqliteAsyncConnection = {
  query: (
    sql: string,
    paramsOrMode?: unknown[] | "select" | "internal",
    mode?: "select" | "internal",
  ) => Promise<[Record<string, unknown>[]]>;
  destroy: () => void;
  /** Kills the reader and waits until it has exited, so the file is no longer open. */
  close: () => Promise<void>;
};

// node:sqlite is synchronous and has no interrupt, and a worker thread cannot be
// terminated while SQLite is inside a statement. The Guard preflight therefore
// runs in a child process; a statement over its budget kills the process, so the
// server keeps answering. Plain JS so it runs the same under tsx and in the CLI.
const SQLITE_READER = `
const emit = process.emitWarning.bind(process);
process.emitWarning = (warning, ...args) => {
  if (/sqlite/i.test(String(warning && warning.message || warning)) || args.some((a) => /Experimental/i.test(String(a && a.type || a)))) return;
  return emit(warning, ...args);
};
process.on("disconnect", () => process.exit(0));
let db;
const start = ({ path, busyMs }) => {
  try {
    const { DatabaseSync } = require("node:sqlite");
    db = new DatabaseSync(path, { readOnly: true, timeout: busyMs });
    db.exec("PRAGMA query_only = ON");
    let writable = false;
    try { db.exec("CREATE TABLE claix_write_probe(id integer)"); writable = true; } catch {}
    if (writable) throw Object.assign(new Error("writable"), { code: "SQLITE_WRITABLE" });
    process.send({ ready: true });
  } catch (error) {
    process.send({ ready: false, error: { message: String(error && error.message), code: error && error.code } });
  }
};
process.on("message", (message) => {
  if (message.open) return start(message.open);
  const { id, sql, params } = message;
  try {
    process.send({ id, rows: db.prepare(sql).all(...params) });
  } catch (error) {
    process.send({ id, error: { message: String(error && error.message), code: error && error.code, errcode: error && error.errcode, errstr: error && error.errstr } });
  }
});
`;

function workerError(raw: { message?: unknown; code?: unknown; errcode?: unknown; errstr?: unknown } | undefined): Error {
  const error = new Error(String(raw?.message ?? "sqlite"));
  if (raw?.errcode !== undefined) Object.assign(error, { errcode: raw.errcode, errstr: raw.errstr });
  return withCode(error, typeof raw?.code === "string" ? raw.code : "SQLITE_ERROR");
}

/** Process startup is not statement time: the reader gets this long to open the file. */
const READER_START_MS = 10_000;

/** Opens the file read-only in a child process. Each statement is bounded by `statementMs`. */
export async function openSqliteReader(filePath: string, options: { statementMs: number; busyMs: number }): Promise<SqliteAsyncConnection> {
  if (!isSqliteFile(filePath)) throw withCode(new Error("header"), "NOT_SQLITE");
  const child: ChildProcess = spawn(process.execPath, ["--disable-warning=ExperimentalWarning", "-e", SQLITE_READER], {
    stdio: ["ignore", "ignore", "ignore", "ipc"],
    serialization: "advanced",
    windowsHide: true,
    // No inherited environment: no NODE_OPTIONS loaders, and no secrets in the reader.
    env: process.platform === "win32" ? { SystemRoot: process.env.SystemRoot ?? "C:\\Windows" } : {},
  });
  let dead: Error | null = null;
  let seq = 0;
  const waiting = new Map<number, { resolve: (rows: Record<string, unknown>[]) => void; reject: (error: Error) => void }>();
  const kill = (error: Error) => {
    if (dead) return;
    dead = error;
    for (const pending of waiting.values()) pending.reject(error);
    waiting.clear();
    try {
      child.kill("SIGKILL");
    } catch {
      // Already gone.
    }
  };
  child.on("error", (error) => kill(withCode(error, "SQLITE_ERROR")));
  child.on("exit", () => kill(withCode(new Error("closed"), "SQLITE_ERROR")));
  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => {
      kill(withCode(new Error("budget"), "BUDGET"));
      reject(dead);
    }, READER_START_MS);
    child.once("message", (message: { ready?: boolean; error?: Record<string, unknown> }) => {
      clearTimeout(timer);
      if (message.ready) resolve();
      else {
        const error = workerError(message.error);
        kill(error);
        reject(error);
      }
    });
    child.once("exit", () => {
      clearTimeout(timer);
      reject(dead ?? withCode(new Error("closed"), "SQLITE_ERROR"));
    });
    child.send({ open: { path: filePath, busyMs: options.busyMs } });
  });
  child.on("message", (message: { id?: number; rows?: Record<string, unknown>[]; error?: Record<string, unknown> }) => {
    if (typeof message.id !== "number") return;
    const pending = waiting.get(message.id);
    if (!pending) return;
    waiting.delete(message.id);
    if (message.error) pending.reject(workerError(message.error));
    else pending.resolve(message.rows ?? []);
  });
  return {
    async query(sql, paramsOrMode = [], mode = "select") {
      if (dead) throw dead;
      const params = Array.isArray(paramsOrMode) ? paramsOrMode : [];
      const useMode = paramsOrMode === "select" || paramsOrMode === "internal" ? paramsOrMode : mode;
      const text = sql.trim().replace(/;+\s*$/u, "");
      assertReadable(text, useMode);
      const bound = params.map(sqliteBind);
      const id = ++seq;
      const rows = await new Promise<Record<string, unknown>[]>((resolve, reject) => {
        const timer = setTimeout(() => kill(withCode(new Error("budget"), "BUDGET")), options.statementMs);
        waiting.set(id, {
          resolve: (value) => {
            clearTimeout(timer);
            resolve(value);
          },
          reject: (error) => {
            clearTimeout(timer);
            reject(error);
          },
        });
        child.send({ id, sql: text, params: bound });
      });
      return [rows];
    },
    destroy() {
      kill(withCode(new Error("closed"), "SQLITE_ERROR"));
    },
    close() {
      kill(withCode(new Error("closed"), "SQLITE_ERROR"));
      if (child.exitCode !== null || child.signalCode !== null) return Promise.resolve();
      return new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, 2_000);
        child.once("exit", () => {
          clearTimeout(timer);
          resolve();
        });
      });
    },
  };
}
