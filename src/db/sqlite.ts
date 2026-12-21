// SQLite for Claix Retrieve. The database is a file on this machine, opened
// read-only. Writes, ATTACH and load_extension never run: the engine is
// read-only and query() only prepares a SELECT or WITH.

import { closeSync, openSync, readSync } from "node:fs";
import { loadNodeSqlite } from "../sqlite-load.ts";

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

function sqliteBind(value: unknown): string | number | bigint | Uint8Array | null {
  if (value === null || value === undefined) return null;
  if (typeof value === "string" || typeof value === "number" || typeof value === "bigint") return value;
  if (typeof value === "boolean") return value ? 1 : 0;
  if (value instanceof Uint8Array) return value;
  if (Buffer.isBuffer(value)) return value;
  throw withCode(new Error("bind"), "SQLITE_BIND");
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
  const head = /^(select|with|pragma)\b/i.exec(text)?.[1]?.toLowerCase() ?? "";
  if (mode === "select" && head !== "select" && head !== "with") throw withCode(new Error("write"), "SQLITE_WRITE");
  if (mode === "internal" && head !== "select" && head !== "with" && head !== "pragma") throw withCode(new Error("write"), "SQLITE_WRITE");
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
