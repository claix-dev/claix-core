import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { EnvError, readEnv, sqlServerSslFromUrl } from "../src/env.ts";

const KEY = "k".repeat(24);
const DB = { CLAIX_DB_ENGINE: "postgres", CLAIX_DB_HOST: "db", CLAIX_DB_NAME: "app", CLAIX_DB_USER: "claix_agent", CLAIX_DB_PASSWORD: "pw" };

function issues(source: Record<string, string>): string[] {
  try {
    readEnv(source, "/srv");
    return [];
  } catch (error) {
    assert.ok(error instanceof EnvError);
    return error.issues;
  }
}

test("only CLAIX_API_KEY is required", () => {
  const env = readEnv({ CLAIX_API_KEY: KEY }, "/srv");
  assert.equal(env.port, 8787);
  assert.equal(env.bind, "127.0.0.1");
  assert.equal(env.db, null);
  assert.match(env.dbIssues[0], /No database is configured/);
  assert.equal(env.llm.key, null);
  assert.equal(env.configDir, path.resolve("/srv", "claix"));
});

test("missing or short API key stops boot", () => {
  assert.match(issues({})[0], /CLAIX_API_KEY is not set/);
  assert.match(issues({ CLAIX_API_KEY: "short" })[0], /at least 16/);
});

test("complete database settings", () => {
  const env = readEnv({ CLAIX_API_KEY: KEY, ...DB, CLAIX_DB_SSL: "disable" });
  assert.deepEqual(env.db, { engine: "postgres", host: "db", port: 5432, database: "app", user: "claix_agent", password: "pw", ssl: "disable", ca: null, schema: "public" });
  const maria = readEnv({ CLAIX_API_KEY: KEY, ...DB, CLAIX_DB_ENGINE: "mariadb" }).db;
  assert.equal(maria?.engine, "mariadb");
  if (maria?.engine === "mariadb") assert.equal(maria.port, 3306);
});

test("partial database settings explain what is missing without stopping boot", () => {
  const env = readEnv({ CLAIX_API_KEY: KEY, CLAIX_DB_HOST: "db" });
  assert.equal(env.db, null);
  assert.ok(env.dbIssues.some((item) => item.includes("CLAIX_DB_ENGINE")));
  assert.ok(env.dbIssues.some((item) => item.includes("CLAIX_DB_PASSWORD")));
});

test("ssl defaults to require and disable is only for local hosts", () => {
  const required = readEnv({ CLAIX_API_KEY: KEY, ...DB }).db;
  assert.equal(required?.engine, "postgres");
  if (required?.engine === "postgres") assert.equal(required.ssl, "require");
  const sqlserver = readEnv({
    CLAIX_API_KEY: KEY,
    CLAIX_DB_ENGINE: "sqlserver",
    CLAIX_DB_HOST: "sql.internal",
    CLAIX_DB_NAME: "app",
    CLAIX_DB_USER: "claix_agent",
    CLAIX_DB_PASSWORD: "pw",
  }).db;
  assert.equal(sqlserver?.engine, "sqlserver");
  if (sqlserver?.engine === "sqlserver") assert.equal(sqlserver.ssl, "verify-full");
  assert.equal(sqlServerSslFromUrl(new URL("sqlserver://claix_agent:pw@127.0.0.1:1433/shop")), null);
  assert.equal(sqlServerSslFromUrl(new URL("sqlserver://claix_agent:pw@127.0.0.1:1433/shop?trustServerCertificate=true")), "require");
  assert.equal(sqlServerSslFromUrl(new URL("sqlserver://claix_agent:pw@127.0.0.1:1433/shop?sslmode=no-verify")), "require");
  assert.equal(sqlServerSslFromUrl(new URL("sqlserver://claix_agent:pw@sql.internal:1433/app?TrustServerCertificate=false")), "verify-full");
  const remote = readEnv({ CLAIX_API_KEY: KEY, ...DB, CLAIX_DB_HOST: "db.example.com", CLAIX_DB_SSL: "disable" });
  assert.equal(remote.db, null);
  assert.match(remote.dbIssues[0], /only allowed for localhost/);
  const local = readEnv({ CLAIX_API_KEY: KEY, ...DB, CLAIX_DB_HOST: "127.0.0.1", CLAIX_DB_SSL: "disable" }).db;
  assert.equal(local?.engine, "postgres");
  if (local?.engine === "postgres") assert.equal(local.ssl, "disable");
});

test("_FILE variants are read and win", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-env-"));
  writeFileSync(path.join(dir, "key"), `${KEY}-from-file\n`);
  const env = readEnv({ CLAIX_API_KEY: "ignored-ignored-ignored", CLAIX_API_KEY_FILE: path.join(dir, "key") });
  assert.equal(env.apiKey, `${KEY}-from-file`);
  assert.match(issues({ CLAIX_API_KEY_FILE: path.join(dir, "nope") }).join(" "), /cannot be read/);
});

test("flags and ports are validated", () => {
  assert.match(issues({ CLAIX_API_KEY: KEY, CLAIX_TRACES: "maybe" })[0], /true or false/);
  assert.match(issues({ CLAIX_API_KEY: KEY, CLAIX_PORT: "99999" })[0], /TCP port/);
  assert.match(issues({ CLAIX_API_KEY: KEY, USER_LLM_BASE_URL: "localhost:11434" })[0], /http/);
});
