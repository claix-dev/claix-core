import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { defaultSchemaFor, loadConfig } from "../src/config/index.ts";
import { createContext, createLogger } from "../src/context.ts";
import { readEnv } from "../src/env.ts";
import { closeRollbackStores } from "../src/guard/rollback/store.ts";
import { createApp } from "../src/server.ts";
import { Tracer } from "../src/trace.ts";

export const API_KEY = "test-key-0123456789abcdef";
export const ADMIN_KEY = "test-admin-key-0123456789abcdef";
export const QUICKSTART = path.resolve(import.meta.dirname, "../examples/quickstart/claix");

/** A full app over the given env, with traces in a fresh temp dir and logs discarded. */
export function testApp(vars: Record<string, string | undefined> = {}, configDir = QUICKSTART) {
  const dataDir = mkdtempSync(path.join(tmpdir(), "claix-test-"));
  const env = readEnv({ CLAIX_API_KEY: API_KEY, CLAIX_ADMIN_KEY: ADMIN_KEY, CLAIX_CONFIG_DIR: configDir, CLAIX_DATA_DIR: dataDir, ...vars });
  const config = loadConfig(env.configDir, defaultSchemaFor(env.db));
  const log = createLogger("warn", () => {});
  const ctx = createContext(env, config, new Tracer(dataDir, env.traces, () => {}), log);
  const app = createApp(ctx);
  const call = async (method: string, route: string, body?: unknown, key: string | null = API_KEY, extra: Record<string, string> = {}) => {
    const headers: Record<string, string> = { "content-type": "application/json", ...extra };
    if (key) headers["x-api-key"] = key;
    const res = await app.request(route, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
    await ctx.tracer.flush();
    return { status: res.status, body: await res.json() as Record<string, any> };
  };
  /** Same as `call`, with the operator key: approvals, rollback apply, guard authoring, data map. */
  const callAdmin = (method: string, route: string, body?: unknown, extra: Record<string, string> = {}) => call(method, route, body, ADMIN_KEY, extra);
  /** The operator approves a pending decision over HTTP. */
  const approve = async (decisionId: string) => {
    const res = await callAdmin("POST", `/approvals/${decisionId}/approve`, {});
    if (res.status !== 200) throw new Error(`approve failed: ${res.status} ${JSON.stringify(res.body)}`);
    return res.body;
  };
  const close = async () => {
    await ctx.tracer.close();
    const { closeAllTargets } = await import("../src/db/target.ts");
    await closeAllTargets();
    closeRollbackStores();
    ctx.approvals.close();
  };
  return { app, ctx, call, callAdmin, approve, dataDir, close };
}

/** Closes pooled rollback indexes so Windows can delete temp directories. */
export function closeTestStores() {
  closeRollbackStores();
}
