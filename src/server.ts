import { createHash, timingSafeEqual } from "node:crypto";
import { Hono } from "hono";
import type { CoreContext } from "./context.ts";
import { CHECK_MAX_BODY_BYTES, checkSql, parseCheckRequest } from "./guard/handler.ts";
import { errorBody, HttpError, readJsonObject } from "./http.ts";
import { resolveLlm } from "./llm.ts";
import { findAgent, parseRetrieveRequest, retrieve, RETRIEVE_MAX_BODY_BYTES } from "./retrieve/handler.ts";
import { VERSION } from "./version.ts";

function digest(value: string) {
  return createHash("sha256").update(value).digest();
}

export function apiKeyOf(header: (name: string) => string | undefined): string | null {
  const dedicated = header("x-api-key")?.trim();
  if (dedicated) return dedicated;
  const auth = header("authorization") ?? "";
  if (auth.toLowerCase().startsWith("bearer ")) {
    const token = auth.slice(7).trim();
    if (token) return token;
  }
  return null;
}

/** What /status reports about the model: never the key. */
export function llmStatus(ctx: CoreContext) {
  const state = resolveLlm(ctx.env.llm);
  if (state.ok) return { configured: true, provider: state.llm.custom ? "openai-compatible" : state.llm.provider, model: state.llm.model, host: new URL(state.llm.baseUrl).host };
  return { configured: false, code: state.code, message: state.message };
}

export function createApp(ctx: CoreContext) {
  const expected = digest(ctx.env.apiKey);
  const app = new Hono();

  app.onError((error, c) => {
    if (error instanceof HttpError) return c.json(errorBody(error), error.status as 400);
    ctx.log.warn("http.internal_error", { path: c.req.path, detail: error instanceof Error ? error.message.slice(0, 300) : "unknown" });
    return c.json({ error: "internal_error", message: "Unexpected server error." }, 500);
  });

  app.notFound((c) => c.json({ error: "not_found", message: `No route for ${c.req.method} ${c.req.path}.` }, 404));

  app.get("/health", (c) => c.json({ ok: true, version: VERSION }));

  app.use("*", async (c, next) => {
    const key = apiKeyOf((name) => c.req.header(name));
    if (!key) throw new HttpError(401, "missing_api_key", "Send CLAIX_API_KEY in the x-api-key header or as a Bearer token in Authorization.");
    if (!timingSafeEqual(digest(key), expected)) throw new HttpError(401, "invalid_api_key", "Invalid API key.");
    await next();
  });

  app.get("/status", (c) => c.json({
    ok: true,
    version: VERSION,
    database: ctx.target
      ? { configured: true, engine: ctx.target.settings.engine, host: ctx.target.settings.host, database: ctx.target.settings.database }
      : { configured: false, issues: ctx.env.dbIssues },
    llm: llmStatus(ctx),
    config: {
      dir: ctx.config.dir,
      found: ctx.config.exists,
      routes: ctx.config.routes.map((route) => ({ name: route.name, kind: route.kind, tables: route.tables.map((table) => table.name), variables: route.variables.map((item) => item.name) })),
      agents: ctx.config.agents.map((agent) => ({ name: agent.name, active: agent.active, response_mode: agent.responseMode, routes: agent.routes.map((route) => route.name), scoped: agent.scope !== null })),
      guards: ctx.config.guards.map((guard) => ({ name: guard.name, operation: guard.operation, enabled: guard.enabled, rules: guard.rules.length })),
    },
    traces: ctx.env.traces,
  }));

  app.post("/check-sql", async (c) => {
    const body = await readJsonObject(c, CHECK_MAX_BODY_BYTES);
    return c.json(await checkSql(ctx, parseCheckRequest(body)));
  });

  app.post("/retrieve/:agent", async (c) => {
    const agent = findAgent(ctx, c.req.param("agent"));
    const body = await readJsonObject(c, RETRIEVE_MAX_BODY_BYTES);
    return c.json(await retrieve(ctx, agent, parseRetrieveRequest(body, agent)));
  });

  return app;
}
