import { Hono } from "hono";
import { deleteAuthoring, listAuthoring, showAuthoring, upsertAuthoring } from "./auth/authoring.ts";
import { hasAdminKey, resolveApiKey } from "./auth/keys.ts";
import { currentApiKeyScope, runWithApiKeyScope } from "./auth/scope.ts";
import type { CoreContext } from "./context.ts";
import { loadDataMap } from "./datamap/document.ts";
import { DATA_MAP_MAX_BODY_BYTES, generateDataMap, parseDataMapRequest } from "./datamap/generate.ts";
import { AUTHOR_MAX_BODY_BYTES, authorGuard, parseAuthorRequest } from "./guard/author/handler.ts";
import { CHECK_MAX_BODY_BYTES, checkSql, parseCheckRequest } from "./guard/handler.ts";
import { applyRollback, type ApplyOptions } from "./guard/rollback/apply.ts";
import { showRollback, verifyStoredRollback } from "./guard/rollback/inspect.ts";
import { applyTaskRollback, showTaskRollback, verifyTaskRollback } from "./guard/rollback/task.ts";
import { parseActorId, parseTaskId, parseTaskIdParam, resolveGuardTenant } from "./guard/tenant.ts";
import { bindIdentity, identityFromHttp, withBoundIdentity } from "./identity-bind.ts";
import { approvalView, type ApprovalStatus } from "./guard/approval.ts";
import { handleMcpBody, MCP_MAX_BODY_BYTES } from "./mcp.ts";
import { errorBody, HttpError, readBodyLimited, readJsonObject } from "./http.ts";
import { resolveLlm } from "./llm.ts";
import { findAgent, parseRetrieveRequest, retrieve, RETRIEVE_MAX_BODY_BYTES, tenantFromBody, type RetrieveTenantInput } from "./retrieve/handler.ts";
import { VERSION } from "./version.ts";
import { runWithTraceparent } from "./telemetry/otlp.ts";

function readTenantHeader(name: string, header: (name: string) => string | undefined): RetrieveTenantInput {
  const text = header(name)?.trim();
  if (!text) return {};
  try {
    const value = JSON.parse(text);
    return name === "x-claix-tenant-conf"
      ? { conf: value, confPresent: true }
      : { vars: value, varsPresent: true };
  } catch {
    throw new HttpError(400, "invalid_tenant_conf", `Header ${name} must be valid JSON.`);
  }
}

function tenantFromHeaders(header: (name: string) => string | undefined): RetrieveTenantInput {
  return {
    ...readTenantHeader("x-claix-tenant-conf", header),
    ...readTenantHeader("x-claix-tenant-vars", header),
  };
}

function dataMapStatus(dir: string) {
  const { map, issue } = loadDataMap(dir);
  if (issue) return { found: true, valid: false, issue };
  if (!map) return { found: false };
  return { found: true, valid: true, tables: map.tables.length, relations: map.relations.length, generated_at: map.generated_at ?? null };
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

/** Control-plane routes: authoring, approvals, data map. Runtime keys get 403 admin_key_required. */
function isAdminPath(path: string): boolean {
  return /^\/approvals(\/|$)/.test(path)
    || /^\/guards(\/|$)/.test(path)
    || /^\/routes(\/|$)/.test(path)
    || path === "/data-map";
}

function taskIdFrom(c: { req: { param: (name: string) => string } }): string {
  const parsed = parseTaskIdParam(c.req.param("taskId"));
  if (parsed === "invalid") throw new HttpError(400, "invalid_task_id", "task_id is empty, too long, or contains control characters.");
  return parsed;
}

function taskTenantOf(ctx: CoreContext, header: (name: string) => string | undefined): { tenantScoped: boolean; tenantKey: string | null } {
  const tenantHeaders = tenantFromHeaders(header);
  if (!tenantHeaders.confPresent && !tenantHeaders.varsPresent && ctx.config.tenantTemplate == null && !ctx.env.requireTenant) {
    return { tenantScoped: false, tenantKey: null };
  }
  const tenant = resolveGuardTenant(ctx.config.tenantTemplate, tenantHeaders, { requireTenant: ctx.env.requireTenant });
  if (!tenant.ok) throw new HttpError(403, tenant.code, tenant.reason);
  return { tenantScoped: true, tenantKey: tenant.tenantKey };
}

function approverOf(header: (name: string) => string | undefined): string {
  const raw = header("x-claix-approver")?.trim();
  if (!raw) return "admin";
  return raw.replace(/[\u0000-\u001f\u007f]/g, "").slice(0, 200) || "admin";
}

export function createApp(ctx: CoreContext) {
  const app = new Hono();

  app.use(async (c, next) => runWithTraceparent(c.req.header("traceparent"), () => next()));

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
    const resolved = resolveApiKey(ctx.env.apiKeys, key);
    if (!resolved) throw new HttpError(401, "invalid_api_key", "Invalid API key.");
    return runWithApiKeyScope(resolved, async () => {
      if (isAdminPath(c.req.path)) {
        if (!hasAdminKey(ctx.env.apiKeys)) {
          ctx.tracer.write({ kind: "auth.denied", code: "admin_disabled", path: c.req.path });
          throw new HttpError(403, "admin_disabled", "This endpoint needs an admin API key (CLAIX_ADMIN_API_KEY), which is not set.");
        }
        if (resolved.role !== "admin") {
          ctx.tracer.write({ kind: "auth.denied", code: "admin_key_required", path: c.req.path });
          throw new HttpError(403, "admin_key_required", "This endpoint needs an admin API key. A runtime key cannot author routes or guards, change config, or approve writes.");
        }
      }
      if (c.req.path.startsWith("/rollback/task/")) {
        const rest = c.req.path.slice("/rollback/task/".length).replace(/\/(?:verify|apply)$/, "");
        if (!rest.trim() || rest.length > 200 || /[\u0000-\u001f\u007f]/.test(rest)) {
          throw new HttpError(400, "invalid_task_id", "task_id is empty, too long, or contains control characters.");
        }
      }
      await next();
    });
  });

  app.get("/approvals", (c) => {
    const status = c.req.query("status");
    if (status !== undefined && !["pending", "approved", "rejected", "redeemed"].includes(status)) {
      throw new HttpError(400, "invalid_status", "status must be pending, approved, rejected or redeemed.");
    }
    const items = ctx.approvals.list(status as ApprovalStatus | undefined, 100).map(approvalView);
    return c.json({ approvals: items });
  });

  app.get("/approvals/:id", (c) => {
    const record = ctx.approvals.get(c.req.param("id"));
    if (!record) throw new HttpError(404, "approval_unknown", "No approval with that id.");
    return c.json({ approval: approvalView(record) });
  });

  for (const action of ["approve", "reject"] as const) {
    app.post(`/approvals/:id/${action}`, async (c) => {
      const raw = c.req.header("content-length") === "0" ? {} : await readJsonObject(c, 4_096).catch((error) => {
        if (error instanceof HttpError && error.code === "invalid_json") return {};
        throw error;
      });
      const note = typeof raw.note === "string" && raw.note.trim() ? raw.note.trim() : null;
      const id = c.req.param("id");
      const by = approverOf((name) => c.req.header(name));
      const ok = action === "approve" ? ctx.approvals.approve(id, by, note) : ctx.approvals.reject(id, by, note);
      const record = ctx.approvals.get(id);
      if (!record) throw new HttpError(404, "approval_unknown", "No approval with that id.");
      if (!ok) throw new HttpError(409, "approval_not_pending", `That approval is ${record.status} and can no longer be ${action === "approve" ? "approved" : "rejected"}.`, { status: record.status });
      const auth = currentApiKeyScope();
      ctx.tracer.write({ kind: "approval.decide", action, decision_id: id });
      ctx.log.info(`approval.${action}d`, { decision_id: id, by, api_key_role: auth?.role ?? "admin", api_key_id: auth?.id ?? null });
      return c.json({ ok: true, approval: approvalView(record), api_key_role: auth?.role ?? "admin" });
    });
  }

  app.get("/status", (c) => c.json({
    ok: true,
    version: VERSION,
    database: ctx.target
      ? {
        configured: true,
        engine: ctx.target.settings.engine,
        host: ctx.target.settings.engine === "sqlite" ? null : ctx.target.settings.host,
        database: ctx.target.settings.database,
        ...(ctx.target.settings.engine === "sqlite" ? { path: ctx.target.settings.path } : {}),
      }
      : { configured: false, issues: ctx.env.dbIssues },
    llm: llmStatus(ctx),
    config: {
      dir: ctx.config.dir,
      found: ctx.config.exists,
      routes: ctx.config.routes.map((route) => ({ name: route.name, kind: route.kind, tables: route.tables.map((table) => table.name), variables: route.variables.map((item) => item.name) })),
      agents: ctx.config.agents.map((agent) => ({
        name: agent.name,
        active: agent.active,
        response_mode: agent.responseMode,
        routes: agent.routes.map((route) => route.name),
        scope_mode: agent.scopeMode,
        scoped: agent.scopeMode === "static" ? agent.scope !== null : agent.scopeMode === "dynamic",
      })),
      guards: ctx.config.guards.map((guard) => ({ name: guard.name, operation: guard.operation, enabled: guard.enabled, rules: guard.rules.length, execute_on_allow: guard.executeOnAllow })),
      data_map: dataMapStatus(ctx.config.dir),
    },
    traces: ctx.env.traces,
    guard: { unmatched: ctx.env.guardUnmatched },
    admin: { enabled: hasAdminKey(ctx.env.apiKeys), approvals_persistent: ctx.approvals.persistent },
  }));

  app.post("/check-sql", async (c) => {
    const body = await readJsonObject(c, CHECK_MAX_BODY_BYTES);
    const actor = parseActorId(c.req.header("x-claix-actor-id"));
    if (actor === "invalid") throw new HttpError(400, "invalid_actor_id", "Header x-claix-actor-id is not a valid actor id.");
    const headerTask = parseTaskId(c.req.header("x-claix-task-id"));
    if (headerTask === "invalid") throw new HttpError(400, "invalid_task_id", "Header x-claix-task-id is not a valid task id.");
    const request = parseCheckRequest(body);
    if (request.taskId && headerTask && request.taskId !== headerTask) {
      throw new HttpError(400, "task_id_mismatch", "Body task_id and header x-claix-task-id must match.");
    }
    return c.json(await checkSql(ctx, request, {
      tenant: tenantFromHeaders((name) => c.req.header(name)),
      actorId: actor,
      taskId: request.taskId ?? headerTask,
      identity: identityFromHttp((name) => c.req.header(name), body),
    }));
  });

  app.post("/rollback/task/:taskId{.+}/verify", async (c) => {
    const raw = await c.req.text();
    const payload = raw.trim() ? JSON.parse(raw) as Record<string, unknown> : {};
    const identity = bindIdentity(ctx, identityFromHttp((name) => c.req.header(name), payload), { requirePrincipal: false });
    const result = await withBoundIdentity(ctx, identity, identity.tenant, () => verifyTaskRollback(ctx, taskIdFrom(c), { allowPartial: payload.allow_partial === true, allowLossy: payload.allow_lossy === true, ...taskTenantOf(ctx, (name) => c.req.header(name)) }));
    if (!result.ok) return c.json({ error: result.code, message: result.message, ...("failed_step" in result && result.failed_step ? { failed_step: result.failed_step } : {}) }, result.status as 400);
    const { ok: _ok, ...body } = result;
    return c.json(body);
  });

  app.post("/rollback/task/:taskId{.+}/apply", async (c) => {
    const raw = await c.req.text();
    const body = raw.trim() ? JSON.parse(raw) as Record<string, unknown> : {};
    const identity = bindIdentity(ctx, identityFromHttp((name) => c.req.header(name), body), { requirePrincipal: false });
    const result = await withBoundIdentity(ctx, identity, identity.tenant, () => applyTaskRollback(ctx, taskIdFrom(c), { allowPartial: body.allow_partial === true, allowLossy: body.allow_lossy === true, ...taskTenantOf(ctx, (name) => c.req.header(name)) }));
    if (!result.ok) return c.json({ error: result.code, message: result.message, ...("failed_step" in result && result.failed_step ? { failed_step: result.failed_step } : {}) }, result.status as 400);
    const { ok: _ok, ...okBody } = result;
    return c.json(okBody);
  });

  app.get("/rollback/task/:taskId{.+}", async (c) => {
    const result = await showTaskRollback(ctx, taskIdFrom(c), { sql: c.req.query("sql") === "1", ...taskTenantOf(ctx, (name) => c.req.header(name)) });
    if (!result.ok) return c.json({ error: result.code, message: result.message, ...("failed_step" in result && result.failed_step ? { failed_step: result.failed_step } : {}) }, result.status as 400);
    const { ok: _ok, ...body } = result;
    return c.json(body);
  });

  app.get("/rollback/:id", async (c) => {
    const result = await showRollback(ctx, c.req.param("id"));
    if (!result.ok) return c.json({ error: result.code, message: result.message }, result.status as 400);
    const { ok: _ok, ...body } = result;
    return c.json(body);
  });

  app.post("/rollback/:id/verify", async (c) => {
    const raw = await c.req.text();
    const payload = raw.trim() ? JSON.parse(raw) as Record<string, unknown> : {};
    const identity = bindIdentity(ctx, identityFromHttp((name) => c.req.header(name), payload), { requirePrincipal: false });
    const result = await withBoundIdentity(ctx, identity, identity.tenant, () => verifyStoredRollback(ctx, c.req.param("id"), { allowLossy: payload.allow_lossy === true }));
    if (!result.ok) return c.json({ error: result.code, message: result.message, ...("drifted" in result && result.drifted ? { drifted: result.drifted } : {}), ...("failed_step" in result && result.failed_step ? { failed_step: result.failed_step } : {}) }, result.status as 400);
    const { ok: _ok, ...body } = result;
    return c.json(body);
  });

  app.post("/rollback/:id/apply", async (c) => {
    // The operator may narrow the apply to one tenant or actor by sending the same
    // headers the agent used on /check-sql; a record of another tenant or actor is refused.
    const options: ApplyOptions = {};
    const tenantHeaders = tenantFromHeaders((name) => c.req.header(name));
    if (tenantHeaders.confPresent || tenantHeaders.varsPresent) {
      const tenant = resolveGuardTenant(ctx.config.tenantTemplate, tenantHeaders, { requireTenant: ctx.env.requireTenant });
      if (!tenant.ok) throw new HttpError(400, tenant.code, tenant.reason);
      options.tenant = tenant.tenantKey;
    }
    const actor = parseActorId(c.req.header("x-claix-actor-id"));
    if (actor === "invalid") throw new HttpError(400, "invalid_actor_id", "Header x-claix-actor-id is not a valid actor id.");
    if (actor !== null) options.actor = actor;
    const rawApply = await c.req.text();
    const applyBody = rawApply.trim() ? JSON.parse(rawApply) as Record<string, unknown> : {};
    if (applyBody.allow_lossy === true) options.allowLossy = true;
    const identity = bindIdentity(ctx, identityFromHttp((name) => c.req.header(name), applyBody), { requirePrincipal: false });
    const result = await withBoundIdentity(ctx, identity, identity.tenant, () => applyRollback(ctx, c.req.param("id"), options));
    if (!result.ok) {
      return c.json({
        error: result.code,
        message: result.message,
        ...(result.drifted ? { drifted: result.drifted } : {}),
        ...(result.failed_invariants ? { failed_invariants: result.failed_invariants } : {}),
        ...("failed_step" in result && result.failed_step ? { failed_step: result.failed_step } : {}),
      }, result.status as 400);
    }
    return c.json(result);
  });

  app.post("/retrieve/:agent", async (c) => {
    const agent = findAgent(ctx, c.req.param("agent"));
    const body = await readJsonObject(c, RETRIEVE_MAX_BODY_BYTES);
    const headers = tenantFromHeaders((name) => c.req.header(name));
    const fromBody = tenantFromBody(body);
    const tenant: RetrieveTenantInput = {
      conf: fromBody.confPresent ? fromBody.conf : headers.conf,
      confPresent: Boolean(fromBody.confPresent || headers.confPresent),
      vars: fromBody.varsPresent ? fromBody.vars : headers.vars,
      varsPresent: Boolean(fromBody.varsPresent || headers.varsPresent),
    };
    return c.json(await retrieve(ctx, agent, parseRetrieveRequest(body, agent), tenant, identityFromHttp((name) => c.req.header(name), body)));
  });

  app.post("/guards/author", async (c) => {
    const body = await readJsonObject(c, AUTHOR_MAX_BODY_BYTES);
    return c.json(await authorGuard(ctx, parseAuthorRequest(body)));
  });

  app.get("/routes", (c) => c.json(listAuthoring(ctx, "routes")));
  app.get("/guards", (c) => c.json(listAuthoring(ctx, "guards")));
  app.get("/routes/:name", (c) => c.json(showAuthoring(ctx, "routes", c.req.param("name"))));
  app.get("/guards/:name", (c) => c.json(showAuthoring(ctx, "guards", c.req.param("name"))));
  for (const method of ["POST", "PUT"] as const) {
    app.on(method, "/routes/:name", async (c) => c.json(await upsertAuthoring(ctx, "routes", c.req.param("name"), await readJsonObject(c, 1_048_576))));
    app.on(method, "/guards/:name", async (c) => c.json(await upsertAuthoring(ctx, "guards", c.req.param("name"), await readJsonObject(c, 1_048_576))));
  }
  app.delete("/routes/:name", async (c) => c.json(await deleteAuthoring(ctx, "routes", c.req.param("name"))));
  app.delete("/guards/:name", async (c) => c.json(await deleteAuthoring(ctx, "guards", c.req.param("name"))));

  app.post("/data-map", async (c) => {
    const body = await readJsonObject(c, DATA_MAP_MAX_BODY_BYTES);
    return c.json(await generateDataMap(ctx, parseDataMapRequest(body, ctx.config.defaultSchema)));
  });

  app.post("/mcp", async (c) => {
    const buffer = await readBodyLimited(c, MCP_MAX_BODY_BYTES);
    let body: unknown;
    try {
      body = JSON.parse(new TextDecoder().decode(buffer));
    } catch {
      return c.json({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error." } }, 400);
    }
    let tenantHeaders: RetrieveTenantInput = {};
    try {
      tenantHeaders = tenantFromHeaders((name) => c.req.header(name));
    } catch (error) {
      if (error instanceof HttpError) {
        return c.json({ jsonrpc: "2.0", id: null, error: { code: -32602, message: error.message } }, 400);
      }
      throw error;
    }
    const actor = parseActorId(c.req.header("x-claix-actor-id"));
    if (actor === "invalid") {
      return c.json({ jsonrpc: "2.0", id: null, error: { code: -32602, message: "Header x-claix-actor-id is not a valid actor id." } }, 400);
    }
    const task = parseTaskId(c.req.header("x-claix-task-id"));
    if (task === "invalid") {
      return c.json({ jsonrpc: "2.0", id: null, error: { code: -32602, message: "Header x-claix-task-id is not a valid task id." } }, 400);
    }
    const response = await handleMcpBody(ctx, body, tenantHeaders, {
      actorId: actor,
      taskId: task,
      identity: identityFromHttp((name) => c.req.header(name)),
      role: currentApiKeyScope()?.role ?? "runtime",
    });
    return response ? c.json(response) : c.body(null, 202);
  });
  app.on(["GET", "DELETE"], "/mcp", (c) => c.json({ error: "method_not_allowed", message: "This MCP endpoint is stateless: send JSON-RPC with POST." }, 405, { allow: "POST" }));

  return app;
}
