// POST /retrieve/:agent. Two bodies:
//   { "route": "<fixed route>", "variables": { ... } }   no model in raw mode
//   { "question": "...", "format": "int" }  or  { "questions": [ ... ] }   needs USER_LLM_KEY
import { loadDataMap } from "../datamap/document.ts";
import type { AgentConfig } from "../config/agents.ts";
import type { RouteConfig } from "../config/routes.ts";
import type { CoreContext } from "../context.ts";
import type { Target } from "../db/target.ts";
import { HttpError } from "../http.ts";
import { completeJson, requireLlm } from "../llm.ts";
import { FORMATS, normalizeFormat, type Question, type QuestionTrace, Retriever, type RetrieveDeps } from "./answer.ts";
import type { CatalogTable, PromptEngine } from "./prompts.ts";
import { describeTables, runSelect } from "./run.ts";
import {
  parseTenantConfValue,
  parseTenantVarsValue,
  resolveRuntimeScope,
  type TenantConfInput,
  type TenantVarsInput,
} from "./scope-resolve.ts";
import type { CompiledScope } from "./scope-rewrite.ts";
import { bindIdentity, withBoundIdentity, type IdentityCall } from "../identity-bind.ts";
import { emitOtlpSpan } from "../telemetry/otlp.ts";
import { setRequestTenant } from "../request-scope.ts";
import type { IdentityContext } from "../identity.ts";

export const RETRIEVE_MAX_BODY_BYTES = 262_144;
const MAX_QUESTIONS = 5;
const MAX_QUESTION_CHARS = 400;
const CATALOG_TTL_MS = 5 * 60_000;

export type RetrieveRequest =
  | { kind: "direct"; route: string; variables: Record<string, unknown>; question: Question; explain: boolean }
  | { kind: "questions"; questions: Question[]; explain: boolean };

/** Optional tenant filter from the REST body and/or MCP transport headers (never tool args). */
export type RetrieveTenantInput = {
  conf?: unknown;
  confPresent?: boolean;
  vars?: unknown;
  varsPresent?: boolean;
};

function readQuestion(item: unknown, index: number, reasoned: boolean): Question {
  const n = index + 1;
  const record = typeof item === "string" ? { question: item } : item && typeof item === "object" && !Array.isArray(item) ? item as Record<string, unknown> : null;
  if (!record || typeof record.question !== "string" || !record.question.trim()) {
    throw new HttpError(400, "invalid_question", `Question ${n} must be text or { "question": "...", "format": "..." }.`);
  }
  const question = record.question.trim();
  if (question.length > MAX_QUESTION_CHARS) throw new HttpError(400, "question_too_long", `Question ${n} is longer than ${MAX_QUESTION_CHARS} characters.`);
  const format = normalizeFormat(record.format);
  if (record.format !== undefined && record.format !== null && !format) {
    throw new HttpError(400, "invalid_format", `Question ${n} has an unknown format. Use one of: ${FORMATS.join(", ")}.`);
  }
  if (reasoned && !format) {
    throw new HttpError(400, "missing_format", `This agent answers in reasoned mode, so question ${n} needs "format": one of ${FORMATS.join(", ")}.`);
  }
  return { question, format };
}

export function parseRetrieveRequest(raw: Record<string, unknown>, agent: AgentConfig): RetrieveRequest {
  const explain = raw.explain === true;
  const reasoned = agent.responseMode === "reasoned";
  if (raw.route !== undefined) {
    if (typeof raw.route !== "string" || !raw.route.trim()) throw new HttpError(400, "invalid_route", "\"route\" must be the name of a fixed route.");
    const variables = raw.variables ?? {};
    if (!variables || typeof variables !== "object" || Array.isArray(variables)) throw new HttpError(400, "invalid_variables", "\"variables\" must be an object.");
    const format = normalizeFormat(raw.format);
    const question = typeof raw.question === "string" && raw.question.trim() ? raw.question.trim().slice(0, MAX_QUESTION_CHARS) : `Answer from route ${raw.route.trim()}.`;
    return { kind: "direct", route: raw.route.trim(), variables: variables as Record<string, unknown>, question: { question, format }, explain };
  }
  if (raw.questions !== undefined) {
    if (!Array.isArray(raw.questions) || raw.questions.length === 0) throw new HttpError(400, "invalid_questions", "\"questions\" must be a non-empty array.");
    if (raw.questions.length > MAX_QUESTIONS) throw new HttpError(400, "too_many_questions", `At most ${MAX_QUESTIONS} questions per call.`);
    // A top-level "format" is the default for every question that does not set its own.
    const withDefault = (item: unknown): unknown => {
      if (raw.format === undefined || raw.format === null) return item;
      if (typeof item === "string") return { question: item, format: raw.format };
      if (item && typeof item === "object" && !Array.isArray(item) && (item as Record<string, unknown>).format === undefined) return { ...item as object, format: raw.format };
      return item;
    };
    return { kind: "questions", questions: raw.questions.map((item, index) => readQuestion(withDefault(item), index, reasoned)), explain };
  }
  if (raw.question !== undefined) return { kind: "questions", questions: [readQuestion({ question: raw.question, format: raw.format }, 0, reasoned)], explain };
  throw new HttpError(400, "missing_question", "Send { \"question\": \"...\" }, { \"questions\": [...] } or { \"route\": \"<fixed route>\", \"variables\": {...} }.");
}

function periodStart(period: "day" | "week" | "month", now = new Date()): number {
  const y = now.getUTCFullYear();
  const m = now.getUTCMonth();
  const d = now.getUTCDate();
  if (period === "day") return Date.UTC(y, m, d);
  if (period === "month") return Date.UTC(y, m, 1);
  const weekday = (now.getUTCDay() + 6) % 7;
  return Date.UTC(y, m, d - weekday);
}

function assertCallLimit(ctx: CoreContext, agent: AgentConfig, incoming: number) {
  const { period, limit } = agent.callLimit;
  if (period === "unlimited" || !limit) return;
  const used = ctx.tracer.answeredSince(agent.name, periodStart(period));
  const when = period === "day" ? "today (UTC)" : period === "week" ? "this week (Monday to Sunday, UTC)" : "this month (UTC)";
  if (used >= limit) throw new HttpError(429, "call_limit_reached", `Agent "${agent.name}" reached its limit of ${limit} answered questions ${when}.`);
  if (used + incoming > limit) {
    throw new HttpError(429, "call_limit_reached", `Agent "${agent.name}" may answer ${limit} questions ${when} and has answered ${used}. This call asks ${incoming}.`);
  }
}

const catalogCache = new WeakMap<Target, Map<string, { at: number; columns: Map<string, string> }>>();

/** Route tables for the planner, with types from YAML or else from the live catalog (cached). */
async function routeCatalog(ctx: CoreContext, target: Target, route: RouteConfig): Promise<CatalogTable[]> {
  const cache = catalogCache.get(target) ?? new Map();
  catalogCache.set(target, cache);
  const now = Date.now();
  const missing = route.tables.filter((table) => table.columns.some((column) => !column.type) && !(cache.get(table.name.toLowerCase())?.at! > now - CATALOG_TTL_MS));
  if (missing.length > 0) {
    try {
      const live = await describeTables(target, missing.map((table) => {
        const [schema, name] = table.name.split(".");
        return { schema, name };
      }));
      for (const table of live) {
        cache.set(`${table.schema}.${table.name}`.toLowerCase(), { at: now, columns: new Map(table.columns.map((column) => [column.name.toLowerCase(), column.cast ?? column.type])) });
      }
    } catch (error) {
      ctx.log.warn("retrieve.catalog_failed", { route: route.name, detail: error instanceof Error ? error.message.slice(0, 200) : "unknown" });
    }
  }
  const mapped = new Map((loadDataMap(ctx.config.dir).map?.tables ?? []).map((table) => [table.name.toLowerCase(), table]));
  return route.tables.map((table) => {
    const live = cache.get(table.name.toLowerCase())?.columns;
    const described = mapped.get(table.name.toLowerCase());
    const columnNotes = new Map((described?.columns ?? []).map((column) => [column.name.toLowerCase(), column.description ?? ""]));
    return {
      name: table.name,
      description: table.description || described?.description || "",
      columns: table.columns.map((column) => ({
        name: column.name,
        type: column.type ?? live?.get(column.name.toLowerCase()) ?? "unknown",
        description: column.description || columnNotes.get(column.name.toLowerCase()) || "",
        nullable: column.nullable ?? true,
        ...(column.enumValues.length ? { enum_values: column.enumValues } : {}),
      })),
    };
  });
}

function engineOf(target: Target): PromptEngine {
  return target.settings.engine;
}

function explainOf(trace: QuestionTrace) {
  return { route: trace.route, mode: trace.mode, sql: trace.sql, reasoning: trace.reasoning, rows: trace.rows, error: trace.error };
}

export function findAgent(ctx: CoreContext, name: string): AgentConfig {
  const agent = ctx.config.agents.find((item) => item.name === name);
  if (!agent) {
    const known = ctx.config.agents.map((item) => item.name);
    throw new HttpError(404, "agent_not_found", `No agent "${name}". ${known.length ? `Agents: ${known.join(", ")}.` : "Add one under claix/agents/."}`);
  }
  if (!agent.active) throw new HttpError(409, "agent_paused", `Agent "${name}" is paused (status: paused or enabled: false).`);
  return agent;
}

function tenantFromBody(raw: Record<string, unknown>): RetrieveTenantInput {
  return {
    conf: raw.tenant_conf,
    confPresent: Object.prototype.hasOwnProperty.call(raw, "tenant_conf"),
    vars: raw.tenant_vars,
    varsPresent: Object.prototype.hasOwnProperty.call(raw, "tenant_vars"),
  };
}

function mergeTenant(body: RetrieveTenantInput, headers?: RetrieveTenantInput): { conf: TenantConfInput; vars: TenantVarsInput } {
  const confPresent = Boolean(body.confPresent) || Boolean(headers?.confPresent);
  const varsPresent = Boolean(body.varsPresent) || Boolean(headers?.varsPresent);
  const confRaw = body.confPresent ? body.conf : headers?.confPresent ? headers.conf : undefined;
  const varsRaw = body.varsPresent ? body.vars : headers?.varsPresent ? headers.vars : undefined;
  return {
    conf: parseTenantConfValue(confRaw, confPresent),
    vars: parseTenantVarsValue(varsRaw, varsPresent),
  };
}

function applyRuntimeScope(agent: AgentConfig, scope: CompiledScope | null): AgentConfig {
  return { ...agent, scope };
}

export async function retrieve(
  ctx: CoreContext,
  agent: AgentConfig,
  request: RetrieveRequest,
  tenant: RetrieveTenantInput = {},
  identityCall: IdentityCall = {},
): Promise<Record<string, unknown>> {
  const identity = bindIdentity(ctx, { ...identityCall, body: identityCall.body });
  return withBoundIdentity(ctx, identity, null, () => retrieveBound(ctx, agent, request, tenant, identity));
}

async function retrieveBound(
  ctx: CoreContext,
  agent: AgentConfig,
  request: RetrieveRequest,
  tenant: RetrieveTenantInput,
  identity: IdentityContext,
): Promise<Record<string, unknown>> {
  const started = Date.now();
  if (request.kind === "questions" || agent.responseMode === "reasoned") requireLlm(ctx.env.llm);
  const target = ctx.target;
  if (!target) throw new HttpError(503, "database_not_configured", ctx.env.dbIssues.join(" "));
  const { conf, vars } = mergeTenant(tenant);
  const scope = resolveRuntimeScope(agent, conf, vars);
  if (scope === "tenant_not_allowed") {
    throw new HttpError(
      400,
      "tenant_conf_not_allowed_for_scope_mode",
      "tenant_conf and tenant_vars are only allowed when scope_mode is dynamic.",
    );
  }
  if (scope === "missing_tenant") {
    throw new HttpError(
      400,
      "tenant_conf_required",
      "This agent uses dynamic multi-tenant scope. Send tenant_conf (full document) or tenant_vars (when the agent has a $var template). On MCP use header x-claix-tenant-conf or x-claix-tenant-vars, never a tool argument.",
    );
  }
  if (scope === "missing_var") {
    throw new HttpError(400, "tenant_vars_incomplete", "tenant_vars does not cover every $placeholder in the agent's scope template.");
  }
  if (scope === "invalid") {
    throw new HttpError(
      400,
      "invalid_tenant_conf",
      'tenant_conf/tenant_vars are invalid. tenant_conf uses { "rules": [{ "tables": [...], "any_of": [{ "column": value }] }] }; several keys in the same object are AND.',
    );
  }
  setRequestTenant(identity.tenant ?? (typeof vars === "object" && vars && "tenant_id" in (vars as object) ? String((vars as { tenant_id?: unknown }).tenant_id ?? "") || null : null));
  if (request.kind === "direct") {
    const route = agent.routes.find((item) => item.name === request.route);
    if (route) {
      const names = new Set(route.variables.map((item) => item.name));
      if (names.has("principal_id") && request.variables.principal_id === undefined && identity.principalId) {
        request.variables.principal_id = identity.principalId;
      }
      if (names.has("agent_id") && request.variables.agent_id === undefined && identity.agentId) {
        request.variables.agent_id = identity.agentId;
      }
    }
  }
  const scopedAgent = applyRuntimeScope(agent, scope);
  const deps: RetrieveDeps = {
    engine: engineOf(target),
    defaultSchema: ctx.config.defaultSchema,
    run: (sql) => runSelect(target, sql),
    model: () => {
      const llm = requireLlm(ctx.env.llm);
      return (call) => completeJson(llm, call);
    },
    catalog: (route) => routeCatalog(ctx, target, route),
    liveColumns: async (route) => {
      const live = await describeTables(target, route.tables.map((table) => {
        const [schema, name] = table.name.split(".");
        return { schema, name };
      }));
      const map = new Map<string, string[]>();
      for (const table of live) {
        const names = table.columns.map((column) => column.name);
        map.set(`${table.schema}.${table.name}`.toLowerCase(), names);
        map.set(table.name.toLowerCase(), names);
      }
      return map;
    },
  };
  const incoming = request.kind === "direct" ? 1 : request.questions.length;
  assertCallLimit(ctx, scopedAgent, incoming);
  const retriever = new Retriever(scopedAgent, deps);

  const traces: QuestionTrace[] = [];
  const record = (status: "success" | "error") => ctx.tracer.write({
    kind: "retrieve",
    agent: agent.name,
    principal: identity.principalId,
    agent_id: identity.agentId,
    status,
    questions: incoming,
    answered: traces.filter((trace) => !trace.error).length,
    mode: request.kind === "direct" ? "direct" : "model",
    routes: traces.map((trace) => trace.route),
    latency_ms: Date.now() - started,
  });

  try {
    if (request.kind === "direct") {
      const trace = await retriever.direct(request.route, request.variables, request.question);
      traces.push(trace);
      const traceId = record(trace.error ? "error" : "success");
      emitOtlpSpan({
        name: "claix.retrieve",
        startMs: started,
        endMs: Date.now(),
        ok: !trace.error,
        attributes: {
          "db.system": target.settings.engine,
          "claix.operation": "retrieve",
          "claix.verdict": trace.error ? "error" : "success",
          "claix.principal_id": identity.principalId,
          "claix.agent_id": identity.agentId,
        },
      });
      ctx.log.info("retrieve.answered", { agent: scopedAgent.name, route: trace.route, mode: "direct", ok: !trace.error, ms: Date.now() - started });
      if (trace.error) throw new HttpError(502, "query_failed", trace.error, { trace_id: traceId, ...(request.explain ? { explain: explainOf(trace) } : {}) });
      const value = scopedAgent.responseMode === "raw" ? trace.value as Record<string, unknown> : { value: trace.value };
      const masked = trace.masked_columns;
      return { route: trace.route, ...value, ...(masked.length && scopedAgent.responseMode !== "raw" ? { masked_columns: masked } : {}), trace_id: traceId, ...(request.explain ? { explain: explainOf(trace) } : {}) };
    }
    for (const question of request.questions) traces.push(await retriever.ask(question));
  } catch (error) {
    if (error instanceof HttpError && error.code === "query_failed") throw error;
    record("error");
    throw error;
  }
  const failed = traces.some((trace) => trace.error);
  const traceId = record(failed ? "error" : "success");
  emitOtlpSpan({
    name: "claix.retrieve",
    startMs: started,
    endMs: Date.now(),
    ok: !failed,
    attributes: {
      "db.system": target.settings.engine,
      "claix.operation": "retrieve",
      "claix.verdict": failed ? "error" : "success",
      "claix.principal_id": identity.principalId,
      "claix.agent_id": identity.agentId,
    },
  });
  ctx.log.info("retrieve.answered", { agent: scopedAgent.name, questions: traces.length, failed: traces.filter((trace) => trace.error).length, ms: Date.now() - started });
  const masked = [...new Set(traces.flatMap((trace) => trace.masked_columns))].sort((left, right) => left.localeCompare(right));
  return {
    user_ask: request.questions.map((question) => ({ question: question.question, format: question.format })),
    ia_response: traces.map((trace) => trace.error ? { error: trace.error } : trace.value),
    ...(masked.length ? { masked_columns: masked } : {}),
    trace_id: traceId,
    ...(request.explain ? { explain: traces.map(explainOf) } : {}),
  };
}

export { tenantFromBody };
