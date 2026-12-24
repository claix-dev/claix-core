// One question through Retrieve: fixed routes first (the model only fills variables),
// then open routes (the model writes a SELECT that sql-guard must accept). Same flow,
// attempt count and feedback loop in the hosted product. The model and the database are injected.
import type { AgentConfig } from "../config/agents.ts";
import type { RouteConfig } from "../config/routes.ts";
import { HttpError } from "../http.ts";
import { type Completion, extractJsonText, LlmError } from "../llm.ts";
import { bindFixedSql } from "./fixed-sql.ts";
import { type CatalogTable, fixedMatcherSystem, plannerSystem, type PromptEngine, reasonerSystem } from "./prompts.ts";
import { MAX_ROWS, type QueryResult, RetrieveDbError } from "./run.ts";
import { applyMaskProjection, applyRowScope, listBaseTables, type ScopeEngine } from "./scope-rewrite.ts";
import type { MaskPreset } from "./mask.ts";
import { validateMysqlRetrieveSql } from "./sql-guard-mysql.ts";
import { validateSqlServerRetrieveSql } from "./sql-guard-sqlserver.ts";
import { validateSqliteRetrieveSql } from "./sql-guard-sqlite.ts";
import { validateRetrieveSql } from "./sql-guard.ts";

export const MAX_ATTEMPTS = 3;
export const REASON_ROWS_CHARS = 16_000;

export const FORMATS = ["string", "int", "boolean", "timestamp", "timestamptz", "date", "json", "array:string", "array:int"] as const;
export type AnswerFormat = (typeof FORMATS)[number];

export function normalizeFormat(value: unknown): AnswerFormat | null {
  if (typeof value !== "string") return null;
  const token = value.trim().toLowerCase().replace(/\s+/g, "");
  if (token === "timestampz") return "timestamptz";
  return (FORMATS as readonly string[]).includes(token) ? token as AnswerFormat : null;
}

export type Question = { question: string; format: AnswerFormat | null };

export type Model = (call: Completion) => Promise<string>;

export type RetrieveDeps = {
  engine: PromptEngine;
  /** Where a bare table name resolves: public on Postgres, CLAIX_DB_NAME on MySQL. */
  defaultSchema: string;
  run: (sql: string) => Promise<QueryResult>;
  /** Returns the model, or throws 400 user_llm_key_required. Called only when a step needs it. */
  model: () => Model;
  /** Route tables with column types filled in from the live catalog when the YAML omits them. */
  catalog: (route: RouteConfig) => Promise<CatalogTable[]>;
  /** Live catalog column names, keyed by lowercase schema.table. Used so quoted camelCase survives rewrite. */
  liveColumns?: (route: RouteConfig) => Promise<Map<string, string[]>>;
};

export type QuestionTrace = {
  route: string | null;
  mode: "fixed" | "open" | null;
  sql: string | null;
  reasoning: string | null;
  rows: number | null;
  error: string | null;
  value: unknown;
  masked_columns: string[];
};

const scopeEngine = (engine: PromptEngine): ScopeEngine => engine === "postgres" ? "postgresql" : engine;

/** With a row scope, a route is usable only when every table it reads is in the scope. */
export function routeAllowed(route: RouteConfig, agent: AgentConfig, engine: PromptEngine, defaultSchema: string): boolean {
  const scope = agent.scope;
  if (!scope) return true;
  const declared = route.tables.map((table) => table.name.toLowerCase());
  if (declared.some((name) => !scope.tables.has(name))) return false;
  if (route.kind === "fixed") {
    const listed = listBaseTables(route.fixedSql, scopeEngine(engine), defaultSchema);
    return listed.ok && listed.tables.length > 0 && listed.tables.every((name) => scope.tables.has(name));
  }
  return declared.length > 0;
}

export function columnsByTableOf(...routes: RouteConfig[]): Map<string, string[]> {
  const map = new Map<string, string[]>();
  for (const route of routes) {
    for (const table of route.tables) {
      const key = table.name.toLowerCase();
      const columns = map.get(key) ?? [];
      for (const column of table.columns) {
        if (!columns.some((name) => name.toLowerCase() === column.name.toLowerCase())) columns.push(column.name);
      }
      map.set(key, columns);
    }
  }
  return map;
}

export function masksByTableOf(...routes: RouteConfig[]): Map<string, Map<string, MaskPreset>> {
  const map = new Map<string, Map<string, MaskPreset>>();
  for (const route of routes) {
    for (const table of route.tables) {
      const key = table.name.toLowerCase();
      const masks = map.get(key) ?? new Map<string, MaskPreset>();
      for (const column of table.columns) {
        if (!column.mask) continue;
        const folded = column.name.toLowerCase();
        const previous = masks.get(folded);
        if (previous && previous !== column.mask) continue;
        masks.set(folded, column.mask);
      }
      if (masks.size > 0) map.set(key, masks);
    }
  }
  return map;
}

export function maskedColumnsOf(...routes: RouteConfig[]): string[] {
  const names = new Set<string>();
  for (const route of routes) {
    for (const table of route.tables) {
      for (const column of table.columns) if (column.mask) names.add(column.name);
    }
  }
  return [...names].sort((left, right) => left.localeCompare(right));
}

/** Masked source columns referenced by the statement, including aliases. Empty when none appear. */
export function maskedColumnsInQuery(sql: string, ...routes: RouteConfig[]): string[] {
  const declared = maskedColumnsOf(...routes);
  if (!sql || declared.length === 0) return [];
  const folded = new Map(declared.map((name) => [name.toLowerCase(), name]));
  const found = new Set<string>();
  const tokens = sqlIdentifiers(sql);
  for (const token of tokens) {
    const match = folded.get(token.toLowerCase());
    if (match) found.add(match);
  }
  return [...found].sort((left, right) => left.localeCompare(right));
}

function sqlIdentifiers(sql: string): string[] {
  const names: string[] = [];
  let i = 0;
  while (i < sql.length) {
    const ch = sql[i];
    if (ch === "'" || ch === '"' || ch === "`") {
      const quote = ch;
      i++;
      let value = "";
      while (i < sql.length) {
        if (sql[i] === quote && sql[i + 1] === quote) {
          value += quote;
          i += 2;
          continue;
        }
        if (sql[i] === quote) {
          i++;
          break;
        }
        value += sql[i];
        i++;
      }
      if (quote !== "'") names.push(value);
      continue;
    }
    if (ch === "[") {
      i++;
      let value = "";
      while (i < sql.length && sql[i] !== "]") {
        value += sql[i];
        i++;
      }
      if (sql[i] === "]") i++;
      if (value) names.push(value);
      continue;
    }
    if (/[A-Za-z_]/.test(ch)) {
      const start = i;
      i++;
      while (i < sql.length && /[A-Za-z0-9_$]/.test(sql[i])) i++;
      names.push(sql.slice(start, i));
      continue;
    }
    i++;
  }
  return names;
}

function routeHasMasks(route: RouteConfig): boolean {
  return route.tables.some((table) => table.columns.some((column) => column.mask));
}

export function resolveLiveColumnNames(
  columns: Map<string, string[]>,
  live: ReadonlyMap<string, readonly string[]> | undefined,
): Map<string, string[]> {
  if (!live) return columns;
  const resolved = new Map<string, string[]>();
  for (const [table, names] of columns) {
    const bare = table.includes(".") ? table.slice(table.lastIndexOf(".") + 1) : table;
    const catalog = live.get(table) ?? live.get(table.toLowerCase()) ?? live.get(bare) ?? live.get(bare.toLowerCase());
    resolved.set(table, names.map((name) => {
      if (!catalog) return name;
      const hits = catalog.filter((item) => item.toLowerCase() === name.toLowerCase());
      return hits.length === 1 ? hits[0] : name;
    }));
  }
  return resolved;
}

export function enforceScope(
  sql: string,
  agent: AgentConfig,
  engine: PromptEngine,
  defaultSchema: string,
  route: RouteConfig,
  liveColumns?: ReadonlyMap<string, readonly string[]>,
): { ok: true; sql: string } | { ok: false; reason: string } {
  const columns = resolveLiveColumnNames(columnsByTableOf(route, ...agent.routes), liveColumns);
  const masks = masksByTableOf(route, ...agent.routes);
  if (agent.scope) {
    return applyRowScope(sql, scopeEngine(engine), agent.scope, defaultSchema, columns, masks);
  }
  if (routeHasMasks(route) || masks.size > 0) {
    return applyMaskProjection(sql, scopeEngine(engine), defaultSchema, columns, masks);
  }
  return { ok: true, sql };
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : null;
}

function formatHint(format: AnswerFormat): string {
  switch (format) {
    case "string": return 'value must be a string. Exact example: {"value":"text"}';
    case "int": return 'value must be an integer without quotes. Exact example: {"value":42}';
    case "boolean": return 'value must be true or false. Exact example: {"value":true}';
    case "date": return 'value must be "YYYY-MM-DD". Exact example: {"value":"2024-01-31"}';
    case "timestamp":
    case "timestamptz": return 'value must be an ISO 8601 string. Exact example: {"value":"2024-01-31T12:00:00.000Z"}';
    case "json": return 'value must be a literal JSON object or array, never a string. Exact example: {"value":{"key":"data"}}';
    case "array:string": return 'value must be an array of strings. Exact example: {"value":["a","b"]}';
    case "array:int": return 'value must be an array of integers. Exact example: {"value":[1,2]}';
  }
}

/** Model value -> the requested type. undefined means it did not fit. */
export function coerce(value: unknown, format: AnswerFormat): unknown {
  if (value == null) return null;
  switch (format) {
    case "string":
      if (typeof value === "string") return value.trim() === "" ? null : value.trim();
      return typeof value === "number" || typeof value === "boolean" ? String(value) : undefined;
    case "int": {
      const number = typeof value === "number" ? value : typeof value === "string" ? Number(value.trim()) : NaN;
      return Number.isFinite(number) ? Math.trunc(number) : undefined;
    }
    case "boolean":
      if (typeof value === "boolean") return value;
      if (value === 1 || value === "true" || value === "1") return true;
      if (value === 0 || value === "false" || value === "0") return false;
      return undefined;
    case "date":
      return typeof value === "string" && /^\d{4}-\d{2}-\d{2}$/.test(value.trim()) ? value.trim() : undefined;
    case "timestamp":
    case "timestamptz": {
      if (typeof value === "number" && Number.isFinite(value)) return new Date(value).toISOString();
      if (typeof value !== "string" || !value.trim()) return undefined;
      const parsed = Date.parse(value.trim());
      return Number.isFinite(parsed) ? new Date(parsed).toISOString() : undefined;
    }
    case "json":
      if (typeof value === "string") {
        try {
          return JSON.parse(value);
        } catch {
          return undefined;
        }
      }
      return typeof value === "object" ? value : undefined;
    case "array:string": {
      if (!Array.isArray(value)) return undefined;
      const items = value.map((item) => typeof item === "string" ? item : typeof item === "number" || typeof item === "boolean" ? String(item) : undefined);
      return items.some((item) => item === undefined) ? undefined : items;
    }
    case "array:int": {
      if (!Array.isArray(value)) return undefined;
      const items = value.map((item) => coerce(item, "int"));
      return items.some((item) => item === undefined) ? undefined : items;
    }
  }
}

function modelFailure(error: unknown, step: string): never {
  if (error instanceof HttpError) throw error;
  const detail = error instanceof LlmError || error instanceof Error ? error.message : "no detail";
  throw new HttpError(502, "model_failed", `The model could not ${step}. ${detail}`);
}

export class Retriever {
  private readonly fixed: RouteConfig[];
  private readonly open: RouteConfig[];
  private plannerPrompt: string | null = null;

  constructor(readonly agent: AgentConfig, private readonly deps: RetrieveDeps) {
    const usable = agent.routes.filter((route) => routeAllowed(route, agent, deps.engine, deps.defaultSchema));
    if (agent.scope && usable.length === 0) {
      throw new HttpError(400, "no_route_in_scope", "No assigned route can be queried under this agent's scope: every table a route reads must be listed in the scope rules.");
    }
    this.fixed = usable.filter((route) => route.kind === "fixed");
    this.open = usable.filter((route) => route.kind === "open");
  }

  private get scopeNote() {
    return this.agent.scope?.note ?? "";
  }

  private async liveColumns(route: RouteConfig): Promise<Map<string, string[]> | undefined> {
    if (!this.deps.liveColumns) return undefined;
    try {
      return await this.deps.liveColumns(route);
    } catch {
      return undefined;
    }
  }

  private async planner(): Promise<string> {
    if (this.plannerPrompt) return this.plannerPrompt;
    const routes = await Promise.all(this.open.map(async (route) => ({ route, tables: await this.deps.catalog(route) })));
    this.plannerPrompt = plannerSystem(this.deps.engine, this.agent.businessPrompt, routes, this.scopeNote);
    return this.plannerPrompt;
  }

  /** reasoned: second model call that types the answer from the rows. */
  async reason(route: RouteConfig, question: Question, result: QueryResult, trace: QuestionTrace): Promise<QuestionTrace> {
    const scope = this.agent.scope;
    const scopedEmpty = scope != null && result.rows.length === 0;
    if (scope && scopedEmpty && question.format === "string") {
      trace.value = scope.notice;
      return trace;
    }
    const format = question.format!;
    const model = this.deps.model();
    const context = route.kind === "fixed"
      ? `FIXED_ROUTE ${route.name}:\n${route.description || "(no description)"}\nSQL_TEMPLATE:\n${route.fixedSql}`
      : `ROUTE_RULES ${route.name}:\n${route.rules || "(no rules)"}`;
    const rows = JSON.stringify(result.rows).slice(0, REASON_ROWS_CHARS);
    let feedback = "";
    for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
      let raw: string;
      try {
        raw = await model({
          system: reasonerSystem(this.agent.businessPrompt),
          user: [
            `QUESTION:\n${question.question}`,
            `FORMAT:${format}`,
            formatHint(format),
            context,
            result.truncated ? `NOTE: the result was cut at ${MAX_ROWS} rows.` : "",
            scopedEmpty ? `SCOPE_NOTE:\n${scope!.notice} Do not invent data. Return {"value":null}.` : "",
            `ROWS:\n${rows}`,
            feedback ? `PREVIOUS_REJECTION:\n${feedback}` : "",
          ].filter(Boolean).join("\n\n"),
          maxTokens: format === "json" || format.startsWith("array:") ? 2048 : 800,
        });
      } catch (error) {
        modelFailure(error, "type the answer");
      }
      let parsed: unknown;
      try {
        parsed = JSON.parse(extractJsonText(raw));
      } catch {
        feedback = 'The reply was not valid JSON of the shape {"value": ...}. Emit only that object.';
        continue;
      }
      const record = asRecord(parsed);
      const typed = coerce(record && "value" in record ? record.value : parsed, format);
      if (typed === undefined) {
        feedback = `value was not a valid ${format}. Return only {"value": ...} with the requested type.`;
        continue;
      }
      trace.value = typed;
      return trace;
    }
    trace.error = "The model did not return a typed value.";
    trace.value = null;
    return trace;
  }

  /** raw returns rows; reasoned types them. */
  async finish(route: RouteConfig, question: Question, result: QueryResult, trace: QuestionTrace): Promise<QuestionTrace> {
    trace.rows = result.rows.length;
    trace.error = null;
    if (this.agent.responseMode === "raw") {
      const notice = this.agent.scope && result.rows.length === 0 ? { scope_notice: this.agent.scope.notice } : {};
      const masked = trace.masked_columns;
      trace.value = { rows: result.rows, truncated: result.truncated, ...notice, ...(masked.length ? { masked_columns: masked } : {}) };
      return trace;
    }
    return await this.reason(route, question, result, trace);
  }

  /** Direct call: a fixed route and its variables. No model unless the agent is reasoned. */
  async direct(routeName: string, variables: Record<string, unknown>, question: Question): Promise<QuestionTrace> {
    const route = this.agent.routes.find((item) => item.name === routeName);
    if (!route) throw new HttpError(404, "route_not_assigned", `Route "${routeName}" is not assigned to agent "${this.agent.name}".`);
    if (route.kind !== "fixed") throw new HttpError(400, "route_not_fixed", `Route "${routeName}" is an open route. Ask it a question instead.`);
    if (!routeAllowed(route, this.agent, this.deps.engine, this.deps.defaultSchema)) {
      throw new HttpError(403, "route_out_of_scope", `Route "${routeName}" reads tables outside this agent's scope.`);
    }
    if (this.agent.responseMode === "reasoned") {
      if (!question.format) throw new HttpError(400, "missing_format", `This agent answers in reasoned mode, so send "format": one of ${FORMATS.join(", ")}.`);
      this.deps.model();
    }
    const trace: QuestionTrace = { route: route.name, mode: "fixed", sql: null, reasoning: null, rows: null, error: null, value: null, masked_columns: [] };
    const bound = bindFixedSql(route.fixedSql, route.variables.map((item) => item.name), variables);
    if (!bound.ok) throw new HttpError(400, "invalid_variables", bound.reason);
    const scoped = enforceScope(bound.sql, this.agent, this.deps.engine, this.deps.defaultSchema, route, await this.liveColumns(route));
    if (!scoped.ok) throw new HttpError(400, "scope_failed", scoped.reason);
    trace.sql = scoped.sql;
    trace.masked_columns = maskedColumnsInQuery(bound.sql, route);
    try {
      return await this.finish(route, question, await this.deps.run(scoped.sql), trace);
    } catch (error) {
      if (error instanceof RetrieveDbError) {
        trace.error = error.message;
        return trace;
      }
      throw error;
    }
  }

  async ask(question: Question): Promise<QuestionTrace> {
    const model = this.deps.model();
    const trace: QuestionTrace = { route: null, mode: null, sql: null, reasoning: null, rows: null, error: null, value: null, masked_columns: [] };
    const header = [`QUESTION:\n${question.question}`, `MODE:${this.agent.responseMode}`, `FORMAT:${question.format ?? "none"}`];

    if (this.fixed.length > 0) {
      const system = fixedMatcherSystem(this.agent.businessPrompt, this.fixed, this.scopeNote);
      let feedback = "";
      for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
        let raw: string;
        try {
          raw = await model({
            system,
            user: [...header, `FIXED_ATTEMPT:${attempt}/${MAX_ATTEMPTS}`, feedback ? `PREVIOUS_REJECTION:\n${feedback}` : ""].filter(Boolean).join("\n\n"),
            maxTokens: 800,
          });
        } catch (error) {
          modelFailure(error, "match a fixed route");
        }
        let routeId: string | null;
        let variables: Record<string, unknown>;
        try {
          const parsed = JSON.parse(extractJsonText(raw)) as Record<string, unknown>;
          routeId = typeof parsed.route_id === "string" && parsed.route_id.trim() ? parsed.route_id.trim() : null;
          variables = asRecord(parsed.variables) ?? {};
          trace.reasoning = typeof parsed.reasoning === "string" ? parsed.reasoning.trim().slice(0, 500) || null : null;
        } catch {
          feedback = "The reply was not JSON with route_id, variables and reasoning.";
          continue;
        }
        if (!routeId) break;
        const route = this.fixed.find((item) => item.name === routeId);
        if (!route) {
          feedback = "That route_id is not one of this agent's fixed routes.";
          continue;
        }
        const bound = bindFixedSql(route.fixedSql, route.variables.map((item) => item.name), variables);
        if (!bound.ok) {
          feedback = bound.reason;
          continue;
        }
        const scoped = enforceScope(bound.sql, this.agent, this.deps.engine, this.deps.defaultSchema, route, await this.liveColumns(route));
        if (!scoped.ok) {
          feedback = scoped.reason;
          continue;
        }
        Object.assign(trace, { route: route.name, mode: "fixed", sql: scoped.sql, masked_columns: maskedColumnsInQuery(bound.sql, route) });
        try {
          return await this.finish(route, question, await this.deps.run(scoped.sql), trace);
        } catch (error) {
          if (!(error instanceof RetrieveDbError)) throw error;
          feedback = error.message;
          trace.error = error.message;
          if (!error.retryable) return trace;
        }
      }
    }

    if (this.open.length === 0) {
      trace.error ??= trace.reasoning ? `No route of this agent can answer the question. ${trace.reasoning}` : "No route of this agent can answer the question.";
      return trace;
    }
    Object.assign(trace, { route: null, mode: null, sql: null, rows: null, error: null });

    const system = await this.planner();
    const validate = this.deps.engine === "mysql" || this.deps.engine === "mariadb"
      ? validateMysqlRetrieveSql
      : this.deps.engine === "sqlserver"
        ? validateSqlServerRetrieveSql
        : this.deps.engine === "sqlite"
          ? validateSqliteRetrieveSql
          : validateRetrieveSql;
    let feedback = "";
    for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
      let raw: string;
      try {
        raw = await model({
          system,
          user: [...header, `ATTEMPT:${attempt}/${MAX_ATTEMPTS}`, feedback ? `PREVIOUS_REJECTION:\n${feedback}` : ""].filter(Boolean).join("\n\n"),
          maxTokens: 1200,
        });
      } catch (error) {
        modelFailure(error, "plan the query");
      }
      let routeId: string | null;
      let sql: string | null;
      try {
        const parsed = JSON.parse(extractJsonText(raw)) as Record<string, unknown>;
        routeId = typeof parsed.route_id === "string" && parsed.route_id.trim() ? parsed.route_id.trim() : null;
        sql = typeof parsed.sql === "string" && parsed.sql.trim() ? parsed.sql.trim() : null;
        trace.reasoning = typeof parsed.reasoning === "string" ? parsed.reasoning.trim().slice(0, 500) || null : null;
      } catch {
        feedback = "The reply was not JSON with route_id, sql and reasoning.";
        continue;
      }
      if (!routeId || !sql) {
        trace.error = trace.reasoning ? `No route of this agent can answer the question. ${trace.reasoning}` : "No route of this agent can answer the question.";
        return trace;
      }
      const route = this.open.find((item) => item.name === routeId);
      if (!route) {
        feedback = "That route_id is not one of this agent's open routes.";
        continue;
      }
      Object.assign(trace, { route: route.name, mode: "open", sql });
      const checked = validate(sql, { label: route.name, tables: route.tables.map((table) => ({ name: table.name, columns: table.columns.map((column) => column.name) })) });
      if (!checked.ok) {
        feedback = checked.reason;
        continue;
      }
      const scoped = enforceScope(checked.sql, this.agent, this.deps.engine, this.deps.defaultSchema, route, await this.liveColumns(route));
      if (!scoped.ok) {
        feedback = scoped.reason;
        continue;
      }
      trace.sql = scoped.sql;
      trace.masked_columns = maskedColumnsInQuery(checked.sql, route);
      let result: QueryResult;
      try {
        result = await this.deps.run(scoped.sql);
      } catch (error) {
        if (!(error instanceof RetrieveDbError)) throw error;
        feedback = error.message;
        trace.error = error.message;
        if (!error.retryable) return trace;
        continue;
      }
      return await this.finish(route, question, result, trace);
    }
    trace.error = `The query could not be completed after ${MAX_ATTEMPTS} attempts. Last reason: ${feedback || trace.error || "no detail"}`;
    return trace;
  }
}
