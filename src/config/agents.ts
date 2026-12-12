// agents/<name>.yaml. Agent scope uses the portable scope schema
// document unchanged and compiles with the ported scope-rewrite.
import { z } from "zod";
import { compileScopeDocument, type CompiledScope } from "../retrieve/scope-rewrite.ts";
import type { ConfigDocument, ConfigIssue } from "./files.ts";
import type { RouteConfig } from "./routes.ts";

export type ResponseMode = "raw" | "reasoned";
export type CallLimitPeriod = "day" | "week" | "month" | "unlimited";

export type AgentConfig = {
  name: string;
  file: string;
  displayName: string;
  description: string;
  businessPrompt: string;
  routes: RouteConfig[];
  responseMode: ResponseMode;
  callLimit: { period: CallLimitPeriod; limit: number | null };
  scope: CompiledScope | null;
  active: boolean;
};

/** Canonical: raw | reasoned. Legacy aliases: bruto/rows → raw, razonada → reasoned. */
const MODES: Record<string, ResponseMode> = {
  raw: "raw",
  rows: "raw",
  bruto: "raw",
  reasoned: "reasoned",
  razonada: "reasoned",
};

const scalar = z.union([z.string().trim().min(1).max(200), z.number().finite()]);
const scopeSchema = z.object({
  rules: z.array(z.object({
    tables: z.array(z.string().trim().min(1).max(190)).min(1).max(40),
    any_of: z.array(z.record(z.string(), z.union([scalar, z.array(scalar).min(1).max(64)]))
      .refine((value) => Object.keys(value).length === 1, "each any_of entry names exactly one column")).min(1).max(20),
  }).strict()).max(20),
}).strict();

const agentSchema = z.object({
  display_name: z.string().trim().max(80).optional(),
  description: z.string().trim().max(500).optional(),
  business_prompt: z.string().max(12_000).optional(),
  bussines_prompt: z.string().max(12_000).optional(),
  prompt: z.string().max(12_000).optional(),
  routes: z.array(z.string()).min(1).max(50),
  response_mode: z.string().optional(),
  call_limit: z.union([
    z.object({ period: z.enum(["day", "week", "month", "unlimited"]), limit: z.number().int().min(1).max(1_000_000).nullable().optional() }).strict(),
    z.number().int().min(1).max(1_000_000),
  ]).optional(),
  call_limit_period: z.enum(["day", "week", "month", "unlimited"]).optional(),
  status: z.enum(["active", "paused"]).optional(),
  enabled: z.boolean().optional(),
  scope: scopeSchema.nullable().optional(),
}).strict();

function zodIssue(error: z.ZodError): string {
  return error.issues.slice(0, 4).map((item) => `${item.path.join(".") || "document"}: ${item.message}`).join("; ");
}

const qualify = (name: string, schema: string) => name.includes(".") ? name : `${schema}.${name}`;

/** routeFiles: every route document name, including the ones that failed to load. */
export function loadAgents(documents: ConfigDocument[], routes: RouteConfig[], routeFiles: Set<string>, issues: ConfigIssue[], defaultSchema: string): AgentConfig[] {
  const byName = new Map(routes.map((route) => [route.name, route]));
  const agents: AgentConfig[] = [];
  for (const doc of documents) {
    const parsed = agentSchema.safeParse(doc.data);
    if (!parsed.success) {
      issues.push({ file: doc.file, message: zodIssue(parsed.error) });
      continue;
    }
    const raw = parsed.data;
    const problems: string[] = [];
    const mode = MODES[(raw.response_mode ?? "raw").toLowerCase()];
    if (!mode) problems.push(`response_mode must be raw or reasoned (got "${raw.response_mode}").`);
    const assigned: RouteConfig[] = [];
    for (const name of [...new Set(raw.routes)]) {
      const route = byName.get(name);
      if (route) assigned.push(route);
      else if (!routeFiles.has(name)) problems.push(`route "${name}" does not exist (no routes/${name}.yaml).`);
    }

    let callLimit: AgentConfig["callLimit"] = { period: "unlimited", limit: null };
    if (typeof raw.call_limit === "number") {
      if (!raw.call_limit_period || raw.call_limit_period === "unlimited") problems.push("call_limit needs call_limit_period: day, week or month.");
      else callLimit = { period: raw.call_limit_period, limit: raw.call_limit };
    } else if (raw.call_limit && raw.call_limit.period !== "unlimited") {
      if (!raw.call_limit.limit) problems.push("call_limit.limit is required for day, week and month.");
      else callLimit = { period: raw.call_limit.period, limit: raw.call_limit.limit };
    }

    let scope: CompiledScope | null = null;
    if (raw.scope && raw.scope.rules.length > 0) {
      const document = { rules: raw.scope.rules.map((rule) => ({ ...rule, tables: rule.tables.map((name) => qualify(name, defaultSchema)) })) };
      const compiled = compileScopeDocument(document);
      if (compiled === "invalid") problems.push("scope is not a valid scope document (table names, one column per any_of entry, at most 64 values of up to 200 characters).");
      else scope = compiled;
    }

    if (problems.length) {
      for (const message of problems) issues.push({ file: doc.file, message });
      continue;
    }
    agents.push({
      name: doc.name,
      file: doc.file,
      displayName: raw.display_name ?? doc.name,
      description: raw.description ?? "",
      businessPrompt: (raw.business_prompt ?? raw.bussines_prompt ?? raw.prompt ?? "").trim(),
      routes: assigned,
      responseMode: mode!,
      callLimit,
      scope,
      active: raw.enabled !== false && raw.status !== "paused",
    });
  }
  return agents;
}
