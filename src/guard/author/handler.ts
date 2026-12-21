// POST /guards/author: plain language -> guard YAML, checked against the live schema.
//   { "operation": "insert", "prompt": "..." }               a new guard
//   { "guard": "orders-insert", "prompt": "also allow ..." } an edit of an existing guard
// The YAML is returned; with "save": true it is also written to guards/<name>.yaml and
// the running server picks it up at once.
import { readFileSync } from "node:fs";
import path from "node:path";
import YAML from "yaml";
import { ConfigError, loadConfig } from "../../config/index.ts";
import { NAME_RE } from "../../config/files.ts";
import { type GuardConfig, loadGuards } from "../../config/guards.ts";
import { writeConfigFile } from "../../config/write.ts";
import type { CoreContext } from "../../context.ts";
import { type Catalog, clipUntrusted, readCatalog } from "../../db/catalog.ts";
import { loadDataMap } from "../../datamap/document.ts";
import { HttpError } from "../../http.ts";
import { completeJson, extractJsonText, LlmError, requireLlm, type ResolvedLlm } from "../../llm.ts";
import { asPermission, checkPolicyRule, GUARD_OPERATIONS, type GuardOperation, isStructural, type PolicyRule, type RuleIssue } from "../policy.ts";
import { buildContext, policySchema, renderSchema, renderTableIndex, type SchemaContext, withNeighbours } from "./context.ts";
import { editSystemPrompt, editUserPrompt, systemPrompt, tableSelectionPrompt, userPrompt } from "./prompt.ts";

export const AUTHOR_MAX_BODY_BYTES = 16_384;
const MAX_PROPOSED_RULES = 20;
const SCHEMA_BUDGET_CHARS = 60_000;
const ENGINE_LABEL = { postgres: "PostgreSQL", mysql: "MySQL", mariadb: "MariaDB", sqlserver: "SQL Server", sqlite: "SQLite" } as const;

export type AuthorRequest = {
  prompt: string;
  operation: GuardOperation | null;
  guard: string | null;
  name: string | null;
  needsApproval: string | null;
  language: string;
  save: boolean;
};

type Unsupported = { text: string; reason: string };
type Output = {
  name: string;
  summary: string;
  prompt: string;
  needsApprovalPrompt: string | null | undefined;
  rules: unknown[];
  unsupported: Unsupported[];
  questions: string[];
  dropDisabled: string[];
};

const text = (value: unknown, max: number) => typeof value === "string" ? clipUntrusted(value.trim(), max) : "";

export function parseAuthorRequest(raw: Record<string, unknown>): AuthorRequest {
  const prompt = text(raw.prompt, 2000);
  if (prompt.length < 5) throw new HttpError(400, "missing_prompt", "Send \"prompt\": what agents are allowed to do, in plain language (5 to 2000 characters).");
  const guard = raw.guard == null ? null : text(raw.guard, 40);
  const operation = raw.operation == null ? null : String(raw.operation).toLowerCase() as GuardOperation;
  if (operation && !GUARD_OPERATIONS.includes(operation)) throw new HttpError(400, "invalid_operation", `"operation" must be one of ${GUARD_OPERATIONS.join(", ")}.`);
  if (!guard && !operation) throw new HttpError(400, "missing_operation", `Send "operation" (${GUARD_OPERATIONS.join(", ")}) for a new guard, or "guard" to edit one.`);
  const name = raw.name == null ? null : text(raw.name, 40);
  if (name && !NAME_RE.test(name)) throw new HttpError(400, "invalid_name", "\"name\" must be 3-40 lowercase letters, digits and dashes.");
  const needsApproval = text(raw.needs_approval, 2000) || null;
  if (needsApproval && needsApproval.length < 5) throw new HttpError(400, "invalid_needs_approval", "\"needs_approval\" must describe, in 5 or more characters, what waits for a person.");
  const language = typeof raw.language === "string" && /^[\p{L} ()-]{2,40}$/u.test(raw.language.trim()) ? raw.language.trim() : "English";
  return { prompt, operation, guard, name, needsApproval, language, save: raw.save === true };
}

function readOutput(parsed: Record<string, unknown>): Output {
  const strings = (value: unknown, max: number, len: number) =>
    Array.isArray(value) ? value.filter((item): item is string => typeof item === "string").slice(0, max).map((item) => clipUntrusted(item, len)) : [];
  return {
    name: text(parsed.name, 80),
    summary: text(parsed.summary, 600),
    prompt: text(parsed.prompt, 2000),
    needsApprovalPrompt: typeof parsed.needs_approval_prompt === "string" ? text(parsed.needs_approval_prompt, 2000) : parsed.needs_approval_prompt === null ? null : undefined,
    rules: Array.isArray(parsed.rules) ? parsed.rules.slice(0, MAX_PROPOSED_RULES) : [],
    unsupported: Array.isArray(parsed.unsupported)
      ? parsed.unsupported.slice(0, 20).flatMap((item) => {
        const row = item as Record<string, unknown>;
        return typeof row?.text === "string" && typeof row?.reason === "string" ? [{ text: clipUntrusted(row.text, 400), reason: clipUntrusted(row.reason, 300) }] : [];
      })
      : [],
    questions: strings(parsed.questions, 5, 300),
    dropDisabled: strings(parsed.drop_disabled, 20, 120),
  };
}

async function callModel(llm: ResolvedLlm, system: string, user: string): Promise<Record<string, unknown>> {
  let raw: string;
  try {
    raw = await completeJson(llm, { system, user, maxTokens: 16_000 });
  } catch (error) {
    throw new HttpError(502, "model_failed", `The model could not write the guard. ${error instanceof LlmError ? error.message : ""}`.trim());
  }
  try {
    const parsed = JSON.parse(extractJsonText(raw));
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) return parsed as Record<string, unknown>;
  } catch {
    // fall through
  }
  throw new HttpError(502, "model_failed", "The model did not return a JSON object.");
}

type Checked = { valid: PolicyRule[]; invalid: { index: number; raw: unknown; issues: RuleIssue[] }[] };

function checkAll(rules: unknown[], operation: GuardOperation, context: SchemaContext): Checked {
  const schema = policySchema(context);
  const valid: PolicyRule[] = [];
  const invalid: Checked["invalid"] = [];
  rules.forEach((raw, index) => {
    const { rule, issues } = checkPolicyRule(raw, operation, schema);
    if (rule) valid.push(rule);
    else invalid.push({ index, raw, issues });
  });
  return { valid, invalid };
}

async function pickSchema(llm: ResolvedLlm, operation: GuardOperation, context: SchemaContext, request: string): Promise<string> {
  const full = renderSchema(context);
  if (full.length <= SCHEMA_BUDGET_CHARS) return full;
  const { system, user } = tableSelectionPrompt(operation, renderTableIndex(context).slice(0, SCHEMA_BUDGET_CHARS), request);
  const parsed = await callModel(llm, system, user);
  const known = new Set(context.tables.map((table) => table.name));
  const picked = Array.isArray(parsed.tables) ? parsed.tables.filter((name): name is string => typeof name === "string" && known.has(name)).slice(0, 30) : [];
  if (picked.length === 0) return full.slice(0, SCHEMA_BUDGET_CHARS);
  return renderSchema(context, withNeighbours(context, picked)).slice(0, SCHEMA_BUDGET_CHARS);
}

/** The guard file as written, including what the loader drops (disabled rules, prompts). */
function readGuardFile(ctx: CoreContext, guard: GuardConfig) {
  const raw = YAML.parse(readFileSync(path.join(ctx.config.dir, guard.file), "utf8")) as Record<string, unknown>;
  const rules = Array.isArray(raw.rules) ? raw.rules as Record<string, unknown>[] : [];
  return {
    // Every other key of the guard (enabled, rollback, rollback_scope, execute_on_allow, tables, ...) survives an edit.
    base: Object.fromEntries(Object.entries(raw).filter(([key]) => !["description", "operation", "prompt", "needs_approval_prompt", "rules"].includes(key))),
    prompt: typeof raw.prompt === "string" ? raw.prompt : "",
    needsApprovalPrompt: typeof raw.needs_approval_prompt === "string" ? raw.needs_approval_prompt : null,
    description: typeof raw.description === "string" ? raw.description : null,
    disabled: rules.filter((rule) => rule && rule.enabled === false),
    ids: new Map(rules.filter((rule) => rule && typeof rule.title === "string" && typeof rule.id === "string").map((rule) => [String(rule.title).toLowerCase(), String(rule.id)])),
  };
}

function slug(value: string, max: number): string {
  return value.normalize("NFKD").replace(/[\u0300-\u036f]/g, "").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, max).replace(/-+$/, "");
}

function ruleDocument(rule: PolicyRule, id: string, operation: GuardOperation): Record<string, unknown> {
  const structural = isStructural(operation);
  return {
    id,
    title: rule.title,
    explanation: rule.explanation,
    applies_to: rule.applies_to,
    effect: "allow",
    ...(structural ? (rule.actions?.length ? { actions: rule.actions } : {}) : { allow_when: rule.deny_when }),
    on_unknown: rule.on_unknown,
    deny_message: rule.deny_message,
    ...(rule.needs_approval_when && rule.needs_approval_message
      ? structural
        ? { needs_approval_message: rule.needs_approval_message }
        : { needs_approval_when: rule.needs_approval_when, needs_approval_message: rule.needs_approval_message }
      : {}),
    examples: rule.examples,
    ...(rule.source_text ? { source_text: rule.source_text } : {}),
  };
}

function guardDocument(input: {
  operation: GuardOperation;
  summary: string;
  prompt: string;
  needsApprovalPrompt: string | null;
  rules: PolicyRule[];
  previousIds: Map<string, string>;
  disabled: Record<string, unknown>[];
  /** Settings of the file being edited that the model does not write. */
  base?: Record<string, unknown>;
}): Record<string, unknown> {
  const used = new Set(input.disabled.map((rule) => String(rule.id ?? "")));
  const rules = input.rules.map((rule, index) => {
    const base = input.previousIds.get(rule.title.toLowerCase()) ?? (slug(rule.title, 36) || `rule-${index + 1}`);
    let id = /^[a-z0-9]/.test(base) ? base : `r-${base}`;
    for (let n = 2; used.has(id); n++) id = `${base.slice(0, 36)}-${n}`;
    used.add(id);
    return ruleDocument(rule, id, input.operation);
  });
  return {
    ...(input.base ?? {}),
    ...(input.summary ? { description: input.summary.slice(0, 600) } : {}),
    operation: input.operation,
    prompt: input.prompt.slice(0, 2000),
    ...(input.needsApprovalPrompt ? { needs_approval_prompt: input.needsApprovalPrompt.slice(0, 2000) } : {}),
    rules: [...rules, ...input.disabled],
  };
}

function sourceOf(raw: unknown) {
  const row = raw as { source_text?: unknown; title?: unknown };
  if (typeof row?.source_text === "string" && row.source_text.trim()) return clipUntrusted(row.source_text, 400);
  return typeof row?.title === "string" ? clipUntrusted(row.title, 400) : "";
}

export async function authorGuard(ctx: CoreContext, request: AuthorRequest, catalogOf: typeof readCatalog = readCatalog) {
  const llm = requireLlm(ctx.env.llm);
  const target = ctx.target;
  if (!target) throw new HttpError(503, "database_not_configured", ctx.env.dbIssues.join(" "));

  const existing = request.guard ? ctx.config.guards.find((guard) => guard.name === request.guard) : null;
  if (request.guard && !existing) {
    const known = ctx.config.guards.map((guard) => guard.name);
    throw new HttpError(404, "guard_not_found", `No guard "${request.guard}". ${known.length ? `Guards: ${known.join(", ")}.` : ""}`.trim());
  }
  const operation = existing?.operation ?? request.operation!;
  if (existing && request.operation && request.operation !== existing.operation) {
    throw new HttpError(400, "operation_mismatch", `Guard "${existing.name}" watches ${existing.operation}; it cannot be edited into ${request.operation}.`);
  }
  const file = existing ? readGuardFile(ctx, existing) : null;
  const started = Date.now();

  let catalog: Catalog;
  try {
    catalog = await catalogOf(target);
  } catch (error) {
    ctx.log.warn("guard_author.catalog_failed", { detail: error instanceof Error ? error.message.slice(0, 300) : "unknown" });
    throw new HttpError(502, "catalog_failed", "Could not read the database catalog. Check CLAIX_DB_* and the server log.");
  }
  if (catalog.tables.length === 0) throw new HttpError(404, "no_tables", "The database role cannot see any table.");
  const context = buildContext(catalog, loadDataMap(ctx.config.dir).map);
  const engine = ENGINE_LABEL[target.settings.engine];

  const current = existing?.rules.map((stored) => stored.rule) ?? [];
  const tableHint = [request.prompt, request.needsApproval ?? "", file?.needsApprovalPrompt ?? "", ...current.flatMap((rule) => rule.applies_to)].join("\n");
  const schema = await pickSchema(llm, operation, context, tableHint);
  const system = existing ? editSystemPrompt(operation, engine) : systemPrompt(operation, engine, request.needsApproval !== null);
  const user = existing
    ? editUserPrompt({
      operation, schema, summary: context.summary, glossary: context.glossary, language: request.language, request: request.prompt,
      guard: { name: existing.name, prompt: file!.prompt, needs_approval_prompt: file!.needsApprovalPrompt, summary: file!.description, rules: current, disabled_rules: file!.disabled },
    })
    : userPrompt({ operation, schema, summary: context.summary, glossary: context.glossary, request: request.prompt, needsApproval: request.needsApproval, language: request.language });

  let output = readOutput(await callModel(llm, system, user));
  let checked = checkAll(output.rules, operation, context);
  if (checked.invalid.length > 0) {
    const hint = checked.invalid.map((item) => `rules[${item.index}]: ${item.issues.slice(0, 8).map((issue) => `${issue.path} ${issue.code}`).join("; ")}`).join("\n");
    const retry = readOutput(await callModel(llm, system,
      `${user}\n\nYour previous answer:\n${JSON.stringify({ rules: output.rules }).slice(0, 30_000)}\n\nIt had invalid rules:\n${hint}\nReturn the full corrected JSON. Move anything you cannot express exactly to "unsupported".`));
    const retried = checkAll(retry.rules, operation, context);
    if (retried.valid.length > checked.valid.length || (retried.valid.length === checked.valid.length && retried.invalid.length < checked.invalid.length)) {
      output = retry;
      checked = retried;
    }
  }

  const unsupported: Unsupported[] = [
    ...output.unsupported,
    ...checked.invalid.map((item) => ({ text: sourceOf(item.raw), reason: `The proposed rule failed validation (${item.issues.map((issue) => issue.code).slice(0, 3).join(", ")}).` })),
  ];
  const status = checked.valid.length === 0 ? "failed" : unsupported.length > 0 || output.questions.length > 0 ? "partial" : "ok";
  const name = existing?.name ?? request.name ?? (slug(output.name, 40).length >= 3 ? slug(output.name, 40) : `${operation}-guard`);
  const rules = checked.valid.map(asPermission);
  const drop = new Set(output.dropDisabled.map((title) => title.toLowerCase()));
  const approvalPrompt = existing
    ? output.needsApprovalPrompt === undefined ? file!.needsApprovalPrompt : output.needsApprovalPrompt || null
    : request.needsApproval;
  const document = guardDocument({
    operation,
    summary: output.summary,
    prompt: existing ? (output.prompt.length >= 5 ? output.prompt : file!.prompt) : request.prompt,
    needsApprovalPrompt: approvalPrompt,
    rules,
    previousIds: file?.ids ?? new Map(),
    disabled: (file?.disabled ?? []).filter((rule) => !drop.has(String(rule.title ?? "").toLowerCase())),
    base: file?.base,
  });
  const yaml = `# ${existing ? "Edited" : "Written"} by Claix Core (POST /guards/author). Review it before agents rely on it.\n${YAML.stringify(document, { lineWidth: 0 })}`;

  // An edit goes back to the file it came from (.yml and .json too), never to a new .yaml next to it.
  const relative = existing ? existing.file : path.join("guards", `${name}.yaml`);
  const asJson = existing ? path.extname(existing.file).toLowerCase() === ".json" : false;
  let saved: { saved: boolean; file: string; save_error?: string } = { saved: false, file: relative.replaceAll("\\", "/") };
  if (request.save) {
    if (rules.length === 0) {
      saved.save_error = "No valid rule to save.";
    } else if (!existing && ctx.config.guards.some((guard) => guard.name === name)) {
      saved.save_error = `Guard "${name}" already exists. Send "guard": "${name}" to edit it, or another "name".`;
    } else {
      const issues: { file: string; message: string }[] = [];
      loadGuards([{ name, file: relative, data: YAML.parse(yaml) }], issues, ctx.config.defaultSchema);
      if (issues.length) {
        saved.save_error = `The generated YAML does not load: ${issues.map((issue) => issue.message).join("; ")}`;
      } else {
        const written = writeConfigFile(ctx.config.dir, relative, asJson ? `${JSON.stringify(document, null, 2)}\n` : yaml);
        saved = { saved: written.saved, file: saved.file, ...(written.saved ? {} : { save_error: written.reason }) };
        if (written.saved) {
          try {
            ctx.config = loadConfig(ctx.config.dir, ctx.config.defaultSchema);
          } catch (error) {
            saved.save_error = `Saved, but the config folder no longer loads: ${error instanceof ConfigError ? error.message.slice(0, 300) : "unknown error"}. The previous config stays active.`;
          }
        }
      }
    }
  }

  ctx.log.info("guard_author.done", { guard: name, operation, edit: !!existing, status, rules: rules.length, invalid: checked.invalid.length, saved: saved.saved, ms: Date.now() - started });
  return {
    status,
    guard: name,
    operation,
    edit: !!existing,
    summary: output.summary,
    rules,
    unsupported,
    questions: output.questions,
    yaml,
    ...saved,
  };
}
