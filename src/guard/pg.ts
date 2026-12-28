// PostgreSQL front end. The agent SQL is read with libpg_query, the parser of the
// PostgreSQL server itself, so Guard sees exactly the statement the database will
// run. Every node, operator and function must be on an allowlist. The rows the
// statement touches are rebuilt as a SELECT AST and printed with the same library.
import type { PgParser } from "@supabase/pg-parser";
import type { StructuralOperation } from "./statements.ts";
import { type Analysis, Denied, type LiveColumn, type LiveTable, MAX_INSERT_ROWS, RESERVED_PREFIX, type RowSet, type TableName } from "./types.ts";
import { denyVolatilePgWhere } from "./volatile.ts";

type Node = Record<string, unknown>;
type Value = Node | "default" | "unknown";

type ConflictUpdate = {
  columns: string[];
  sets: Map<string, Value>;
  where: Node | null;
};
type InsertPlan = {
  kind: "insert";
  relation: Node;
  cols: string[] | null;
  rows: Value[][] | null;
  select: Node | null;
  withClause: Node | null;
  conflict: ConflictUpdate | null;
};
type UpdatePlan = {
  kind: "update";
  relation: Node;
  alias: string | null;
  sets: Map<string, Value>;
  from: Node[];
  where: Node | null;
  withClause: Node | null;
};
type DeletePlan = {
  kind: "delete";
  relation: Node;
  alias: string | null;
  using: Node[];
  where: Node | null;
  withClause: Node | null;
};
export type PgPlan = InsertPlan | UpdatePlan | DeletePlan;

const TREE_VERSION = 170004;

const NODES = new Set([
  "A_ArrayExpr", "A_Const", "A_Expr", "A_Indices", "A_Indirection", "A_Star", "BitString", "BoolExpr",
  "Boolean", "BooleanTest", "CaseExpr", "CaseWhen", "CoalesceExpr", "CollateClause", "ColumnRef",
  "CommonTableExpr", "Float", "FuncCall", "GroupingSet", "IndexElem", "Integer", "JoinExpr", "List",
  "MinMaxExpr", "MultiAssignRef", "NamedArgExpr", "NullTest", "ParamRef", "RangeSubselect", "RangeVar",
  "ResTarget", "RowExpr", "SQLValueFunction", "SelectStmt", "SetToDefault", "SortBy", "String", "SubLink",
  "TypeCast", "TypeName", "WindowDef",
]);

const EXPR_KINDS = new Set([
  "AEXPR_OP", "AEXPR_OP_ANY", "AEXPR_OP_ALL", "AEXPR_DISTINCT", "AEXPR_NOT_DISTINCT", "AEXPR_NULLIF",
  "AEXPR_IN", "AEXPR_LIKE", "AEXPR_ILIKE", "AEXPR_SIMILAR", "AEXPR_BETWEEN", "AEXPR_NOT_BETWEEN",
  "AEXPR_BETWEEN_SYM", "AEXPR_NOT_BETWEEN_SYM",
]);

const OPERATORS = new Set([
  "=", "<>", "!=", "<", ">", "<=", ">=", "+", "-", "*", "/", "%", "^", "||", "~~", "!~~", "~~*", "!~~*",
  "~", "~*", "!~", "!~*", "->", "->>", "#>", "#>>", "@>", "<@", "?", "?|", "?&", "&&", "#-", "@?", "@@",
  "BETWEEN", "NOT BETWEEN", "BETWEEN SYMMETRIC", "NOT BETWEEN SYMMETRIC",
]);

const SUBLINKS = new Set(["EXISTS_SUBLINK", "ALL_SUBLINK", "ANY_SUBLINK", "EXPR_SUBLINK", "ARRAY_SUBLINK"]);

const VALUE_FUNCTIONS = new Set([
  "SVFOP_CURRENT_DATE", "SVFOP_CURRENT_TIME", "SVFOP_CURRENT_TIME_N", "SVFOP_CURRENT_TIMESTAMP",
  "SVFOP_CURRENT_TIMESTAMP_N", "SVFOP_LOCALTIME", "SVFOP_LOCALTIME_N", "SVFOP_LOCALTIMESTAMP",
  "SVFOP_LOCALTIMESTAMP_N",
]);

/** Functions that only compute a value. Anything else (writes, locks, sleeps, session state, I/O) is refused. */
const FUNCTIONS = new Set([
  "abs", "age", "array_agg", "array_append", "array_cat", "array_length", "array_lower", "array_position",
  "array_positions", "array_prepend", "array_remove", "array_replace", "array_to_json", "array_to_string",
  "array_upper", "avg", "bit_length", "bool_and", "bool_or", "btrim", "cardinality", "cbrt", "ceil",
  "ceiling", "char_length", "character_length", "chr", "clock_timestamp", "concat", "concat_ws", "count",
  "cume_dist", "date_bin", "date_part", "date_trunc", "decode", "dense_rank", "div", "encode", "every", "exp",
  "extract", "first_value", "floor", "format", "gen_random_uuid", "initcap", "isfinite", "json_agg",
  "json_array_length", "json_build_array", "json_build_object", "json_extract_path", "json_extract_path_text",
  "json_object_agg", "json_typeof", "jsonb_agg", "jsonb_array_length", "jsonb_build_array",
  "jsonb_build_object", "jsonb_extract_path", "jsonb_extract_path_text", "jsonb_insert", "jsonb_object_agg",
  "jsonb_path_exists", "jsonb_path_query_first", "jsonb_set", "jsonb_set_lax", "jsonb_strip_nulls",
  "jsonb_typeof", "justify_days", "justify_hours", "justify_interval", "lag", "last_value", "lead", "left",
  "length", "ln", "log", "log10", "lower", "lpad", "ltrim", "make_date", "make_interval", "make_time",
  "make_timestamp", "make_timestamptz", "max", "md5", "min", "mod", "normalize", "now", "nth_value", "ntile",
  "num_nonnulls", "num_nulls", "octet_length", "overlay", "percent_rank", "position", "power", "rank",
  "regexp_count", "regexp_like", "regexp_match", "regexp_replace", "regexp_substr", "repeat", "replace",
  "reverse", "right", "round", "row_number", "row_to_json", "rpad", "rtrim", "scale", "sign",
  "similar_to_escape", "split_part", "sqrt", "starts_with", "statement_timestamp", "string_agg",
  "string_to_array", "strpos", "substr", "substring", "sum", "timezone", "to_char", "to_date", "to_json",
  "to_jsonb", "to_number", "to_timestamp", "transaction_timestamp", "translate", "trim", "trunc", "unnest",
  "upper", "width_bucket",
]);

let parser: PgParser | null = null;
let pending: Promise<PgParser> | null = null;
async function pg(): Promise<PgParser> {
  if (parser) return parser;
  pending ??= import("@supabase/pg-parser").then(({ PgParser: Ctor }) => {
    parser = new Ctor();
    return parser;
  });
  return pending;
}

const isObj = (value: unknown): value is Node => typeof value === "object" && value !== null && !Array.isArray(value);

function tagOf(node: unknown): string | null {
  if (!isObj(node)) return null;
  const keys = Object.keys(node);
  return keys.length === 1 && /^[A-Z]/.test(keys[0]) ? keys[0] : null;
}

function inner(node: unknown, tag: string): Node | null {
  return isObj(node) && isObj(node[tag]) ? node[tag] as Node : null;
}

function sval(node: unknown): string | null {
  const s = inner(node, "String");
  return s && typeof s.sval === "string" ? s.sval : null;
}

function strings(list: unknown): string[] {
  return Array.isArray(list) ? list.map(sval).filter((s): s is string => s !== null) : [];
}

const clone = <T>(value: T): T => structuredClone(value);

export async function parsePg(sql: string): Promise<Node[]> {
  const result = await (await pg()).parse(sql) as { tree?: { stmts?: { stmt: Node }[] }; error?: { message?: string; position?: number } };
  if (result.error || !result.tree) {
    const at = typeof result.error?.position === "number" ? ` near position ${result.error.position}` : "";
    throw new Denied("parse_error", `PostgreSQL cannot parse this SQL${at}.`);
  }
  return (result.tree.stmts ?? []).map((item) => item.stmt);
}

export async function deparse(statement: Node): Promise<string> {
  const result = await (await pg()).deparse({ version: TREE_VERSION, stmts: [{ stmt: statement }] } as never) as { sql?: string; error?: unknown };
  if (typeof result.sql !== "string") throw new Denied("internal_error", "Guard could not build the check.");
  return result.sql;
}

const typeNames = new Map<string, Node>();

/** TypeName AST for a format_type() string, read back through the same parser. */
async function typeName(format: string): Promise<Node> {
  const cached = typeNames.get(format);
  if (cached) return clone(cached);
  const [stmt] = await parsePg(`SELECT NULL::${format}`);
  const target = (inner(stmt, "SelectStmt")?.targetList as unknown[] | undefined)?.[0];
  const cast = inner(inner(target, "ResTarget")?.val, "TypeCast");
  if (!cast || !isObj(cast.typeName)) throw new Denied("internal_error", `Guard does not recognise type ${format}.`);
  typeNames.set(format, cast.typeName as Node);
  return clone(cast.typeName as Node);
}

type Walk = { params: number; skip: Set<unknown> };

const HARMLESS_PG_SETTINGS = new Set([
  "statement_timeout",
  "lock_timeout",
  "idle_in_transaction_session_timeout",
  "idle_session_timeout",
  "application_name",
  "transaction_isolation",
]);

function refuse(code: string, reason: string): never {
  throw new Denied(code, reason);
}

function checkNode(tag: string, body: Node, walk: Walk) {
  if (!NODES.has(tag)) refuse("unsupported_sql", `Guard does not accept ${tag} inside the statement.`);
  switch (tag) {
    case "FuncCall": {
      const name = strings(body.funcname);
      const fn = name.at(-1)?.toLowerCase() ?? "";
      if (name.length > 2 || (name.length === 2 && name[0] !== "pg_catalog")) {
        refuse("function_not_allowed", `Function ${name.join(".")} is not allowed.`);
      }
      if (!FUNCTIONS.has(fn)) refuse("function_not_allowed", `Function ${fn} is not allowed in a statement Guard checks.`);
      return;
    }
    case "A_Expr": {
      if (!EXPR_KINDS.has(String(body.kind))) refuse("unsupported_sql", `Guard does not accept operator ${String(body.kind)}.`);
      const name = strings(body.name);
      if (name.length !== 1 || !OPERATORS.has(name[0])) refuse("operator_not_allowed", `Operator ${name.join(".")} is not allowed.`);
      return;
    }
    case "SubLink":
      if (!SUBLINKS.has(String(body.subLinkType))) refuse("unsupported_sql", "That kind of subquery is not supported.");
      return;
    case "SelectStmt":
      if (body.intoClause) refuse("unsupported_sql", "SELECT INTO is not allowed.");
      return;
    case "CommonTableExpr":
      if (tagOf(body.ctequery) !== "SelectStmt") refuse("writable_cte", "A WITH may only contain SELECT. A WITH that writes cannot be checked.");
      return;
    case "SQLValueFunction":
      if (!VALUE_FUNCTIONS.has(String(body.op))) refuse("function_not_allowed", "CURRENT_USER, SESSION_USER and similar are not allowed.");
      return;
    case "ParamRef": {
      const n = Number(body.number);
      if (!Number.isInteger(n) || n < 1 || n > walk.params) refuse("missing_param", `The SQL uses ${body.number} and that parameter was not sent.`);
      return;
    }
    case "RangeVar":
      if (body.catalogname) refuse("unsupported_sql", "Name tables as schema.table, without a database in front.");
      return;
  }
}

function walk(node: unknown, state: Walk) {
  if (state.skip.has(node)) return;
  if (Array.isArray(node)) {
    for (const item of node) walk(item, state);
    return;
  }
  if (typeof node === "string") {
    if (node.toLowerCase().startsWith(RESERVED_PREFIX)) refuse("reserved_name", `Names starting with ${RESERVED_PREFIX} are reserved.`);
    return;
  }
  if (!isObj(node)) return;
  for (const [key, value] of Object.entries(node)) {
    if (/^[A-Z]/.test(key) && isObj(value)) checkNode(key, value, state);
    walk(value, state);
  }
}

function tableOf(relation: Node): TableName {
  return { schema: typeof relation.schemaname === "string" && relation.schemaname ? relation.schemaname : null, name: String(relation.relname) };
}

function isNextval(node: unknown) {
  const call = inner(node, "FuncCall");
  if (!call) return false;
  const name = strings(call.funcname);
  return name.at(-1)?.toLowerCase() === "nextval" && (name.length === 1 || name[0] === "pg_catalog");
}

function valueOf(node: unknown, skip: Set<unknown>): Value {
  if (tagOf(node) === "SetToDefault") return "default";
  if (isNextval(node)) {
    skip.add(node);
    return "unknown";
  }
  return node as Node;
}

function noIndirection(target: Node, what: string) {
  if (Array.isArray(target.indirection) && target.indirection.length > 0) {
    refuse("unsupported_sql", `Guard does not accept writes to parts of a column (${what}[...] or ${what}.field).`);
  }
}

/** Unqualified table names the statement reads in FROM, USING or subqueries, minus its CTE names. */
function unqualifiedRefs(statement: unknown): string[] {
  const ctes = new Set<string>();
  const refs = new Set<string>();
  const visit = (node: unknown) => {
    if (Array.isArray(node)) return node.forEach(visit);
    if (!isObj(node)) return;
    for (const [key, value] of Object.entries(node)) {
      if (key === "CommonTableExpr" && isObj(value) && typeof value.ctename === "string") ctes.add(value.ctename);
      if (key === "RangeVar" && isObj(value) && !value.schemaname && typeof value.relname === "string") refs.add(value.relname);
      visit(value);
    }
  };
  visit(statement);
  return [...refs].filter((name) => !ctes.has(name));
}

function unique(actions: string[]): string[] {
  return [...new Set(actions)];
}

function relName(relation: unknown): TableName | null {
  if (!isObj(relation) || typeof relation.relname !== "string" || !relation.relname) return null;
  return tableOf(relation);
}

function constText(node: unknown): string | null {
  const c = inner(node, "A_Const");
  if (!c) return null;
  if (typeof c.sval === "string") return c.sval;
  if (isObj(c.sval) && typeof c.sval.sval === "string") return c.sval.sval;
  return null;
}

function boolArg(node: unknown): boolean | null {
  const b = inner(node, "Boolean");
  return b && typeof b.boolval === "boolean" ? b.boolval : null;
}

function objectNames(obj: unknown): string[] {
  const list = inner(obj, "List");
  if (list && Array.isArray(list.items)) return strings(list.items);
  const direct = sval(obj);
  if (direct) return [direct];
  const typeName = inner(obj, "TypeName");
  if (typeName) return strings(typeName.names).filter((name) => name !== "pg_catalog");
  const withArgs = inner(obj, "ObjectWithArgs");
  if (withArgs) return strings(withArgs.objname);
  return [];
}

function tableFromParts(parts: string[]): TableName | null {
  if (parts.length === 0) return null;
  if (parts.length === 1) return { schema: null, name: parts[0] };
  return { schema: parts[parts.length - 2], name: parts[parts.length - 1] };
}

function structural(
  operation: StructuralOperation,
  actions: string[],
  targets: TableName[],
  scope: "table" | "schema" | "global",
): Analysis {
  const clean = targets.filter((target) => target.name);
  return {
    kind: "structural",
    operation,
    actions: unique(actions.length ? actions : ["other"]),
    targets: clean,
    scope: scope === "table" && clean.length === 0 ? "global" : scope,
  };
}

const lock = (action: string): Analysis => ({ kind: "lock", action });

const ALTER_ACTION: Record<string, string> = {
  AT_AddColumn: "add_column",
  AT_AddColumnRecurse: "add_column",
  AT_AddConstraint: "add_constraint",
  AT_AddConstraintRecurse: "add_constraint",
  AT_ReAddConstraint: "add_constraint",
  AT_DropColumn: "drop_column",
  AT_DropColumnRecurse: "drop_column",
  AT_AlterColumnType: "alter_column_type",
  AT_DropConstraint: "drop_constraint",
  AT_DropConstraintRecurse: "drop_constraint",
  AT_EnableRowSecurity: "enable_rls",
  AT_ForceRowSecurity: "force_rls",
  AT_DisableRowSecurity: "disable_rls",
  AT_NoForceRowSecurity: "no_force_rls",
};

function alterActions(body: Node): string[] {
  const cmds = Array.isArray(body.cmds) ? body.cmds : [];
  const actions: string[] = [];
  for (const item of cmds) {
    const cmd = inner(item, "AlterTableCmd");
    if (!cmd) {
      actions.push("other");
      continue;
    }
    const subtype = String(cmd.subtype ?? "");
    if (subtype === "AT_ColumnDefault") actions.push(cmd.def == null ? "drop_default" : "set_default");
    else actions.push(ALTER_ACTION[subtype] ?? "other");
    if (cmd.behavior === "DROP_CASCADE") actions.push("cascade");
  }
  return actions.length ? actions : ["other"];
}

function roleActions(base: string, options: unknown): string[] {
  const actions = [base];
  if (!Array.isArray(options)) return actions;
  for (const item of options) {
    const def = inner(item, "DefElem");
    if (!def) continue;
    const name = String(def.defname ?? "").toLowerCase();
    if ((name === "superuser" || name === "bypassrls") && boolArg(def.arg) !== false) actions.push(name);
  }
  return actions;
}

function securityDefiner(options: unknown): boolean {
  if (!Array.isArray(options)) return false;
  return options.some((item) => {
    const def = inner(item, "DefElem");
    return !!def && String(def.defname ?? "") === "security" && boolArg(def.arg) === true;
  });
}

function grantActions(body: Node): string[] {
  const granting = body.is_grant !== false;
  const actions = [granting ? "grant" : "revoke"];
  const privs = Array.isArray(body.privileges) ? body.privileges : null;
  if (!privs || privs.length === 0) actions.push("grant_all");
  else if (privs.some((item) => {
    const priv = inner(item, "AccessPriv");
    const name = typeof priv?.priv_name === "string" ? priv.priv_name.toLowerCase() : "";
    return !name || name === "all";
  })) actions.push("grant_all");
  if (granting && Array.isArray(body.grantees) && body.grantees.some((item) => {
    const role = inner(item, "RoleSpec");
    const kind = String(role?.roletype ?? "");
    const name = String(role?.rolename ?? "").toLowerCase();
    return kind === "ROLESPEC_PUBLIC" || name === "public";
  })) actions.push("grant_public");
  return actions;
}

function dropTargets(objects: unknown, mode: "table" | "child"): TableName[] {
  if (!Array.isArray(objects)) return [];
  return objects.flatMap((item) => {
    const parts = objectNames(item);
    const target = tableFromParts(mode === "child" ? parts.slice(0, -1) : parts);
    return target ? [target] : [];
  });
}

/** DDL, routines and session locks. Null means the caller still has to read it as DML or unknown. */
function classifyPg(tag: string, body: Node): Analysis | null {
  if (tag === "TruncateStmt") {
    const relations = Array.isArray(body.relations) ? body.relations : [];
    const targets = relations.flatMap((rel) => {
      const range = inner(rel, "RangeVar");
      return range ? [tableOf(range)] : [];
    });
    const actions = body.behavior === "DROP_CASCADE" ? ["truncate", "cascade"] : ["truncate"];
    return structural("truncate", actions, targets, "table");
  }
  if (tag === "AlterTableStmt") {
    const target = relName(body.relation);
    return structural("alter", alterActions(body), target ? [target] : [], "table");
  }
  if (tag === "RenameStmt") {
    const target = relName(body.relation);
    if (String(body.renameType ?? "") === "OBJECT_SCHEMA") {
      const name = typeof body.subname === "string" ? body.subname : "";
      return structural("alter", ["rename"], name ? [{ schema: null, name }] : [], "schema");
    }
    return structural("alter", ["rename"], target ? [target] : [], target ? "table" : "global");
  }
  if (tag === "DropdbStmt") return structural("drop", ["database"], [], "global");
  if (tag === "DropStmt") {
    const type = String(body.removeType ?? "");
    const cascade = body.behavior === "DROP_CASCADE" ? ["cascade"] : [];
    if (type === "OBJECT_TABLE") return structural("drop", ["table", ...cascade], dropTargets(body.objects, "table"), "table");
    if (type === "OBJECT_VIEW" || type === "OBJECT_MATVIEW") return structural("drop", ["view", ...cascade], dropTargets(body.objects, "table"), "table");
    if (type === "OBJECT_TYPE") return structural("drop", ["type", ...cascade], [], "schema");
    if (type === "OBJECT_INDEX") {
      const targets = (Array.isArray(body.objects) ? body.objects : []).flatMap((item) => {
        const parts = objectNames(item);
        const name = parts.at(-1);
        if (!name) return [];
        return [{ schema: parts.length > 1 ? parts[parts.length - 2] : null, name }];
      });
      return structural("drop", ["index", ...cascade], targets, targets.length ? "schema" : "schema");
    }
    if (type === "OBJECT_SCHEMA") {
      const targets = (Array.isArray(body.objects) ? body.objects : []).flatMap((item) => {
        const name = sval(item) ?? objectNames(item)[0];
        return name ? [{ schema: null, name }] : [];
      });
      return structural("drop", ["schema", ...cascade], targets, "schema");
    }
    if (type === "OBJECT_POLICY") return structural("rls_policy", ["drop"], dropTargets(body.objects, "child"), "table");
    if (type === "OBJECT_TRIGGER") return structural("routine", ["drop_trigger", ...cascade], dropTargets(body.objects, "child"), "table");
    if (type === "OBJECT_FUNCTION") return structural("routine", ["drop_function", ...cascade], [], "global");
    if (type === "OBJECT_PROCEDURE") return structural("routine", ["drop_procedure", ...cascade], [], "global");
    return structural("drop", ["other", ...cascade], [], "global");
  }
  if (tag === "CreateStmt") {
    const target = relName(body.relation);
    return structural("create", ["table"], target ? [target] : [], "table");
  }
  if (tag === "IndexStmt") {
    const target = relName(body.relation);
    return structural("create", ["index"], target ? [target] : [], "table");
  }
  if (tag === "ViewStmt") {
    const target = relName(body.view);
    return structural("create", ["view"], target ? [target] : [], "table");
  }
  if (tag === "CreateSchemaStmt") {
    const name = typeof body.schemaname === "string" ? body.schemaname : "";
    return structural("create", ["schema"], name ? [{ schema: null, name }] : [], "schema");
  }
  if (tag === "CreateEnumStmt" || tag === "CreateRangeStmt" || tag === "CompositeTypeStmt" || tag === "CreateDomainStmt") {
    return structural("create", ["type"], [], "schema");
  }
  if (tag === "CreateSeqStmt") {
    const target = relName(body.sequence);
    return structural("create", ["sequence"], target ? [target] : [], "schema");
  }
  if (tag === "CreatePolicyStmt") {
    const target = relName(body.table);
    return structural("rls_policy", ["create"], target ? [target] : [], "table");
  }
  if (tag === "AlterPolicyStmt") {
    const target = relName(body.table);
    return structural("rls_policy", ["alter"], target ? [target] : [], "table");
  }
  if (tag === "GrantStmt") {
    const targets = (Array.isArray(body.objects) ? body.objects : []).flatMap((item) => {
      const rel = inner(item, "RangeVar");
      return rel ? [tableOf(rel)] : [];
    });
    return structural("grant_revoke", grantActions(body), targets, targets.length ? "table" : "global");
  }
  if (tag === "GrantRoleStmt") return structural("grant_revoke", [body.is_grant === false ? "revoke" : "grant"], [], "global");
  if (tag === "CreateRoleStmt") {
    return structural("grant_revoke", roleActions(body.stmt_type === "ROLESTMT_USER" ? "create_user" : "create_role", body.options), [], "global");
  }
  if (tag === "AlterRoleStmt") {
    return structural("grant_revoke", roleActions("alter_role", body.options), [], "global");
  }
  if (tag === "DropRoleStmt") return structural("grant_revoke", ["drop_role"], [], "global");
  if (tag === "MergeStmt") {
    const target = relName(body.relation);
    return structural("merge_replace", ["merge"], target ? [target] : [], "table");
  }
  if (tag === "DoStmt") return structural("routine", ["do"], [], "global");
  if (tag === "CallStmt") return structural("routine", ["call"], [], "global");
  if (tag === "CreateFunctionStmt") {
    const actions = [body.is_procedure === true ? "create_procedure" : "create_function"];
    if (securityDefiner(body.options)) actions.push("security_definer");
    return structural("routine", actions, [], "global");
  }
  if (tag === "AlterFunctionStmt") {
    const actions = [body.objtype === "OBJECT_PROCEDURE" ? "alter_procedure" : "alter_function"];
    if (securityDefiner(body.actions)) actions.push("security_definer");
    return structural("routine", actions, [], "global");
  }
  if (tag === "CreateTrigStmt") {
    const target = relName(body.relation);
    return structural("routine", ["create_trigger"], target ? [target] : [], "table");
  }
  if (tag === "VariableSetStmt") {
    const name = String(body.name ?? "").toLowerCase();
    const kind = String(body.kind ?? "");
    if (name === "session_replication_role") return lock("session_replication_role");
    if (name === "role" || name === "session_authorization") return lock("set_role");
    if (name === "search_path") return lock("search_path");
    const args = Array.isArray(body.args) ? body.args : [];
    if (name === "row_security") {
      return kind === "VAR_SET_VALUE" && constText(args[0])?.toLowerCase() === "on" ? { kind: "session" } : lock("row_security_off");
    }
    // Only settings that cannot change how a later statement parses, compares or
    // stores a value. standard_conforming_strings, client_encoding, TimeZone,
    // DateStyle, transaction_read_only, RESET ALL and the rest are locked.
    if (kind === "VAR_SET_MULTI" && name === "transaction") {
      const all = args.every((item) => inner(item, "DefElem")?.defname === "transaction_isolation");
      return all && args.length > 0 ? { kind: "session" } : lock("session_variable");
    }
    if (HARMLESS_PG_SETTINGS.has(name) && (kind === "VAR_SET_VALUE" || kind === "VAR_SET_DEFAULT" || kind === "VAR_RESET")) {
      return { kind: "session" };
    }
    return lock("session_variable");
  }
  if (tag === "LockStmt") return lock("lock_table");
  if (tag === "CreateExtensionStmt") return lock("create_extension");
  if (tag === "CopyStmt") return lock(body.is_program === true ? "copy_program" : "copy_file");
  return null;
}

function parseConflictUpdate(conflict: Node): ConflictUpdate {
  const infer = isObj(conflict.infer) ? conflict.infer as Node : null;
  const columns = infer && Array.isArray(infer.indexElems)
    ? infer.indexElems.flatMap((item) => {
      const elem = inner(item, "IndexElem");
      return elem && typeof elem.name === "string" && elem.name ? [elem.name] : [];
    })
    : [];
  const sets = new Map<string, Value>();
  for (const item of (conflict.targetList as unknown[]) ?? []) {
    const res = inner(item, "ResTarget");
    if (!res || typeof res.name !== "string") refuse("on_conflict_update_unverified", "Guard cannot read the ON CONFLICT DO UPDATE assignments.");
    noIndirection(res, res.name);
    sets.set(res.name, valueOf(res.val, new Set()));
  }
  return {
    columns,
    sets,
    where: isObj(conflict.whereClause) ? conflict.whereClause as Node : null,
  };
}

function rewriteConflictRefs(node: unknown, live: LiveTable, oldAlias: string, excludedAlias: string): unknown {
  if (Array.isArray(node)) return node.map((item) => rewriteConflictRefs(item, live, oldAlias, excludedAlias));
  if (!isObj(node)) return node;
  const ref = inner(node, "ColumnRef");
  if (ref) {
    const fields = strings(ref.fields);
    if (fields.length === 2 && fields[0].toLowerCase() === "excluded") {
      return { ColumnRef: { fields: [str(excludedAlias), str(fields[1])] } };
    }
    if (fields.length === 1) return { ColumnRef: { fields: [str(oldAlias), str(fields[0])] } };
    if (fields.length === 2 && (fields[0] === live.name || fields[0] === oldAlias)) {
      return { ColumnRef: { fields: [str(oldAlias), str(fields[1])] } };
    }
    if (fields.length === 3 && fields[0] === live.schema && fields[1] === live.name) {
      return { ColumnRef: { fields: [str(oldAlias), str(fields[2])] } };
    }
  }
  const out: Node = {};
  for (const [key, value] of Object.entries(node)) out[key] = rewriteConflictRefs(value, live, oldAlias, excludedAlias);
  return out;
}

/** Reads the one statement and classifies it. DML comes back with a plan the row builder understands. */
export async function analyzePg(sql: string, params: unknown[]): Promise<Analysis> {
  const statements = await parsePg(sql);
  if (statements.length === 0) throw new Denied("empty_sql", "The SQL is empty.");
  if (statements.length > 1) throw new Denied("multiple_statements", "Send one statement per check.");
  const statement = statements[0];
  const tag = tagOf(statement) ?? "";
  const body = inner(statement, tag)!;
  const state: Walk = { params: params.length, skip: new Set() };

  if (tag === "SelectStmt") {
    if (body.intoClause) {
      const into = isObj(body.intoClause) ? relName((body.intoClause as Node).rel) : null;
      return structural("create", ["table"], into ? [into] : [], "table");
    }
    try {
      walk(statement, state);
      return { kind: "read" };
    } catch {
      return { kind: "other", statement: "SELECT" };
    }
  }
  const classified = classifyPg(tag, body);
  if (classified) return classified;
  if (tag === "TransactionStmt" || tag === "VariableShowStmt") return { kind: "session" };
  if (tag !== "InsertStmt" && tag !== "UpdateStmt" && tag !== "DeleteStmt") {
    return { kind: "other", statement: tag.replace(/Stmt$/, "").toUpperCase() };
  }

  const relation = body.relation as Node;
  if (relation.catalogname) refuse("unsupported_sql", "Name tables as schema.table, without a database in front.");
  for (const name of [relation.schemaname, relation.relname, (relation.alias as Node | undefined)?.aliasname]) {
    if (typeof name === "string" && name.toLowerCase().startsWith(RESERVED_PREFIX)) refuse("reserved_name", `Names starting with ${RESERVED_PREFIX} are reserved.`);
  }
  const target = tableOf(relation);
  const alias = typeof (relation.alias as Node | undefined)?.aliasname === "string" ? String((relation.alias as Node).aliasname) : null;
  const withClause = isObj(body.withClause) ? body.withClause as Node : null;
  const rest = (fields: string[]) => fields.forEach((field) => walk(body[field], state));

  if (tag === "InsertStmt") {
    const conflict = body.onConflictClause as Node | undefined;
    const cols = Array.isArray(body.cols)
      ? body.cols.map((item) => {
        const res = inner(item, "ResTarget")!;
        noIndirection(res, String(res.name));
        return String(res.name);
      })
      : null;
    if (cols && new Set(cols).size !== cols.length) refuse("duplicate_column", "The INSERT repeats a column.");
    const select = inner(body.selectStmt, "SelectStmt");
    let rows: Value[][] | null = null;
    let source: Node | null = null;
    if (select && Array.isArray(select.valuesLists) && !select.withClause && !select.sortClause && !select.limitCount && !select.limitOffset) {
      if (select.valuesLists.length > MAX_INSERT_ROWS) refuse("too_many_rows", `Guard checks up to ${MAX_INSERT_ROWS} rows per INSERT.`);
      rows = select.valuesLists.map((list) => ((inner(list, "List")?.items as unknown[]) ?? []).map((item) => valueOf(item, state.skip)));
    } else if (select) {
      source = body.selectStmt as Node;
    } else {
      rows = [[]];
    }
    rest(["selectStmt", "onConflictClause", "returningList", "withClause"]);
    const plan: InsertPlan = {
      kind: "insert",
      relation,
      cols,
      rows,
      select: source,
      withClause,
      conflict: conflict?.action === "ONCONFLICT_UPDATE" ? parseConflictUpdate(conflict) : null,
    };
    return {
      kind: "dml",
      operation: "insert",
      target,
      conflictUpdate: conflict?.action === "ONCONFLICT_UPDATE",
      replace: false,
      plan,
      refs: unqualifiedRefs(statement),
    };
  }

  if (tag === "UpdateStmt") {
    const sets = new Map<string, Value>();
    for (const item of (body.targetList as unknown[]) ?? []) {
      const res = inner(item, "ResTarget")!;
      const column = String(res.name);
      noIndirection(res, column);
      if (sets.has(column)) refuse("duplicate_column", `The UPDATE assigns ${column} twice.`);
      let value = res.val;
      const multi = inner(value, "MultiAssignRef");
      if (multi) {
        const row = inner(multi.source, "RowExpr");
        if (!row || !Array.isArray(row.args)) refuse("unsupported_sql", "SET (a, b) = (SELECT ...) is not supported. Assign each column separately.");
        value = row.args[Number(multi.colno) - 1];
      }
      sets.set(column, valueOf(value, state.skip));
    }
    rest(["targetList", "fromClause", "whereClause", "returningList", "withClause"]);
    const plan: UpdatePlan = {
      kind: "update",
      relation,
      alias,
      sets,
      from: Array.isArray(body.fromClause) ? body.fromClause as Node[] : [],
      where: isObj(body.whereClause) ? body.whereClause as Node : null,
      withClause,
    };
    denyVolatilePgWhere(plan.where);
    denyVolatilePgWhere(plan.from);
    denyVolatilePgWhere(plan.withClause);
    return { kind: "dml", operation: "update", target, conflictUpdate: false, replace: false, plan, refs: unqualifiedRefs(statement) };
  }

  rest(["usingClause", "whereClause", "returningList", "withClause"]);
  const plan: DeletePlan = {
    kind: "delete",
    relation,
    alias,
    using: Array.isArray(body.usingClause) ? body.usingClause as Node[] : [],
    where: isObj(body.whereClause) ? body.whereClause as Node : null,
    withClause,
  };
  denyVolatilePgWhere(plan.where);
  denyVolatilePgWhere(plan.using);
  denyVolatilePgWhere(plan.withClause);
  return { kind: "dml", operation: "delete", target, conflictUpdate: false, replace: false, plan, refs: unqualifiedRefs(statement) };
}

const str = (value: string) => ({ String: { sval: value } });
const columnRef = (...fields: string[]) => ({ ColumnRef: { fields: fields.map(str) } });
const boolConst = (value: boolean) => ({ A_Const: { boolval: value ? { boolval: true } : {} } });
const nullConst = () => ({ A_Const: { isnull: true } });
const target = (name: string, val: unknown) => ({ ResTarget: { name, val } });

/** Number of columns a SELECT returns, or null when it uses * and cannot be known from the text. */
function outputs(select: Node | null): number | null {
  if (!select) return null;
  if (select.op && select.op !== "SETOP_NONE") return outputs(inner(select.larg, "SelectStmt") ?? (select.larg as Node));
  if (Array.isArray(select.valuesLists)) return ((inner(select.valuesLists[0], "List")?.items as unknown[]) ?? []).length;
  const list = Array.isArray(select.targetList) ? select.targetList : [];
  for (const item of list) {
    const ref = inner(inner(item, "ResTarget")?.val, "ColumnRef");
    if (ref && Array.isArray(ref.fields) && ref.fields.some((field) => tagOf(field) === "A_Star")) return null;
  }
  return list.length;
}

function isConstLike(node: unknown): boolean {
  const c = inner(node, "A_Const");
  if (c) return c.isnull !== true;
  if (tagOf(node) === "ParamRef") return true;
  const cast = inner(node, "TypeCast");
  return cast ? isConstLike(cast.arg) : false;
}

function conjuncts(node: Node | null, out: Node[] = []): Node[] {
  if (!node) return out;
  const bool = inner(node, "BoolExpr");
  if (bool && bool.boolop === "AND_EXPR" && Array.isArray(bool.args)) {
    for (const arg of bool.args) conjuncts(arg as Node, out);
  } else out.push(node);
  return out;
}

function pinsOf(where: Node | null, live: LiveTable, alias: string | null, alone: boolean): Set<string> {
  const pins = new Set<string>();
  const names = new Set(live.columns.map((col) => col.name));
  const columnOf = (node: unknown): string | null => {
    const ref = inner(node, "ColumnRef");
    const fields = ref ? strings(ref.fields) : [];
    if (!ref || fields.length !== (ref.fields as unknown[]).length) return null;
    let name: string | null = null;
    if (fields.length === 1 && alone) name = fields[0];
    else if (fields.length === 2 && fields[0] === (alias ?? live.name)) name = fields[1];
    else if (fields.length === 3 && !alias && fields[0] === live.schema && fields[1] === live.name) name = fields[2];
    return name && names.has(name) ? name : null;
  };
  for (const node of conjuncts(where)) {
    const expr = inner(node, "A_Expr");
    if (!expr || strings(expr.name)[0] !== "=") continue;
    if (expr.kind === "AEXPR_OP") {
      const left = columnOf(expr.lexpr);
      const right = columnOf(expr.rexpr);
      if (left && isConstLike(expr.rexpr)) pins.add(left);
      if (right && isConstLike(expr.lexpr)) pins.add(right);
    } else if (expr.kind === "AEXPR_IN") {
      const column = columnOf(expr.lexpr);
      const items = inner(expr.rexpr, "List")?.items;
      if (column && Array.isArray(items) && items.length > 0 && items.every(isConstLike)) pins.add(column);
    }
  }
  return pins;
}

function liveColumn(live: LiveTable, name: string): LiveColumn {
  const col = live.columns.find((item) => item.name === name);
  if (!col) throw new Denied("rule_stale", `Column ${live.schema}.${live.name}.${name} no longer exists.`);
  return col;
}

async function cast(value: unknown, col: LiveColumn) {
  return { TypeCast: { arg: value, typeName: await typeName(col.cast ?? "text") } };
}

async function nullOf(col: LiveColumn) {
  return { TypeCast: { arg: nullConst(), typeName: await typeName(col.cast ?? "text") } };
}

function emptyRows(params: unknown[], overrides: Partial<RowSet>): RowSet {
  return {
    sql: "",
    params,
    index: new Map(),
    hasNew: false,
    hasOld: false,
    unknown: new Set(),
    written: new Map(),
    setColumns: new Set(),
    pins: new Set(),
    cap: null,
    repeats: false,
    ...overrides,
  };
}

/** Builds the SELECT over the rows this statement would write, with only the columns the rules read. */
export async function buildPgRows(plan: PgPlan, live: LiveTable, needed: string[], params: unknown[]): Promise<RowSet> {
  return await referenceAllParams(await buildRows(plan, live, needed, params));
}

/**
 * Rows an ON CONFLICT DO UPDATE would change: existing rows whose conflict key
 * matches a VALUES row. INSERT ... SELECT and unnamed constraints fail closed.
 */
export async function buildPgConflictRows(plan: PgPlan, live: LiveTable, needed: string[], params: unknown[]): Promise<RowSet> {
  if (plan.kind !== "insert" || !plan.conflict) {
    throw new Denied("on_conflict_update_unverified", "This statement is not an ON CONFLICT DO UPDATE Guard can check.");
  }
  if (!plan.rows) {
    throw new Denied("on_conflict_update_unverified", "INSERT ... SELECT ... ON CONFLICT DO UPDATE cannot be verified in preflight.");
  }
  if (plan.conflict.columns.length === 0) {
    throw new Denied("on_conflict_update_unverified", "ON CONFLICT DO UPDATE needs a named column list so Guard can find the existing row.");
  }
  const order = plan.cols ?? live.columns.map((col) => col.name);
  for (const name of plan.conflict.columns) {
    if (!order.includes(name) && !live.columns.some((col) => col.name === name && col.isPrimaryKey)) {
      throw new Denied("on_conflict_update_unverified", `ON CONFLICT column ${name} is not in the INSERT list, so Guard cannot match the existing row.`);
    }
    if (!order.includes(name)) {
      throw new Denied("on_conflict_update_unverified", `ON CONFLICT column ${name} is not in the INSERT list, so Guard cannot match the existing row.`);
    }
  }
  const oldAlias = "__claix_old";
  const exAlias = "__claix_ex";
  const proposedCols = order;
  const valuesLists = [];
  for (const row of plan.rows) {
    if (plan.cols && row.length > 0 && row.length !== plan.cols.length) {
      throw new Denied("insert_arity", "Each VALUES row must carry one value per listed column.");
    }
    const items: unknown[] = [];
    for (let i = 0; i < proposedCols.length; i += 1) {
      const raw = i < row.length ? row[i] : null;
      const col = liveColumn(live, proposedCols[i]);
      if (raw === null || raw === "default" || raw === "unknown") items.push(await nullOf(col));
      else items.push(await cast(raw, col));
    }
    valuesLists.push({ List: { items } });
  }
  const values: Node = { valuesLists, op: "SETOP_NONE", limitOption: "LIMIT_OPTION_DEFAULT" };
  const cols = needed.map((name) => liveColumn(live, name));
  const index = new Map(needed.map((name, i) => [name, i]));
  const unknown = new Set<string>();
  const list: unknown[] = [];
  for (let i = 0; i < cols.length; i += 1) {
    const col = cols[i];
    list.push(target(`o_${i}`, columnRef(oldAlias, col.name)));
    const assigned = plan.conflict.sets.get(col.name);
    if (assigned === "default" || assigned === "unknown" || (col.generated && plan.conflict.sets.size > 0)) {
      list.push(target(`n_${i}`, await nullOf(col)), target(`u_${i}`, boolConst(true)));
      unknown.add(col.name);
    } else if (assigned) {
      list.push(target(`n_${i}`, await cast(rewriteConflictRefs(assigned, live, oldAlias, exAlias), col)));
    } else {
      list.push(target(`n_${i}`, columnRef(oldAlias, col.name)));
    }
  }
  if (list.length === 0) list.push(target("__claix_x", boolConst(true)));
  // IS NOT DISTINCT FROM: a NULLS NOT DISTINCT index makes two NULLs collide. With an
  // ordinary index it only adds rows, and rules run on a superset safely.
  const joinOn = plan.conflict.columns.map((name) => ({
    A_Expr: {
      kind: "AEXPR_NOT_DISTINCT",
      name: [str("=")],
      lexpr: columnRef(oldAlias, name),
      rexpr: columnRef(exAlias, name),
    },
  }));
  const where = joinOn.length === 1 ? joinOn[0] : { BoolExpr: { boolop: "AND_EXPR", args: joinOn } };
  const conflictWhere = plan.conflict.where
    ? rewriteConflictRefs(plan.conflict.where, live, oldAlias, exAlias)
    : null;
  const relation = clone(plan.relation);
  relation.schemaname = live.schema;
  relation.relname = live.name;
  relation.alias = { aliasname: oldAlias };
  const select: Node = {
    targetList: list,
    fromClause: [{
      JoinExpr: {
        jointype: "JOIN_INNER",
        larg: { RangeVar: relation },
        rarg: {
          RangeSubselect: {
            subquery: { SelectStmt: values },
            alias: { aliasname: exAlias, colnames: proposedCols.map(str) },
          },
        },
        quals: where,
      },
    }],
    op: "SETOP_NONE",
    limitOption: "LIMIT_OPTION_DEFAULT",
  };
  if (conflictWhere) select.whereClause = conflictWhere;
  if (plan.withClause) select.withClause = clone(plan.withClause);
  return await referenceAllParams(emptyRows(params, {
    sql: await deparse({ SelectStmt: select }),
    index,
    hasNew: true,
    hasOld: true,
    unknown,
    setColumns: new Set(plan.conflict.sets.keys()),
  }));
}

/**
 * Parameters go untyped, and PostgreSQL rejects a query that declares a parameter it
 * never uses (its type cannot be determined). The rows keep only the columns the rules
 * read, so a parameter of another column may vanish: it gets a neutral text reference.
 */
async function referenceAllParams(rows: RowSet): Promise<RowSet> {
  if (rows.params.length === 0) return rows;
  const used = new Set<number>();
  const visit = (node: unknown) => {
    if (Array.isArray(node)) return node.forEach(visit);
    if (!isObj(node)) return;
    for (const [key, value] of Object.entries(node)) {
      if (key === "ParamRef" && isObj(value)) used.add(Number(value.number));
      visit(value);
    }
  };
  visit(await parsePg(rows.sql));
  const missing = rows.params.map((_, i) => i + 1).filter((n) => !used.has(n));
  if (missing.length === 0) return rows;
  const filter = missing.map((n) => `($${n}::text IS NULL OR TRUE)`).join(" AND ");
  return { ...rows, sql: `SELECT * FROM (${rows.sql}) AS __claix_q WHERE ${filter}` };
}

async function buildRows(plan: PgPlan, live: LiveTable, needed: string[], params: unknown[]): Promise<RowSet> {
  const relation = clone(plan.relation);
  relation.schemaname = live.schema;
  relation.relname = live.name;
  const index = new Map(needed.map((name, i) => [name, i]));
  const cols = needed.map((name) => liveColumn(live, name));

  if (plan.kind === "insert") return await buildInsert(plan, live, needed, cols, index, params);

  const alias = plan.alias;
  const ref = (name: string) => alias ? columnRef(alias, name) : columnRef(live.schema, live.name, name);
  const extra = plan.kind === "update" ? plan.from : plan.using;
  const list: unknown[] = [];
  if (extra.length > 0) {
    list.push(target("__claix_toid", ref("tableoid")), target("__claix_rid", ref("ctid")));
  }
  const unknown = new Set<string>();
  for (let i = 0; i < cols.length; i += 1) {
    const col = cols[i];
    list.push(target(`o_${i}`, ref(col.name)));
    if (plan.kind !== "update") continue;
    const value = plan.sets.get(col.name);
    const recomputed = col.generated && plan.sets.size > 0;
    if (value === "default" || value === "unknown" || recomputed) {
      list.push(target(`n_${i}`, await nullOf(col)), target(`u_${i}`, boolConst(true)));
      unknown.add(col.name);
    } else {
      list.push(target(`n_${i}`, value ? await cast(value, col) : ref(col.name)));
    }
  }
  if (list.length === 0) list.push(target("__claix_x", boolConst(true)));
  const select: Node = {
    targetList: list,
    fromClause: [{ RangeVar: relation }, ...clone(extra)],
    op: "SETOP_NONE",
    limitOption: "LIMIT_OPTION_DEFAULT",
  };
  if (plan.where) select.whereClause = clone(plan.where);
  if (plan.withClause) select.withClause = clone(plan.withClause);
  let sql = await deparse({ SelectStmt: select });
  if (plan.kind === "delete" && extra.length > 0) {
    sql = `SELECT DISTINCT ON (__claix_toid, __claix_rid) * FROM (${sql}) AS __claix_d`;
  }
  return emptyRows(params, {
    sql,
    index,
    hasNew: plan.kind === "update",
    hasOld: true,
    unknown,
    setColumns: plan.kind === "update" ? new Set(plan.sets.keys()) : new Set(),
    pins: pinsOf(plan.where, live, alias, extra.length === 0),
    repeats: plan.kind === "update" && extra.length > 0,
  });
}

async function buildInsert(
  plan: InsertPlan,
  live: LiveTable,
  needed: string[],
  cols: LiveColumn[],
  index: Map<string, number>,
  params: unknown[],
): Promise<RowSet> {
  const order = plan.cols ?? live.columns.map((col) => col.name);
  for (const name of order) {
    if (!live.columns.some((col) => col.name === name)) throw new Denied("unknown_column", `Column ${name} does not exist in ${live.schema}.${live.name}.`);
  }
  const position = needed.map((name) => order.indexOf(name));

  if (plan.rows) {
    for (const row of plan.rows) {
      if (plan.cols && row.length > 0 && row.length !== plan.cols.length) {
        throw new Denied("insert_arity", "Each VALUES row must carry one value per listed column.");
      }
      if (row.length > order.length) throw new Denied("insert_arity", "VALUES carries more values than the table has columns.");
    }
    type Cell = { value: Node | null; unknown: boolean; written: boolean };
    const cells: Cell[][] = plan.rows.map((row) =>
      cols.map((col, i) => {
        const p = position[i];
        const raw = p >= 0 && p < row.length ? row[p] : null;
        if (raw === null || raw === "default") return { value: null, unknown: true, written: false };
        if (raw === "unknown") return { value: null, unknown: true, written: true };
        return { value: raw, unknown: col.generated, written: true };
      })
    );
    const unknown = new Set<string>();
    const written = new Map<string, "always" | "never" | "row">();
    cols.forEach((col, i) => {
      if (cells.some((row) => row[i].unknown)) unknown.add(col.name);
      const states = new Set(cells.map((row) => row[i].written));
      written.set(col.name, states.size > 1 ? "row" : states.has(true) ? "always" : "never");
    });
    const names: string[] = [];
    cols.forEach((col, i) => {
      names.push(`n_${i}`);
      if (unknown.has(col.name)) names.push(`u_${i}`);
      if (written.get(col.name) === "row") names.push(`w_${i}`);
    });
    if (names.length === 0) names.push("__claix_x");
    const valuesLists = [];
    for (const row of cells) {
      const items: unknown[] = [];
      for (let i = 0; i < cols.length; i += 1) {
        const cell = row[i];
        items.push(cell.value && !cell.unknown ? await cast(cell.value, cols[i]) : await nullOf(cols[i]));
        if (unknown.has(cols[i].name)) items.push(boolConst(cell.unknown));
        if (written.get(cols[i].name) === "row") items.push(boolConst(cell.written));
      }
      if (items.length === 0) items.push(boolConst(true));
      valuesLists.push({ List: { items } });
    }
    const values: Node = { valuesLists, op: "SETOP_NONE", limitOption: "LIMIT_OPTION_DEFAULT" };
    let sql = await deparse({ SelectStmt: values });
    if (plan.withClause) {
      const wrapper: Node = {
        targetList: [target("", { ColumnRef: { fields: [{ A_Star: {} }] } })],
        fromClause: [{ RangeSubselect: { subquery: { SelectStmt: values }, alias: { aliasname: "__claix_v", colnames: names.map(str) } } }],
        withClause: clone(plan.withClause),
        op: "SETOP_NONE",
        limitOption: "LIMIT_OPTION_DEFAULT",
      };
      sql = await deparse({ SelectStmt: wrapper });
    } else {
      sql = `SELECT * FROM (${sql}) AS __claix_v(${names.join(", ")})`;
    }
    return emptyRows(params, { sql, index, hasNew: true, unknown, written });
  }

  const select = clone(inner(plan.select, "SelectStmt")!);
  const arity = outputs(select);
  if (arity === null) throw new Denied("insert_select_star", "En INSERT ... SELECT nombra las columnas del SELECT en lugar de usar *.");
  if (plan.cols ? arity !== plan.cols.length : arity > order.length) {
    throw new Denied("insert_arity", "The SELECT returns a different number of columns than the INSERT lists.");
  }
  if (plan.withClause) {
    const own = isObj(select.withClause) ? select.withClause as Node : null;
    select.withClause = own
      ? { ...own, ctes: [...((plan.withClause.ctes as unknown[]) ?? []), ...((own.ctes as unknown[]) ?? [])], recursive: Boolean(own.recursive || plan.withClause.recursive) }
      : clone(plan.withClause);
  }
  const list: unknown[] = [];
  const unknown = new Set<string>();
  const written = new Map<string, "always" | "never" | "row">();
  for (let i = 0; i < cols.length; i += 1) {
    const p = position[i];
    const supplied = p >= 0 && p < arity;
    written.set(cols[i].name, supplied ? "always" : "never");
    if (supplied && !cols[i].generated) {
      list.push(target(`n_${i}`, await cast(columnRef("__claix_s", `c_${p}`), cols[i])));
    } else {
      unknown.add(cols[i].name);
      list.push(target(`n_${i}`, await nullOf(cols[i])), target(`u_${i}`, boolConst(true)));
    }
  }
  if (list.length === 0) list.push(target("__claix_x", boolConst(true)));
  const outer: Node = {
    targetList: list,
    fromClause: [{
      RangeSubselect: {
        subquery: { SelectStmt: select },
        alias: { aliasname: "__claix_s", colnames: Array.from({ length: arity }, (_, i) => str(`c_${i}`)) },
      },
    }],
    op: "SETOP_NONE",
    limitOption: "LIMIT_OPTION_DEFAULT",
  };
  return emptyRows(params, { sql: await deparse({ SelectStmt: outer }), index, hasNew: true, unknown, written });
}
