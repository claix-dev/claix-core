// Deterministic fences for schema statements a managed guard would otherwise allow.
// No database access here. The check pipeline supplies Retrieve routes, Guard
// predicates and, on PostgreSQL, pg_policies rows. Any doubt denies.

export const DDL_FORBIDDEN = "ddl_forbidden_statement";
export const DDL_BREAKS_POLICY = "ddl_breaks_active_security_policy";
export const DDL_POLICY_UNVERIFIED = "ddl_policy_unverified";

export type PolicyUse = {
  via: "retrieve" | "guard";
  id: string;
  schema: string;
  table: string;
  /** Null means the Retrieve route names the table. Guard uses always name a column. */
  column: string | null;
};

export type RlsPolicyRef = {
  schema: string;
  table: string;
  policy: string;
  /** Lowercased identifiers from qual / with_check. Null when the expression could not be read. */
  columns: string[] | null;
};

export type DdlFenceHit = { code: string; reason: string };

type Touch =
  | { kind: "weaken_rls"; schema: string | null; table: string }
  | { kind: "drop_policy"; schema: string | null; table: string }
  | { kind: "drop_object"; schema: string | null; table: string }
  | { kind: "rename_object"; schema: string | null; table: string }
  | { kind: "drop_column" | "rename_column" | "alter_column"; schema: string | null; table: string; column: string }
  | { kind: "schema_grant"; schema: string | null; table: string }
  | { kind: "grant_public"; schema: string | null; table: string }
  | { kind: "security_definer"; schema: string | null; table: string };

const ID = String.raw`(?:"[^"]+"|` + "`[^`]+`" + String.raw`|\[[^\]]+\]|[A-Za-z_][\w$]*)`;
const QNAME = `${ID}(?:\\s*\\.\\s*${ID})?`;

const FORBIDDEN: { re: RegExp; reason: string }[] = [
  { re: /\balter\s+system\b/i, reason: "ALTER SYSTEM changes server configuration." },
  { re: /\b(?:create|alter|drop)\s+database\b/i, reason: "CREATE, ALTER or DROP DATABASE is cluster administration." },
  { re: /\b(?:create|alter|drop)\s+tablespace\b/i, reason: "TABLESPACE statements change storage." },
  { re: /\bset\s+global\b/i, reason: "SET GLOBAL changes server configuration." },
  { re: /\bsp_configure\b/i, reason: "sp_configure changes server configuration." },
  { re: /\b(?:attach|detach)\s+database\b/i, reason: "ATTACH or DETACH DATABASE changes the database file set." },
  { re: /(?:^|;)\s*vacuum\b/i, reason: "VACUUM is maintenance and is not a transactional schema change." },
  { re: /(?:^|;)\s*cluster\b/i, reason: "CLUSTER rewrites a table outside a normal schema change." },
  { re: /\bcluster\s+on\b/i, reason: "CLUSTER rewrites a table outside a normal schema change." },
  { re: /(?:^|;)\s*reindex\b/i, reason: "REINDEX is maintenance and can run outside a transaction." },
  { re: /\bset\s+persist\b/i, reason: "SET PERSIST changes server configuration." },
  { re: /\bshutdown\b/i, reason: "SHUTDOWN stops the server." },
  { re: /\b(?:create|alter|drop)\s+(?:role|user|login)\b/i, reason: "Role, user and login statements change privileges." },
  { re: /\bwith\s+(?:grant|admin)\s+option\b/i, reason: "WITH GRANT OPTION and WITH ADMIN OPTION escalate privileges." },
  { re: /\balter\s+default\s+privileges\b/i, reason: "ALTER DEFAULT PRIVILEGES changes privileges." },
  { re: /\bowner\s+to\b/i, reason: "OWNER TO changes object ownership." },
  { re: /\bsecurity\s+label\b/i, reason: "SECURITY LABEL changes security labels." },
  { re: /\b(?:create|alter|drop)\s+extension\b/i, reason: "Extension statements load server code." },
  { re: /\bevent\s+trigger\b/i, reason: "Event triggers run code on DDL." },
  { re: /\bforeign\s+data\s+wrapper\b/i, reason: "Foreign data wrappers open another data source." },
  { re: /\b(?:create|alter|drop)\s+server\b/i, reason: "CREATE SERVER opens a foreign server." },
  { re: /\buser\s+mapping\b/i, reason: "USER MAPPING stores credentials for a foreign server." },
  { re: /\bcopy\b[\s\S]{0,800}\b(?:from|to)\s+program\b/i, reason: "COPY ... PROGRAM runs an external program." },
  { re: /\bexternal\s+name\b/i, reason: "EXTERNAL NAME loads a binary routine." },
  { re: /\bcreate\s+assembly\b/i, reason: "CREATE ASSEMBLY loads a CLR binary." },
  { re: /\bsoname\b/i, reason: "SONAME loads a shared library." },
  { re: /\binto\s+(?:outfile|dumpfile)\b/i, reason: "INTO OUTFILE and INTO DUMPFILE write files on the server." },
  { re: /\bload\s+data\s+local\b/i, reason: "LOAD DATA LOCAL reads a client file." },
  { re: /\bxp_cmdshell\b/i, reason: "xp_cmdshell runs an operating-system command." },
];

const SQL_WORDS = new Set(
  "select from where and or not null true false as in is on join using case when then else end cast current_user current_setting session_user now public pg_catalog text int integer bigint boolean numeric uuid exists between like ilike similar to any all some".split(" "),
);

/** Strip comments and literals so a forbidden word inside a string is not a statement. */
export function scrubDdl(sql: string): string {
  return sql
    .replace(/\/\*[\s\S]*?\*\//g, " ")
    .replace(/--[^\n]*/g, " ")
    .replace(/'(?:''|[^'])*'/g, "''")
    .replace(/\$([A-Za-z0-9_]*)\$[\s\S]*?\$\1\$/g, "''")
    .replace(/\s+/g, " ")
    .trim();
}

/** CREATE/DROP INDEX CONCURRENTLY cannot run inside BEGIN. Later steps execute it in autocommit. */
export function nonTransactionalDdl(sql: string): boolean {
  const text = scrubDdl(sql);
  return /\b(?:create\s+(?:unique\s+)?index|drop\s+index)\s+concurrently\b/i.test(text)
    || (/\bconcurrently\b/i.test(text) && /\b(?:create|drop)\s+(?:unique\s+)?index\b/i.test(text));
}

function unsafeLanguage(text: string): string | null {
  const match = /\blanguage\s+['"]?([a-z_][a-z0-9_]*)/i.exec(text);
  if (!match) return null;
  const language = match[1].toLowerCase();
  if (language === "sql" || language === "plpgsql") return null;
  return language;
}

function roleMembershipGrant(text: string): boolean {
  if (!/^\s*(?:grant|revoke)\b/i.test(text)) return false;
  if (/\bon\b/i.test(text)) return false;
  return /^\s*grant\b[\s\S]+\bto\b/i.test(text) || /^\s*revoke\b[\s\S]+\bfrom\b/i.test(text);
}

export function ddlForbiddenStatement(sql: string): DdlFenceHit | null {
  const text = scrubDdl(sql);
  for (const item of FORBIDDEN) {
    if (item.re.test(text)) return { code: DDL_FORBIDDEN, reason: item.reason };
  }
  const language = unsafeLanguage(text);
  if (language) return { code: DDL_FORBIDDEN, reason: `LANGUAGE ${language} can run code outside SQL.` };
  if (roleMembershipGrant(text)) return { code: DDL_FORBIDDEN, reason: "GRANT or REVOKE of role membership escalates privileges." };
  if (/^\s*(?:create|alter)\s+(?:role|user|login)\b/i.test(text) && /\b(?:superuser|bypassrls|createdb|createrole|replication)\b/i.test(text)) {
    return { code: DDL_FORBIDDEN, reason: "This statement grants a server privilege attribute." };
  }
  return null;
}

function unquoteIdent(token: string): string {
  const t = token.trim();
  if (t.length >= 2 && ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("`") && t.endsWith("`")) || (t.startsWith("[") && t.endsWith("]")))) {
    return t.slice(1, -1).replace(/""/g, '"');
  }
  return t;
}

function parseQualified(raw: string): { schema: string | null; table: string } {
  const parts = raw.split(".").map((part) => unquoteIdent(part)).filter(Boolean);
  if (parts.length >= 2) return { schema: parts[parts.length - 2], table: parts[parts.length - 1] };
  return { schema: null, table: parts[0] ?? "" };
}

function splitComma(rest: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < rest.length; i++) {
    const c = rest[i];
    if (c === "(") depth++;
    else if (c === ")") depth = Math.max(0, depth - 1);
    else if (c === "," && depth === 0) {
      out.push(rest.slice(start, i).trim());
      start = i + 1;
    }
  }
  out.push(rest.slice(start).trim());
  return out.filter(Boolean);
}

function columnMatch(clause: string, re: RegExp): string | null {
  const match = re.exec(clause);
  return match?.[1] ? unquoteIdent(match[1]) : null;
}

/** SECURITY DEFINER, a foreign DEFINER, or EXECUTE AS can bypass the agent role. */
export function routinePrivilegeEscalation(sql: string): string | null {
  const text = scrubDdl(sql);
  if (/\bsecurity\s+definer\b/i.test(text) || /\bsql\s+security\s+definer\b/i.test(text)) return "SECURITY DEFINER";
  const definer = /\bdefiner\s*=\s*([^\s]+)/i.exec(text);
  if (definer && !/^current_user\b/i.test(definer[1].replace(/['"`]/g, ""))) return `DEFINER = ${definer[1]}`;
  if (/\bexecute\s+as\b/i.test(text)) return "EXECUTE AS";
  return null;
}

function schemaTouches(sql: string, analysis: { operation: string; actions: string[]; targets: { schema: string | null; name: string }[] }): Touch[] {
  const text = scrubDdl(sql);
  const touches: Touch[] = [];
  const dropTable = new RegExp(String.raw`\bdrop\s+table\s+(?:if\s+exists\s+)?(${QNAME}(?:\s*,\s*${QNAME})*)`, "i").exec(text);
  if (dropTable) {
    for (const part of dropTable[1].split(",")) touches.push({ kind: "drop_object", ...parseQualified(part) });
  }
  const truncate = new RegExp(String.raw`\btruncate\s+(?:table\s+)?(?:only\s+)?(${QNAME}(?:\s*,\s*${QNAME})*)`, "i").exec(text);
  if (truncate) {
    for (const part of truncate[1].split(",")) touches.push({ kind: "drop_object", ...parseQualified(part) });
  }
  const dropIndex = new RegExp(String.raw`\bdrop\s+index\s+(?:concurrently\s+)?(?:if\s+exists\s+)?(${QNAME}(?:\s*,\s*${QNAME})*)`, "i").exec(text);
  if (dropIndex) {
    for (const part of dropIndex[1].split(",")) touches.push({ kind: "drop_object", ...parseQualified(part) });
  }
  const schemaGrant = new RegExp(String.raw`\b(?:grant|revoke)\b[\s\S]*\bon\s+all\s+(?:tables|sequences|functions|routines|procedures)\s+in\s+schema\s+(${QNAME})`, "i").exec(text);
  if (schemaGrant) {
    const named = parseQualified(schemaGrant[1]);
    touches.push({ kind: "schema_grant", schema: named.schema ?? named.table, table: "*" });
  }
  if (/^\s*grant\b[\s\S]*\bto\s+public\b/i.test(text)) touches.push({ kind: "grant_public", schema: null, table: "*" });
  const definer = routinePrivilegeEscalation(text);
  if (definer) touches.push({ kind: "security_definer", schema: null, table: definer });
  const dropView = new RegExp(String.raw`\bdrop\s+view\s+(?:if\s+exists\s+)?(${QNAME}(?:\s*,\s*${QNAME})*)`, "i").exec(text);
  if (dropView) {
    for (const part of dropView[1].split(",")) touches.push({ kind: "drop_object", ...parseQualified(part) });
  }
  const renameTable = new RegExp(String.raw`\brename\s+table\s+(${QNAME})\s+to\b`, "i").exec(text);
  if (renameTable) touches.push({ kind: "rename_object", ...parseQualified(renameTable[1]) });
  const dropPolicy = new RegExp(String.raw`\bdrop\s+policy\s+(?:if\s+exists\s+)?${ID}\s+on\s+(${QNAME})`, "i").exec(text);
  if (dropPolicy) touches.push({ kind: "drop_policy", ...parseQualified(dropPolicy[1]) });
  const alterPolicy = new RegExp(String.raw`\balter\s+policy\s+${ID}\s+on\s+(${QNAME})`, "i").exec(text);
  if (alterPolicy) touches.push({ kind: "drop_policy", ...parseQualified(alterPolicy[1]) });
  const revoked = new RegExp(String.raw`\brevoke\b[\s\S]*\bon\s+(?:table\s+|function\s+|procedure\s+|sequence\s+|schema\s+)?(${QNAME})`, "i").exec(text);
  if (revoked) touches.push({ kind: "drop_object", ...parseQualified(revoked[1]) });

  const alter = new RegExp(String.raw`\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(${QNAME})\s+([\s\S]*)$`, "i").exec(text);
  if (alter) {
    const target = parseQualified(alter[1]);
    for (const clause of splitComma(alter[2])) {
      if (/^disable\s+row\s+level\s+security\b/i.test(clause) || /^no\s+force\s+row\s+level\s+security\b/i.test(clause)) {
        touches.push({ kind: "weaken_rls", ...target });
        continue;
      }
      if (/^rename\s+to\b/i.test(clause)) {
        touches.push({ kind: "rename_object", ...target });
        continue;
      }
      const renamed = columnMatch(clause, new RegExp(String.raw`^rename\s+column\s+(${ID})\s+to\b`, "i"))
        ?? columnMatch(clause, new RegExp(String.raw`^rename\s+(?!to\b)(${ID})\s+to\b`, "i"));
      if (renamed) {
        touches.push({ kind: "rename_column", ...target, column: renamed });
        continue;
      }
      const dropped = columnMatch(clause, new RegExp(String.raw`^drop\s+column\s+(?:if\s+exists\s+)?(${ID})\b`, "i"))
        ?? (/^drop\s+(?!constraint\b|index\b|primary\b|unique\b|foreign\b|check\b)/i.test(clause)
          ? columnMatch(clause, new RegExp(String.raw`^drop\s+(${ID})\b`, "i"))
          : null);
      if (dropped) {
        touches.push({ kind: "drop_column", ...target, column: dropped });
        continue;
      }
      const altered = columnMatch(clause, new RegExp(String.raw`^alter\s+column\s+(${ID})\b`, "i"))
        ?? columnMatch(clause, new RegExp(String.raw`^(?:modify|change)\s+(?:column\s+)?(${ID})\b`, "i"));
      if (altered) touches.push({ kind: "alter_column", ...target, column: altered });
    }
  }

  const first = analysis.targets[0];
  if (first && (analysis.actions.includes("disable_rls") || analysis.actions.includes("no_force_rls")) && !touches.some((touch) => touch.kind === "weaken_rls")) {
    touches.push({ kind: "weaken_rls", schema: first.schema, table: first.name });
  }
  if ((analysis.operation === "drop" || analysis.operation === "truncate") && !touches.some((touch) => touch.kind === "drop_object")) {
    for (const target of analysis.targets) touches.push({ kind: "drop_object", schema: target.schema, table: target.name });
  }
  if (analysis.actions.includes("drop_column") && !touches.some((touch) => touch.kind === "drop_column")) {
    for (const target of analysis.targets) touches.push({ kind: "drop_column", schema: target.schema, table: target.name, column: "" });
  }
  if (analysis.actions.includes("rename") && !touches.some((touch) => touch.kind === "rename_column" || touch.kind === "rename_object")) {
    for (const target of analysis.targets) touches.push({ kind: "rename_object", schema: target.schema, table: target.name });
  }
  if (analysis.operation === "rls_policy" && analysis.actions.some((action) => action === "drop" || action === "alter") && !touches.some((touch) => touch.kind === "drop_policy")) {
    for (const target of analysis.targets) touches.push({ kind: "drop_policy", schema: target.schema, table: target.name });
  }
  return touches;
}

function qualify(schema: string | null, table: string, defaultSchema: string): { schema: string; table: string } {
  return { schema: (schema ?? defaultSchema).toLowerCase(), table: table.toLowerCase() };
}

function sameTable(use: PolicyUse, schema: string, table: string): boolean {
  if (use.table === "*") return true;
  const useTable = use.table.toLowerCase();
  const useSchema = use.schema.toLowerCase();
  if (useTable !== table) return false;
  return useSchema === schema || useSchema === "" || schema === "";
}

function labelOf(schema: string, table: string): string {
  return `${schema}.${table}`;
}

export function breaksActiveSecurityPolicy(input: {
  sql: string;
  analysis: { operation: string; actions: string[]; targets: { schema: string | null; name: string }[] };
  defaultSchema: string;
  uses: PolicyUse[];
  rls: RlsPolicyRef[];
  selfGuardIds: string[];
  allowMutation?: boolean;
}): DdlFenceHit | null {
  const impact = securityPolicyImpact(input);
  if (input.allowMutation) return null;
  return impact;
}

/** Reasons a schema change would weaken an active policy. Empty when the statement only hardens. */
export function securityPolicyImpact(input: {
  sql: string;
  analysis: { operation: string; actions: string[]; targets: { schema: string | null; name: string }[] };
  defaultSchema: string;
  uses: PolicyUse[];
  rls: RlsPolicyRef[];
  selfGuardIds: string[];
}): DdlFenceHit | null {
  const self = new Set(input.selfGuardIds);
  for (const touch of schemaTouches(input.sql, input.analysis)) {
    const named = qualify(touch.schema, touch.table, input.defaultSchema);
    const tableLabel = labelOf(named.schema, named.table);
    if (touch.kind === "weaken_rls") {
      return { code: DDL_BREAKS_POLICY, reason: `Disabling row level security on ${tableLabel} breaks an active security control.` };
    }
    if (touch.kind === "security_definer") {
      return { code: DDL_BREAKS_POLICY, reason: `${touch.table} can run with privileges beyond the agent role.` };
    }
    if (touch.kind === "grant_public") {
      return { code: DDL_BREAKS_POLICY, reason: "GRANT TO PUBLIC widens access beyond the configured roles." };
    }
    if (touch.kind === "schema_grant") {
      const schema = (touch.schema ?? input.defaultSchema).toLowerCase();
      const retrieve = input.uses.find((use) => use.via === "retrieve" && (use.schema.toLowerCase() === schema || use.schema === "" || schema === ""));
      const policy = input.rls.find((item) => item.schema.toLowerCase() === schema || item.schema === "" || schema === "");
      if (retrieve) return { code: DDL_BREAKS_POLICY, reason: `Route ${retrieve.id} reads schema ${schema}, so GRANT or REVOKE on ALL objects in that schema needs an explicit object list.` };
      if (policy) return { code: DDL_BREAKS_POLICY, reason: `Policy ${policy.policy} protects schema ${schema}, so GRANT or REVOKE on ALL objects in that schema needs an explicit object list.` };
      continue;
    }
    const retrieve = input.uses.find((use) => use.via === "retrieve" && sameTable(use, named.schema, named.table));
    const policies = input.rls.filter((policy) => policy.table.toLowerCase() === named.table && (policy.schema.toLowerCase() === named.schema || policy.schema === "" || named.schema === ""));
    if (touch.kind === "drop_policy") {
      if (retrieve) {
        return { code: DDL_BREAKS_POLICY, reason: `Route ${retrieve.id} reads ${tableLabel}, so this policy change is denied.` };
      }
      if (policies[0]) {
        return { code: DDL_BREAKS_POLICY, reason: `Policy ${policies[0].policy} protects ${tableLabel}.` };
      }
      continue;
    }
    if (touch.kind === "drop_object" || touch.kind === "rename_object") {
      if (retrieve) {
        return { code: DDL_BREAKS_POLICY, reason: `Route ${retrieve.id} reads ${tableLabel}.` };
      }
      if (policies[0]) {
        return { code: DDL_BREAKS_POLICY, reason: `Policy ${policies[0].policy} protects ${tableLabel}.` };
      }
      continue;
    }
    if (!touch.column) {
      return { code: DDL_POLICY_UNVERIFIED, reason: `Guard could not read which column this statement changes on ${tableLabel}.` };
    }
    const column = touch.column.toLowerCase();
    const columnUse = input.uses.find((use) =>
      use.column
      && use.column.toLowerCase() === column
      && sameTable(use, named.schema, named.table)
      && !(use.via === "guard" && self.has(use.id))
    );
    if (columnUse) {
      const who = columnUse.via === "retrieve" ? `Route ${columnUse.id}` : `Guard ${columnUse.id}`;
      return { code: DDL_BREAKS_POLICY, reason: `${who} uses ${tableLabel}.${columnUse.column}.` };
    }
    for (const policy of policies) {
      if (policy.columns === null || policy.columns.includes(column)) {
        return { code: DDL_BREAKS_POLICY, reason: `Policy ${policy.policy} on ${tableLabel} references ${touch.column}.` };
      }
    }
  }
  return null;
}

export function evaluateManagedDdl(input: {
  sql: string;
  analysis: { operation: string; actions: string[]; targets: { schema: string | null; name: string }[] };
  defaultSchema: string;
  uses: PolicyUse[];
  rls: RlsPolicyRef[];
  selfGuardIds: string[];
  allowMutation?: boolean;
}): DdlFenceHit | null {
  return ddlForbiddenStatement(input.sql) ?? breaksActiveSecurityPolicy(input);
}

/** PostgreSQL catalog read is required only when the statement can destroy a live policy reference. */
export function managedDdlNeedsRlsCatalog(sql: string, analysis: { operation: string; actions: string[] }): boolean {
  if (ddlForbiddenStatement(sql)) return false;
  if (analysis.actions.includes("disable_rls") || analysis.actions.includes("no_force_rls")) return false;
  if (analysis.operation === "drop" && analysis.actions.some((action) => action === "table" || action === "view")) return true;
  if (analysis.operation === "rls_policy" && analysis.actions.some((action) => action === "drop" || action === "alter")) return true;
  if (analysis.actions.some((action) => action === "drop_column" || action === "rename" || action === "alter_column_type")) return true;
  if (/\bon\s+all\s+(?:tables|sequences|functions|routines|procedures)\s+in\s+schema\b/i.test(scrubDdl(sql))) return true;
  return /\brename\s+(?:table|column)\b/i.test(scrubDdl(sql));
}

function columnsIn(expr: unknown, out: Set<string>) {
  if (Array.isArray(expr)) {
    for (const item of expr) columnsIn(item, out);
    return;
  }
  if (!expr || typeof expr !== "object") return;
  const node = expr as Record<string, unknown>;
  if (typeof node.column === "string") out.add(node.column);
  if (Array.isArray(node.columns)) {
    for (const column of node.columns) if (typeof column === "string") out.add(column);
  }
  for (const value of Object.values(node)) columnsIn(value, out);
}

function qualifyName(name: string, fallback: string): { schema: string; table: string } {
  const clean = name.replace(/["`[\]]/g, "");
  const dot = clean.indexOf(".");
  if (dot < 0) return { schema: fallback, table: clean };
  return { schema: clean.slice(0, dot), table: clean.slice(dot + 1) };
}

export function collectPolicyUses(input: {
  defaultSchema: string;
  routes: { name: string; tables: { name: string; columns: string[] }[] }[];
  guards: { name: string; rules: { applies_to: string[]; deny_when: unknown; needs_approval_when?: unknown }[] }[];
  tenantColumns?: { routeId: string; schema: string; table: string; column: string }[];
}): PolicyUse[] {
  const uses: PolicyUse[] = [];
  for (const route of input.routes) {
    for (const table of route.tables) {
      const named = qualifyName(table.name, input.defaultSchema);
      uses.push({ via: "retrieve", id: route.name, schema: named.schema, table: named.table, column: null });
      for (const column of table.columns) {
        uses.push({ via: "retrieve", id: route.name, schema: named.schema, table: named.table, column });
      }
    }
  }
  for (const tenant of input.tenantColumns ?? []) {
    uses.push({ via: "retrieve", id: tenant.routeId, schema: tenant.schema, table: tenant.table, column: tenant.column });
  }
  for (const guard of input.guards) {
    for (const rule of guard.rules) {
      const columns = new Set<string>();
      columnsIn(rule.deny_when, columns);
      columnsIn(rule.needs_approval_when, columns);
      if (columns.size === 0) continue;
      for (const name of rule.applies_to) {
        const named = name === "*" ? { schema: "*", table: "*" } : qualifyName(name, input.defaultSchema);
        for (const column of columns) {
          uses.push({ via: "guard", id: guard.name, schema: named.schema, table: named.table, column });
        }
      }
    }
  }
  return uses;
}

function policyColumns(qual: unknown, withCheck: unknown): string[] | null {
  const parts = [qual, withCheck];
  if (parts.some((part) => part !== null && part !== undefined && typeof part !== "string")) return null;
  const words = new Set<string>();
  for (const part of parts) {
    if (typeof part !== "string" || !part.trim()) continue;
    for (const match of part.matchAll(/\b[A-Za-z_][A-Za-z0-9_]*\b/g)) {
      const word = match[0].toLowerCase();
      if (!SQL_WORDS.has(word)) words.add(word);
    }
  }
  return [...words];
}

export function rlsPoliciesFromRows(rows: Record<string, unknown>[]): RlsPolicyRef[] {
  return rows.map((row) => ({
    schema: String(row.schemaname ?? row.schema ?? ""),
    table: String(row.tablename ?? row.table ?? ""),
    policy: String(row.policyname ?? row.policy ?? ""),
    columns: policyColumns(row.qual, row.with_check ?? row.withCheck),
  }));
}
