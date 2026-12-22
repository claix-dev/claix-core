// Parser for MySQL / MariaDB `SHOW GRANTS` output. Pure: no driver, no filesystem.
// SHOW GRANTS is the only view that shows schema-wide grants (`shop`.*) and the
// grants of active roles; information_schema privilege tables stay empty for those.

export type GrantScope =
  | { level: "global" }
  | { level: "schema"; schema: string }
  | { level: "table"; schema: string; table: string };

export type ParsedGrant = {
  scope: GrantScope;
  /** Upper-case privilege names, e.g. `SELECT`, `CREATE ROUTINE`, `ALL PRIVILEGES`. */
  privileges: string[];
  /** Column lists per privilege, e.g. UPDATE (`status`, `notes`). */
  columns: Record<string, string[]>;
  grantOption: boolean;
};

export type ParsedGrants = {
  grants: ParsedGrant[];
  /** Roles granted to the account (`GRANT `reader` TO ...`). */
  roles: string[];
  /** Lines that could not be parsed. */
  unparsed: string[];
};

/** Reads one backtick-quoted or bare token starting at `i`. Returns the value and the next index. */
function readName(text: string, i: number): { value: string; next: number } | null {
  while (text[i] === " ") i++;
  if (text[i] === "`") {
    let out = "";
    i++;
    while (i < text.length) {
      if (text[i] === "`") {
        if (text[i + 1] === "`") {
          out += "`";
          i += 2;
          continue;
        }
        return { value: out, next: i + 1 };
      }
      out += text[i++];
    }
    return null;
  }
  const start = i;
  while (i < text.length && !/[\s.,()]/.test(text[i])) i++;
  return i > start ? { value: text.slice(start, i), next: i } : null;
}

function skipSpaces(text: string, i: number): number {
  while (text[i] === " ") i++;
  return i;
}

/** Splits a privilege list on commas that are not inside parentheses. */
function splitPrivileges(text: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let current = "";
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === "`") quoted = !quoted;
    if (!quoted && ch === "(") depth++;
    if (!quoted && ch === ")") depth--;
    if (!quoted && depth === 0 && ch === ",") {
      out.push(current.trim());
      current = "";
      continue;
    }
    current += ch;
  }
  if (current.trim()) out.push(current.trim());
  return out;
}

function parseColumns(text: string): string[] | null {
  const open = text.indexOf("(");
  if (open < 0) return null;
  const inner = text.slice(open + 1, text.lastIndexOf(")"));
  const columns: string[] = [];
  let i = 0;
  while (i < inner.length) {
    i = skipSpaces(inner, i);
    if (inner[i] === ",") {
      i++;
      continue;
    }
    const name = readName(inner, i);
    if (!name) break;
    columns.push(name.value);
    i = name.next;
  }
  return columns;
}

function parseScope(text: string, i: number, defaultSchema: string): { scope: GrantScope; next: number } | null {
  i = skipSpaces(text, i);
  let first: string;
  if (text[i] === "*") {
    first = "*";
    i++;
  } else {
    const name = readName(text, i);
    if (!name) return null;
    first = name.value;
    i = name.next;
  }
  i = skipSpaces(text, i);
  if (text[i] !== ".") return null;
  i = skipSpaces(text, i + 1);
  let second: string;
  if (text[i] === "*") {
    second = "*";
    i++;
  } else {
    const name = readName(text, i);
    if (!name) return null;
    second = name.value;
    i = name.next;
  }
  if (first === "*" && second === "*") return { scope: { level: "global" }, next: i };
  if (second === "*") return { scope: { level: "schema", schema: first }, next: i };
  // `tbl` alone (rare) resolves to the current database.
  return { scope: { level: "table", schema: first === "*" ? defaultSchema : first, table: second }, next: i };
}

/** Finds ` ON ` outside quotes, searching from the right (the TO clause is last). */
function indexOfOn(line: string): number {
  let quoted = false;
  let found = -1;
  for (let i = 0; i < line.length - 3; i++) {
    if (line[i] === "`") quoted = !quoted;
    if (!quoted && line.slice(i, i + 4).toUpperCase() === " ON ") found = i;
  }
  return found;
}

export function parseGrantLine(line: string, defaultSchema = ""): ParsedGrant | { role: string } | null {
  const text = line.trim().replace(/;$/, "");
  if (!/^GRANT\s/i.test(text)) return null;
  const on = indexOfOn(text);
  if (on < 0) {
    // Role grant: GRANT `role`@`%`, `other` TO `user`@`%`
    const to = text.search(/\sTO\s/i);
    if (to < 0) return null;
    const list = text.slice(6, to);
    const first = readName(list, 0);
    return first ? { role: first.value } : null;
  }
  const privilegeText = text.slice(6, on).trim();
  const scope = parseScope(text, on + 4, defaultSchema);
  if (!scope) return null;
  const privileges: string[] = [];
  const columns: Record<string, string[]> = {};
  for (const item of splitPrivileges(privilegeText)) {
    const paren = item.indexOf("(");
    const name = (paren < 0 ? item : item.slice(0, paren)).trim().replace(/\s+/g, " ").toUpperCase();
    if (!name) continue;
    privileges.push(name);
    const cols = paren < 0 ? null : parseColumns(item);
    if (cols) columns[name] = [...(columns[name] ?? []), ...cols];
  }
  return {
    scope: scope.scope,
    privileges,
    columns,
    grantOption: /WITH GRANT OPTION/i.test(text.slice(scope.next)),
  };
}

export function parseShowGrants(lines: string[], defaultSchema = ""): ParsedGrants {
  const out: ParsedGrants = { grants: [], roles: [], unparsed: [] };
  for (const line of lines) {
    const parsed = parseGrantLine(line, defaultSchema);
    if (!parsed) out.unparsed.push(line);
    else if ("role" in parsed) out.roles.push(parsed.role);
    else out.grants.push(parsed);
  }
  return out;
}

const TABLE_PRIVILEGES = new Set(["SELECT", "INSERT", "UPDATE", "DELETE"]);

function grantCovers(grant: ParsedGrant, schema: string, table: string, fold: boolean): boolean {
  const same = (a: string, b: string) => (fold ? a.toLowerCase() === b.toLowerCase() : a === b);
  if (grant.scope.level === "global") return true;
  if (grant.scope.level === "schema") return same(grant.scope.schema, schema);
  return same(grant.scope.schema, schema) && same(grant.scope.table, table);
}

/** Table-wide privilege: held at global, schema or table level without a column list. */
export function hasTablePrivilege(parsed: ParsedGrants, schema: string, table: string, privilege: string, fold = false): boolean {
  const want = privilege.toUpperCase();
  return parsed.grants.some((grant) =>
    grantCovers(grant, schema, table, fold) &&
    (grant.privileges.includes("ALL PRIVILEGES") || grant.privileges.includes("ALL") ||
      (grant.privileges.includes(want) && !(grant.scope.level === "table" && grant.columns[want]))));
}

/** Any privilege at all on the table, column grants included. */
export function hasAnyPrivilege(parsed: ParsedGrants, schema: string, table: string, privilege: string, fold = false): boolean {
  const want = privilege.toUpperCase();
  return parsed.grants.some((grant) =>
    grantCovers(grant, schema, table, fold) &&
    (grant.privileges.includes("ALL PRIVILEGES") || grant.privileges.includes("ALL") || grant.privileges.includes(want)));
}

/** Column privilege: table-wide, or listed in a column grant on that table. */
export function hasColumnPrivilege(
  parsed: ParsedGrants,
  schema: string,
  table: string,
  column: string,
  privilege: string,
  fold = false,
): boolean {
  if (hasTablePrivilege(parsed, schema, table, privilege, fold)) return true;
  const want = privilege.toUpperCase();
  if (!TABLE_PRIVILEGES.has(want)) return false;
  return parsed.grants.some((grant) =>
    grant.scope.level === "table" && grantCovers(grant, schema, table, fold) &&
    (grant.columns[want] ?? []).some((name) => name.toLowerCase() === column.toLowerCase()));
}

/** Columns named in column-level grants (not table-wide). */
export function columnGrants(parsed: ParsedGrants, schema: string, table: string, privilege: string): string[] {
  const want = privilege.toUpperCase();
  return parsed.grants
    .filter((grant) => grant.scope.level === "table" && grantCovers(grant, schema, table, false))
    .flatMap((grant) => grant.columns[want] ?? []);
}

export function hasGlobalPrivilege(parsed: ParsedGrants, privilege: string): boolean {
  const want = privilege.toUpperCase();
  return parsed.grants.some((grant) =>
    grant.scope.level === "global" &&
    (grant.privileges.includes("ALL PRIVILEGES") || grant.privileges.includes("ALL") || grant.privileges.includes(want)));
}

/** Any write privilege anywhere, for the hygiene summary. */
export function writeGrants(parsed: ParsedGrants): ParsedGrant[] {
  return parsed.grants.filter((grant) =>
    grant.privileges.includes("ALL PRIVILEGES") || grant.privileges.includes("ALL") ||
    grant.privileges.some((name) => name === "INSERT" || name === "UPDATE" || name === "DELETE"));
}
