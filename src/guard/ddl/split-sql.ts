// Split a stored inverse into statements without breaking quoted text,
// dollar quotes, or BEGIN/END bodies. Apply runs the result one statement
// at a time on a session with multipleStatements disabled.

export function splitSqlStatements(sql: string): string[] {
  const statements: string[] = [];
  let current = "";
  let i = 0;
  let beginDepth = 0;
  const push = () => {
    const text = current.trim().replace(/;+\s*$/, "");
    if (text) statements.push(text);
    current = "";
  };
  while (i < sql.length) {
    const ch = sql[i];
    const next = sql[i + 1] ?? "";
    if (ch === "-" && next === "-") {
      const end = sql.indexOf("\n", i);
      current += end < 0 ? sql.slice(i) : sql.slice(i, end + 1);
      i = end < 0 ? sql.length : end + 1;
      continue;
    }
    if (ch === "/" && next === "*") {
      const end = sql.indexOf("*/", i + 2);
      current += end < 0 ? sql.slice(i) : sql.slice(i, end + 2);
      i = end < 0 ? sql.length : end + 2;
      continue;
    }
    if (ch === "'" || ch === "\"" || ch === "`") {
      const quote = ch;
      current += ch;
      i += 1;
      while (i < sql.length) {
        current += sql[i];
        if (sql[i] === quote) {
          if (sql[i + 1] === quote) {
            current += sql[i + 1];
            i += 2;
            continue;
          }
          i += 1;
          break;
        }
        if (sql[i] === "\\" && quote === "'" && i + 1 < sql.length) {
          current += sql[i + 1];
          i += 2;
          continue;
        }
        i += 1;
      }
      continue;
    }
    if (ch === "[") {
      current += ch;
      i += 1;
      while (i < sql.length) {
        current += sql[i];
        if (sql[i] === "]") {
          if (sql[i + 1] === "]") {
            current += sql[i + 1];
            i += 2;
            continue;
          }
          i += 1;
          break;
        }
        i += 1;
      }
      continue;
    }
    if (ch === "$") {
      const tag = /^\$[A-Za-z0-9_]*\$/.exec(sql.slice(i));
      if (tag) {
        const close = sql.indexOf(tag[0], i + tag[0].length);
        current += close < 0 ? sql.slice(i) : sql.slice(i, close + tag[0].length);
        i = close < 0 ? sql.length : close + tag[0].length;
        continue;
      }
    }
    if (/[A-Za-z_]/.test(ch)) {
      const word = /^[A-Za-z_][A-Za-z0-9_]*/.exec(sql.slice(i))?.[0] ?? ch;
      const upper = word.toUpperCase();
      if (upper === "BEGIN") beginDepth += 1;
      if (upper === "END" && beginDepth > 0) beginDepth -= 1;
      current += word;
      i += word.length;
      continue;
    }
    if (ch === ";" && beginDepth === 0) {
      push();
      i += 1;
      continue;
    }
    current += ch;
    i += 1;
  }
  push();
  return statements;
}

export function stripConcurrently(sql: string): string {
  return sql.replace(/\b(CREATE\s+(?:UNIQUE\s+)?INDEX)\s+CONCURRENTLY\b/gi, "$1")
    .replace(/\bDROP\s+INDEX\s+CONCURRENTLY\b/gi, "DROP INDEX");
}
