// SQLite reads go through the same SELECT allowlist as PostgreSQL. PRAGMA, ATTACH
// and load_extension are rejected first, even when they sit outside a string literal.

import { validateRetrieveSql, type GuardResult, type GuardRoute } from "./sql-guard.ts";

const EXTRA = /\b(pragma|attach|detach|load_extension|vacuum|reindex)\b/i;

function maskLiterals(sql: string): string {
  let out = "";
  for (let i = 0; i < sql.length; i++) {
    const ch = sql[i];
    if (ch === "'" || ch === '"') {
      const quote = ch;
      out += " ";
      i++;
      while (i < sql.length) {
        if (sql[i] === quote && sql[i + 1] === quote) {
          out += "  ";
          i += 2;
          continue;
        }
        if (sql[i] === quote) {
          out += " ";
          break;
        }
        out += sql[i] === "\n" ? "\n" : " ";
        i++;
      }
      continue;
    }
    out += ch;
  }
  return out;
}

export function validateSqliteRetrieveSql(sql: string, route: GuardRoute): GuardResult {
  if (EXTRA.test(maskLiterals(sql))) {
    return { ok: false, reason: "That statement can leave the SELECT. SQLite rejects it." };
  }
  return validateRetrieveSql(sql, route);
}

export type { GuardResult, GuardRoute };
