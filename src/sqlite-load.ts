// node:sqlite is still flagged experimental on Node 22. Silence only that
// SQLite ExperimentalWarning so CLI and MCP stderr stay clean. Every other
// Node warning is left untouched.
import { createRequire } from "node:module";

const requireSqlite = createRequire(import.meta.url);

function sqliteWarningText(warning: unknown, args: unknown[]): string {
  const parts = [typeof warning === "string" ? warning : warning instanceof Error ? `${warning.name} ${warning.message}` : String(warning ?? "")];
  for (const arg of args) {
    if (typeof arg === "string") parts.push(arg);
    else if (arg && typeof arg === "object" && "type" in arg) parts.push(String((arg as { type?: unknown }).type ?? ""));
  }
  return parts.join(" ");
}

export function loadNodeSqlite(): typeof import("node:sqlite") {
  const original = process.emitWarning.bind(process);
  process.emitWarning = ((warning: unknown, ...args: unknown[]) => {
    const text = sqliteWarningText(warning, args);
    if (/ExperimentalWarning/i.test(text) && /sqlite/i.test(text)) return;
    return original(warning as never, ...(args as never[]));
  }) as typeof process.emitWarning;
  try {
    return requireSqlite("node:sqlite") as typeof import("node:sqlite");
  } finally {
    process.emitWarning = original;
  }
}
