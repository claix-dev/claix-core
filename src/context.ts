// Everything a handler needs, passed explicitly. No handler reads process.env or a global.
import type { CoreConfig } from "./config/index.ts";
import type { Target } from "./db/target.ts";
import type { CoreEnv, LogLevel } from "./env.ts";
import { ApprovalStore } from "./guard/approval.ts";
import type { Tracer } from "./trace.ts";

export type Logger = {
  debug: (event: string, fields?: Record<string, unknown>) => void;
  info: (event: string, fields?: Record<string, unknown>) => void;
  warn: (event: string, fields?: Record<string, unknown>) => void;
};

export type CoreContext = {
  env: CoreEnv;
  config: CoreConfig;
  tracer: Tracer;
  log: Logger;
  /** The configured customer database, or null with the reasons in env.dbIssues. */
  target: Target | null;
  approvals: ApprovalStore;
};

const ORDER: Record<LogLevel, number> = { debug: 10, info: 20, warn: 30 };

export function createLogger(level: LogLevel, write: (line: string) => void = (line) => process.stdout.write(line + "\n")): Logger {
  const emit = (at: LogLevel) => (event: string, fields: Record<string, unknown> = {}) => {
    if (ORDER[at] < ORDER[level]) return;
    write(JSON.stringify({ at: new Date().toISOString(), level: at, event, ...fields }));
  };
  return { debug: emit("debug"), info: emit("info"), warn: emit("warn") };
}

export function createContext(env: CoreEnv, config: CoreConfig, tracer: Tracer, log: Logger): CoreContext {
  return { env, config, tracer, log, target: env.db ? { settings: env.db, policy: env.ssrf } : null, approvals: new ApprovalStore() };
}
