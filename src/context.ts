// Everything a handler needs, passed explicitly. No handler reads process.env or a global.
import path from "node:path";
import type { CoreConfig } from "./config/index.ts";
import { closeAllTargets, resolveDdlTarget, type Target } from "./db/target.ts";
import type { CoreEnv, LogLevel } from "./env.ts";
import { configureCatalogCache } from "./catalog/cache.ts";
import { configureOtlp } from "./telemetry/otlp.ts";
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
  /** DDL connection: CLAIX_DDL_DSN when set, otherwise the primary target. Not opened at startup. */
  ddlTarget: Target | null;
  approvals: ApprovalStore;
  /** Verified logical identity for a (dsn, ddl_dsn) pair. Avoids two extra catalog reads per DDL preflight. */
  ddlIdentityCache: Map<string, string>;
  /** Closes the primary pool and the lazy DDL pool if either was opened. */
  close: () => Promise<void>;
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
  configureCatalogCache({ ttlMs: env.catalogCacheTtlMs });
  configureOtlp(config.telemetry);
  const approvals = new ApprovalStore(path.join(env.dataDir, "approvals.sqlite"));
  if (!approvals.persistent) log.warn("approvals.not_persistent", { detail: "CLAIX_DATA_DIR is not writable: pending approvals live in memory and are lost on restart." });
  return {
    env,
    config,
    tracer,
    log,
    target: env.db ? { settings: env.db, policy: env.ssrf } : null,
    ddlTarget: resolveDdlTarget(env),
    approvals,
    ddlIdentityCache: new Map(),
    close: () => closeAllTargets(),
  };
}
