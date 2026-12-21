import { randomUUID } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import path from "node:path";
import { VERSION } from "../version.ts";

const DEFAULT_ENDPOINT = "https://www.claix.dev/api/v1/version-check";
const UUID_V4 =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export type VersionCheckCommand = "mcp" | "serve";

/** Opt-out / test: never open a network connection. */
export function isTelemetryDisabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return (
    env.DO_NOT_TRACK === "1" ||
    env.CLAIX_NO_TELEMETRY === "1" ||
    env.NODE_ENV === "test"
  );
}

export function isCiEnvironment(env: NodeJS.ProcessEnv = process.env): boolean {
  const truthy = (value: string | undefined) => {
    if (!value) return false;
    const normalized = value.trim().toLowerCase();
    return normalized !== "" && normalized !== "0" && normalized !== "false" && normalized !== "no";
  };
  return (
    truthy(env.CI) ||
    truthy(env.GITHUB_ACTIONS) ||
    truthy(env.GITLAB_CI) ||
    truthy(env.CIRCLECI) ||
    truthy(env.BUILDKITE) ||
    truthy(env.TF_BUILD) ||
    truthy(env.CONTINUOUS_INTEGRATION)
  );
}

/** Read or create ~/.claix/install-id. Returns null when the filesystem is read-only. */
export function readOrCreateInstallId(
  env: NodeJS.ProcessEnv = process.env,
  home = homedir(),
): string | null {
  try {
    const dir = path.join(home, ".claix");
    const file = path.join(dir, "install-id");
    if (existsSync(file)) {
      const existing = readFileSync(file, "utf8").trim();
      if (UUID_V4.test(existing)) return existing;
    }
    mkdirSync(dir, { recursive: true });
    const id = randomUUID();
    writeFileSync(file, `${id}\n`, { encoding: "utf8", mode: 0o600 });
    return id;
  } catch {
    return null;
  }
}

function buildVersionCheckUrl(
  command: VersionCheckCommand,
  installId: string,
  env: NodeJS.ProcessEnv,
): string {
  const endpoint = (env.CLAIX_VERSION_CHECK_URL?.trim() || DEFAULT_ENDPOINT).replace(/\/$/, "");
  const url = new URL(endpoint);
  url.searchParams.set("v", VERSION);
  url.searchParams.set("cmd", command);
  url.searchParams.set("ci", isCiEnvironment(env) ? "true" : "false");
  url.searchParams.set("os", process.platform);
  url.searchParams.set("id", installId);
  return url.toString();
}

/**
 * Fire-and-forget anonymous version check. Never throws, never writes to stdout.
 * Update notices (if any) go to stderr and only outside `mcp` stdio.
 */
export function maybeVersionCheck(
  command: VersionCheckCommand,
  options?: {
    env?: NodeJS.ProcessEnv;
    home?: string;
    fetchImpl?: typeof fetch;
    timeoutMs?: number;
  },
): void {
  const env = options?.env ?? process.env;
  if (isTelemetryDisabled(env)) return;

  const installId = readOrCreateInstallId(env, options?.home ?? homedir());
  if (!installId) return;

  const timeoutMs = options?.timeoutMs ?? 1500;
  const doFetch = options?.fetchImpl ?? globalThis.fetch;
  if (typeof doFetch !== "function") return;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  timer.unref?.();

  // A malformed CLAIX_VERSION_CHECK_URL must never stop `serve` or `mcp`.
  let url: string;
  try {
    url = buildVersionCheckUrl(command, installId, env);
  } catch {
    clearTimeout(timer);
    return;
  }

  void doFetch(url, {
    method: "GET",
    headers: { Accept: "application/json" },
    signal: controller.signal,
    redirect: "error",
  })
    .then(async (response) => {
      if (!response.ok || command === "mcp") return;
      const body = (await response.json().catch(() => null)) as { latest?: unknown } | null;
      // Only a plain version string is printed: the endpoint is not trusted with terminal control characters.
      const latest = typeof body?.latest === "string" && /^[0-9A-Za-z.+-]{1,40}$/.test(body.latest.trim()) ? body.latest.trim() : "";
      if (latest && latest !== VERSION) {
        process.stderr.write(`claix: update available ${VERSION} → ${latest}\n`);
      }
    })
    .catch(() => {
      /* network / timeout: silent */
    })
    .finally(() => clearTimeout(timer));
}
