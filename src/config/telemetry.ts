import { type ConfigIssue, isRecord, readRootDocument } from "./files.ts";
import type { OtlpConfig } from "../telemetry/otlp.ts";

function parseHeaders(raw: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!raw) return out;
  for (const part of raw.split(",")) {
    const index = part.indexOf("=");
    if (index <= 0) continue;
    const key = part.slice(0, index).trim();
    const value = part.slice(index + 1).trim();
    if (key) out[key] = value;
  }
  return out;
}

export function loadTelemetryConfig(dir: string, issues: ConfigIssue[], env: NodeJS.ProcessEnv = process.env): OtlpConfig {
  let endpoint: string | null = null;
  let includeSql = false;
  const doc = readRootDocument(dir, "telemetry", issues);
  if (doc) {
    if (!isRecord(doc.data)) issues.push({ file: doc.file, message: "telemetry.yaml must be an object." });
    else {
      const raw = isRecord(doc.data.telemetry) ? doc.data.telemetry : doc.data;
      if (typeof raw.otlp_endpoint === "string" && raw.otlp_endpoint.trim()) endpoint = raw.otlp_endpoint.trim();
      if (raw.include_sql === true) includeSql = true;
    }
  }
  const traces = env.OTEL_EXPORTER_OTLP_TRACES_ENDPOINT?.trim();
  const base = env.OTEL_EXPORTER_OTLP_ENDPOINT?.trim();
  if (traces) endpoint = traces;
  else if (base) endpoint = base;
  const headers = parseHeaders(env.OTEL_EXPORTER_OTLP_HEADERS);
  return { endpoint, headers, includeSql };
}
