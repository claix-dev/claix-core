import { z } from "zod";
import { type ConfigIssue, isRecord, readRootDocument } from "../../config/files.ts";
import type { RollbackDefaults } from "./store.ts";
import { MAX_CAPTURE_BYTES } from "./types.ts";
import {
  DEFAULT_WEBHOOK,
  isRollbackWebhookMode,
  parseRollbackWebhookUrl,
  type RollbackWebhookConfig,
} from "./webhook.ts";

export const DEFAULT_ROLLBACK: RollbackDefaults = {
  enabled: true,
  dir: ".claix/rollbacks",
  maxRows: 500,
  maxCaptureBytes: MAX_CAPTURE_BYTES,
  retentionDays: 7,
  maxStorageMb: 100,
  webhook: { ...DEFAULT_WEBHOOK },
  allowApply: false,
  ignoreColumns: [],
  maxTaskSteps: 100,
};

const webhookSchema = z.object({
  mode: z.enum(["local", "local_and_push", "push_only"]).optional(),
  url: z.string().trim().max(2048).nullable().optional(),
  secret: z.union([z.string().trim().min(8).max(200), z.literal("")]).nullable().optional(),
  secret_env: z.string().trim().min(1).max(80).optional(),
}).strict();

const schema = z.object({
  enabled: z.boolean().optional(),
  dir: z.string().trim().min(1).max(500).optional(),
  max_rows: z.number().int().min(1).max(25_000).optional(),
  max_capture_bytes: z.number().int().positive().max(1_073_741_824).optional(),
  retention_days: z.number().int().min(1).max(365).optional(),
  max_storage_mb: z.number().int().min(1).max(100_000).optional(),
  webhook: webhookSchema.optional(),
  allow_apply: z.boolean().optional(),
  ignore_columns: z.array(z.string().trim().min(1).max(63)).max(50).optional(),
  max_task_steps: z.number().int().min(1).max(1_000).optional(),
}).strict();

function loadWebhook(raw: z.infer<typeof webhookSchema> | undefined, file: string, issues: ConfigIssue[]): RollbackWebhookConfig {
  if (!raw) return { ...DEFAULT_WEBHOOK };
  const urlRaw = raw.url === undefined ? null : raw.url;
  const url = urlRaw === null || urlRaw === "" ? null : parseRollbackWebhookUrl(urlRaw);
  if (urlRaw && !url) {
    issues.push({
      file,
      message: "webhook.url must be https://… (or http://localhost for local receivers).",
    });
  }
  let mode = raw.mode ?? (url ? "local_and_push" : "local");
  if (!isRollbackWebhookMode(mode)) mode = "local";
  if ((mode === "local_and_push" || mode === "push_only") && !url) {
    issues.push({ file, message: `webhook.mode ${mode} needs webhook.url.` });
    mode = "local";
  }
  return {
    mode,
    url,
    secret: raw.secret ? raw.secret : null,
    secretEnv: raw.secret_env ?? DEFAULT_WEBHOOK.secretEnv,
  };
}

/** Optional claix/rollback.yaml. Missing file keeps the built-in defaults. */
export function loadRollbackDefaults(configDir: string, issues: ConfigIssue[]): RollbackDefaults {
  const doc = readRootDocument(configDir, "rollback", issues);
  if (!doc) return { ...DEFAULT_ROLLBACK, webhook: { ...DEFAULT_WEBHOOK }, allowApply: false };
  const body = isRecord(doc.data) && isRecord(doc.data.rollback) ? doc.data.rollback : doc.data;
  const parsed = schema.safeParse(body);
  if (!parsed.success) {
    issues.push({
      file: doc.file,
      message: parsed.error.issues.slice(0, 4).map((item) => `${item.path.join(".") || "document"}: ${item.message}`).join("; "),
    });
    return { ...DEFAULT_ROLLBACK, webhook: { ...DEFAULT_WEBHOOK }, allowApply: false };
  }
  return {
    enabled: parsed.data.enabled ?? DEFAULT_ROLLBACK.enabled,
    dir: parsed.data.dir ?? DEFAULT_ROLLBACK.dir,
    maxRows: parsed.data.max_rows ?? DEFAULT_ROLLBACK.maxRows,
    maxCaptureBytes: parsed.data.max_capture_bytes ?? DEFAULT_ROLLBACK.maxCaptureBytes,
    retentionDays: parsed.data.retention_days ?? DEFAULT_ROLLBACK.retentionDays,
    maxStorageMb: parsed.data.max_storage_mb ?? DEFAULT_ROLLBACK.maxStorageMb,
    webhook: loadWebhook(parsed.data.webhook, doc.file, issues),
    allowApply: parsed.data.allow_apply === true,
    ignoreColumns: parsed.data.ignore_columns ?? [],
    maxTaskSteps: parsed.data.max_task_steps ?? DEFAULT_ROLLBACK.maxTaskSteps,
  };
}
