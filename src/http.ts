import type { Context } from "hono";

export class HttpError extends Error {
  constructor(readonly status: number, readonly code: string, message: string, readonly details?: Record<string, unknown>) {
    super(message);
  }
}

export function errorBody(error: HttpError) {
  return { error: error.code, message: error.message, ...(error.details ?? {}) };
}

/**
 * Reads the request body as a stream and aborts as soon as it passes `maxBytes`,
 * so a chunked 200 MiB POST never sits in memory. The declared content-length is
 * checked first only to fail fast.
 */
export async function readBodyLimited(c: Context, maxBytes: number): Promise<Uint8Array> {
  const tooLarge = () => new HttpError(413, "body_too_large", `The body is larger than ${maxBytes} bytes.`);
  const declared = Number(c.req.header("content-length") ?? "0");
  if (declared > maxBytes) throw tooLarge();
  const stream = c.req.raw.body;
  if (!stream) return new Uint8Array(0);
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => undefined);
        throw tooLarge();
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

/** Reads a JSON object body with a byte cap, so a large body is rejected before parsing. */
export async function readJsonObject(c: Context, maxBytes: number): Promise<Record<string, unknown>> {
  const buffer = await readBodyLimited(c, maxBytes);
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder().decode(buffer));
  } catch {
    throw new HttpError(400, "invalid_json", "The body is not valid JSON.");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new HttpError(400, "invalid_json", "The body must be a JSON object.");
  }
  return parsed as Record<string, unknown>;
}
