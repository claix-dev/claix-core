import type { Context } from "hono";

export class HttpError extends Error {
  constructor(readonly status: number, readonly code: string, message: string, readonly details?: Record<string, unknown>) {
    super(message);
  }
}

export function errorBody(error: HttpError) {
  return { error: error.code, message: error.message, ...(error.details ?? {}) };
}

/** Reads a JSON object body with a byte cap, so a large body is rejected before parsing. */
export async function readJsonObject(c: Context, maxBytes: number): Promise<Record<string, unknown>> {
  const declared = Number(c.req.header("content-length") ?? "0");
  if (declared > maxBytes) throw new HttpError(413, "body_too_large", `The body is larger than ${maxBytes} bytes.`);
  const buffer = await c.req.arrayBuffer();
  if (buffer.byteLength > maxBytes) throw new HttpError(413, "body_too_large", `The body is larger than ${maxBytes} bytes.`);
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
