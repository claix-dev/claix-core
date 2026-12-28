// Canonical Human → Agent identity. Parsing is fail-closed: control characters,
// oversized ids, nested claims and unsigned spoofing never become a session.
import { createHmac, timingSafeEqual } from "node:crypto";

export const IDENTITY_ID_MAX = 200;
export const IDENTITY_CLAIM_KEYS_MAX = 32;
export const IDENTITY_CLAIMS_BYTES_MAX = 4_096;
export const IDENTITY_CLOCK_SKEW_S = 30;

const CONTROL = /[\u0000-\u001f\u007f]/;
const CLAIM_KEY = /^[A-Za-z_][A-Za-z0-9_]{0,62}$/;

export type IdentityClaim = string | number | boolean;
export type IdentityClaims = Record<string, IdentityClaim>;

export type IdentityContext = {
  principalId: string | null;
  agentId: string | null;
  claims: IdentityClaims;
  signed: boolean;
  tenant: string | null;
};

export type IdentityConfig = {
  requireSignature: boolean;
  hmacSecretEnv: string;
};

export const DEFAULT_IDENTITY_CONFIG: IdentityConfig = {
  requireSignature: false,
  hmacSecretEnv: "CLAIX_IDENTITY_SECRET",
};

export type IdentityFailure = {
  ok: false;
  status: 400 | 401;
  code: "invalid_identity_context" | "invalid_identity_token" | "expired_identity_token";
  message: string;
};

export type IdentitySuccess = { ok: true; identity: IdentityContext };

export type IdentityInput = {
  body?: Record<string, unknown>;
  principalHeader?: string;
  agentHeader?: string;
  tokenHeader?: string;
  envAgentId?: string;
  envPrincipalId?: string;
  config: IdentityConfig;
  secret?: string;
  nowMs?: number;
};

function fail(status: 400 | 401, code: IdentityFailure["code"], message: string): IdentityFailure {
  return { ok: false, status, code, message };
}

export function parseIdentityId(raw: unknown): string | null | "invalid" {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== "string") return "invalid";
  const value = raw.trim();
  if (!value) return null;
  if (value.length > IDENTITY_ID_MAX || CONTROL.test(value)) return "invalid";
  return value;
}

export function parseClaims(raw: unknown): IdentityClaims | "invalid" {
  if (raw === undefined || raw === null) return {};
  if (typeof raw !== "object" || Array.isArray(raw)) return "invalid";
  const entries = Object.entries(raw as Record<string, unknown>);
  if (entries.length > IDENTITY_CLAIM_KEYS_MAX) return "invalid";
  const claims: IdentityClaims = {};
  for (const [key, value] of entries) {
    if (!key || !CLAIM_KEY.test(key) || CONTROL.test(key)) return "invalid";
    if (typeof value === "string") {
      if (value.length > IDENTITY_ID_MAX || CONTROL.test(value)) return "invalid";
      claims[key] = value;
    } else if (typeof value === "number") {
      if (!Number.isFinite(value)) return "invalid";
      claims[key] = value;
    } else if (typeof value === "boolean") {
      claims[key] = value;
    } else {
      return "invalid";
    }
  }
  if (Buffer.byteLength(JSON.stringify(claims), "utf8") >= IDENTITY_CLAIMS_BYTES_MAX) return "invalid";
  return claims;
}

function b64url(data: Buffer | string): string {
  return Buffer.from(data).toString("base64url");
}

function fromB64url(text: string): Buffer | null {
  try {
    return Buffer.from(text, "base64url");
  } catch {
    return null;
  }
}

function safeEqual(left: Buffer, right: Buffer): boolean {
  return left.length === right.length && left.length > 0 && timingSafeEqual(left, right);
}

function hmacSha256(secret: string, data: string): Buffer {
  return createHmac("sha256", secret).update(data).digest();
}

type TokenPayload = {
  principal_id?: unknown;
  agent_id?: unknown;
  tenant?: unknown;
  claims?: unknown;
  exp?: unknown;
  sub?: unknown;
};

function readPayload(payload: TokenPayload, nowMs: number): IdentitySuccess | IdentityFailure {
  if (typeof payload.exp !== "number" || !Number.isFinite(payload.exp)) {
    return fail(401, "invalid_identity_token", "The identity token needs a numeric exp.");
  }
  const now = Math.floor(nowMs / 1000);
  if (payload.exp + IDENTITY_CLOCK_SKEW_S < now) {
    return fail(401, "expired_identity_token", "The identity token has expired.");
  }
  if (payload.exp - IDENTITY_CLOCK_SKEW_S > now + 24 * 3_600) {
    return fail(401, "invalid_identity_token", "The identity token exp is too far in the future.");
  }
  const principal = parseIdentityId(payload.principal_id ?? payload.sub);
  const agent = parseIdentityId(payload.agent_id);
  const tenant = parseIdentityId(payload.tenant);
  const claims = parseClaims(payload.claims ?? {});
  if (principal === "invalid" || agent === "invalid" || tenant === "invalid" || claims === "invalid") {
    return fail(401, "invalid_identity_token", "The identity token payload is not a valid identity context.");
  }
  return {
    ok: true,
    identity: { principalId: principal, agentId: agent, claims, signed: true, tenant },
  };
}

function verifyJwt(token: string, secret: string, nowMs: number): IdentitySuccess | IdentityFailure {
  const parts = token.split(".");
  if (parts.length !== 3) return fail(401, "invalid_identity_token", "The identity token is not a compact JWT.");
  const headerRaw = fromB64url(parts[0]);
  const payloadRaw = fromB64url(parts[1]);
  const sig = fromB64url(parts[2]);
  if (!headerRaw || !payloadRaw || !sig) return fail(401, "invalid_identity_token", "The identity token is not valid base64url.");
  let header: { alg?: unknown; typ?: unknown };
  let payload: TokenPayload;
  try {
    header = JSON.parse(headerRaw.toString("utf8")) as { alg?: unknown };
    payload = JSON.parse(payloadRaw.toString("utf8")) as TokenPayload;
  } catch {
    return fail(401, "invalid_identity_token", "The identity token JSON is invalid.");
  }
  if (header.alg !== "HS256") return fail(401, "invalid_identity_token", "The identity token alg must be HS256.");
  const expected = hmacSha256(secret, `${parts[0]}.${parts[1]}`);
  if (!safeEqual(sig, expected)) return fail(401, "invalid_identity_token", "The identity token signature does not match.");
  return readPayload(payload, nowMs);
}

function verifyHmacToken(token: string, secret: string, nowMs: number): IdentitySuccess | IdentityFailure {
  const parts = token.split(".");
  if (parts.length !== 3 || parts[0] !== "clx1") return fail(401, "invalid_identity_token", "The identity token is not a clx1 HMAC token.");
  const payloadRaw = fromB64url(parts[1]);
  const sig = fromB64url(parts[2]);
  if (!payloadRaw || !sig) return fail(401, "invalid_identity_token", "The identity token is not valid base64url.");
  const expected = hmacSha256(secret, `clx1.${parts[1]}`);
  if (!safeEqual(sig, expected)) return fail(401, "invalid_identity_token", "The identity token signature does not match.");
  try {
    return readPayload(JSON.parse(payloadRaw.toString("utf8")) as TokenPayload, nowMs);
  } catch {
    return fail(401, "invalid_identity_token", "The identity token JSON is invalid.");
  }
}

export function verifyIdentityToken(token: string, secret: string, nowMs = Date.now()): IdentitySuccess | IdentityFailure {
  const trimmed = token.trim();
  if (!trimmed) return fail(401, "invalid_identity_token", "The identity token is empty.");
  if (trimmed.startsWith("clx1.")) return verifyHmacToken(trimmed, secret, nowMs);
  return verifyJwt(trimmed, secret, nowMs);
}

export function signHs256Jwt(payload: Record<string, unknown>, secret: string): string {
  const header = b64url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const body = b64url(JSON.stringify(payload));
  const sig = b64url(hmacSha256(secret, `${header}.${body}`));
  return `${header}.${body}.${sig}`;
}

export function signHmacToken(payload: Record<string, unknown>, secret: string): string {
  const body = b64url(JSON.stringify(payload));
  const sig = b64url(hmacSha256(secret, `clx1.${body}`));
  return `clx1.${body}.${sig}`;
}

function bodyIdentity(body: Record<string, unknown> | undefined): {
  principal: unknown;
  agent: unknown;
  claims: unknown;
  tenant: unknown;
} {
  const nested = body?.identity && typeof body.identity === "object" && !Array.isArray(body.identity)
    ? body.identity as Record<string, unknown>
    : null;
  return {
    principal: nested?.principal_id ?? body?.principal_id,
    agent: nested?.agent_id ?? body?.agent_id,
    claims: nested?.claims ?? body?.claims,
    tenant: nested?.tenant ?? body?.tenant,
  };
}

function sameClaims(left: IdentityClaims, right: IdentityClaims): boolean {
  const keys = new Set([...Object.keys(left), ...Object.keys(right)]);
  for (const key of keys) {
    if (left[key] !== right[key]) return false;
  }
  return true;
}

export function resolveIdentity(input: IdentityInput): IdentitySuccess | IdentityFailure {
  const nowMs = input.nowMs ?? Date.now();
  const fromBody = bodyIdentity(input.body);
  const loosePrincipal = parseIdentityId(fromBody.principal ?? input.principalHeader ?? input.envPrincipalId);
  const looseAgent = parseIdentityId(fromBody.agent ?? input.agentHeader ?? input.envAgentId);
  const looseTenant = parseIdentityId(fromBody.tenant);
  const looseClaims = parseClaims(fromBody.claims);
  if (loosePrincipal === "invalid" || looseAgent === "invalid" || looseTenant === "invalid" || looseClaims === "invalid") {
    return fail(400, "invalid_identity_context", "principal_id, agent_id, tenant or claims are not a valid identity context.");
  }

  const token = (input.tokenHeader ?? (typeof input.body?.identity_assertion === "string" ? input.body.identity_assertion : "")).trim();
  if (input.config.requireSignature) {
    if (!token) return fail(401, "invalid_identity_token", "identity.require_signature is on: send a signed identity token.");
    if (!input.secret) return fail(401, "invalid_identity_token", "The identity HMAC secret is not configured.");
    const verified = verifyIdentityToken(token, input.secret, nowMs);
    if (!verified.ok) return verified;
    if (loosePrincipal && verified.identity.principalId && loosePrincipal !== verified.identity.principalId) {
      return fail(401, "invalid_identity_token", "principal_id does not match the signed identity token.");
    }
    if (looseAgent && verified.identity.agentId && looseAgent !== verified.identity.agentId) {
      return fail(401, "invalid_identity_token", "agent_id does not match the signed identity token.");
    }
    if (Object.keys(looseClaims).length && !sameClaims(looseClaims, verified.identity.claims)) {
      return fail(401, "invalid_identity_token", "claims do not match the signed identity token.");
    }
    if (looseTenant && verified.identity.tenant && looseTenant !== verified.identity.tenant) {
      return fail(401, "invalid_identity_token", "tenant does not match the signed identity token.");
    }
    if (looseTenant && !verified.identity.tenant) {
      return fail(401, "invalid_identity_token", "tenant is accepted only from the signed identity token.");
    }
    return {
      ok: true,
      identity: {
        ...verified.identity,
        agentId: verified.identity.agentId ?? looseAgent,
      },
    };
  }

  if (token) {
    if (!input.secret) return fail(401, "invalid_identity_token", "An identity token was sent but the HMAC secret is not configured.");
    const verified = verifyIdentityToken(token, input.secret, nowMs);
    if (!verified.ok) return verified;
    return {
      ok: true,
      identity: {
        principalId: verified.identity.principalId ?? loosePrincipal,
        agentId: verified.identity.agentId ?? looseAgent,
        claims: Object.keys(verified.identity.claims).length ? verified.identity.claims : looseClaims,
        signed: true,
        tenant: verified.identity.tenant,
      },
    };
  }

  return {
    ok: true,
    identity: {
      principalId: loosePrincipal,
      agentId: looseAgent,
      claims: looseClaims,
      signed: false,
      tenant: looseTenant,
    },
  };
}

export function identitySecret(config: IdentityConfig, env: NodeJS.ProcessEnv = process.env): string | undefined {
  const value = env[config.hmacSecretEnv];
  return value && value.length >= 16 ? value : undefined;
}
