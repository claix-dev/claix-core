// The operator's own model, used only by the calls that need one (open questions,
// fixed-route matching, reasoned answers, guard authoring, data maps). Guard checks
// and direct fixed routes never reach this file.
import type { LlmSettings } from "./env.ts";
import { HttpError } from "./http.ts";

export type Provider = "anthropic" | "gemini" | "openai";

export type ResolvedLlm = {
  provider: Provider;
  /** OpenAI-compatible when the operator set USER_LLM_BASE_URL. */
  baseUrl: string;
  model: string;
  key: string;
  custom: boolean;
};

const DEFAULTS: Record<Provider, { baseUrl: string; model: string }> = {
  anthropic: { baseUrl: "https://api.anthropic.com/v1", model: "claude-haiku-4-5" },
  gemini: { baseUrl: "https://generativelanguage.googleapis.com/v1beta", model: "gemini-3.6-flash" },
  openai: { baseUrl: "https://api.openai.com/v1", model: "gpt-4.1-mini" },
};

const REQUEST_TIMEOUT_MS = 60_000;

/** sk-ant- before sk-: Anthropic keys also start with sk-. */
export function detectProvider(key: string): Provider | null {
  if (key.startsWith("sk-ant-")) return "anthropic";
  if (key.startsWith("AIza")) return "gemini";
  if (key.startsWith("sk-")) return "openai";
  return null;
}

const PROVIDER_ALIASES: Record<string, Provider> = {
  anthropic: "anthropic",
  claude: "anthropic",
  gemini: "gemini",
  google: "gemini",
  openai: "openai",
  "openai-compatible": "openai",
};

export type LlmState =
  | { ok: true; llm: ResolvedLlm }
  | { ok: false; code: "user_llm_key_required" | "user_llm_provider_unrecognized" | "user_llm_model_required"; message: string };

/** What a model call would use, or why it cannot run. Never throws: boot does not depend on it. */
export function resolveLlm(settings: LlmSettings): LlmState {
  if (!settings.key) {
    return {
      ok: false,
      code: "user_llm_key_required",
      message: "This call needs a model. Set USER_LLM_KEY (and USER_LLM_BASE_URL + USER_LLM_MODEL for Ollama, LiteLLM or another OpenAI-compatible server). Guard checks and direct fixed routes work without it.",
    };
  }
  const forced = settings.provider ? PROVIDER_ALIASES[settings.provider] : undefined;
  if (settings.provider && !forced) {
    return { ok: false, code: "user_llm_provider_unrecognized", message: `USER_LLM_PROVIDER must be anthropic, gemini or openai (got "${settings.provider}").` };
  }
  if (settings.baseUrl) {
    if (!settings.model) {
      return { ok: false, code: "user_llm_model_required", message: "USER_LLM_BASE_URL is set, so USER_LLM_MODEL is required: a local model name cannot be guessed." };
    }
    const provider = forced ?? "openai";
    return { ok: true, llm: { provider, baseUrl: settings.baseUrl, model: settings.model, key: settings.key, custom: true } };
  }
  const provider = forced ?? detectProvider(settings.key);
  if (!provider) {
    return {
      ok: false,
      code: "user_llm_provider_unrecognized",
      message: "USER_LLM_KEY does not look like an Anthropic (sk-ant-), Gemini (AIza) or OpenAI (sk-) key. For any other provider set USER_LLM_BASE_URL and USER_LLM_MODEL.",
    };
  }
  return { ok: true, llm: { provider, ...DEFAULTS[provider], ...(settings.model ? { model: settings.model } : {}), key: settings.key, custom: false } };
}

/** The resolved model, or a 400 with the reason. */
export function requireLlm(settings: LlmSettings): ResolvedLlm {
  const state = resolveLlm(settings);
  if (!state.ok) throw new HttpError(400, state.code, state.message);
  return state.llm;
}

export class LlmError extends Error {
  /** Raw provider text for the server log. Never put it in a response. */
  constructor(message: string, readonly status: number | null = null, readonly detail: string | null = null) {
    super(message);
    this.name = "LlmError";
  }
}

export type Completion = { system: string; user: string; maxTokens: number };

async function post(url: string, headers: Record<string, string>, body: unknown, label: string): Promise<unknown> {
  let response: Response;
  try {
    response = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json", ...headers },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });
  } catch (error) {
    const reason = error instanceof Error && error.name === "TimeoutError" ? "timed out" : "is unreachable";
    throw new LlmError(`The model at ${new URL(url).host} ${reason}.`);
  }
  if (!response.ok) {
    const text = (await response.text().catch(() => "")).replace(/\s+/g, " ").slice(0, 300);
    // The provider's body can echo the prompt (schema, data) or account details: keep it out of the message callers see.
    throw new LlmError(`${label} answered ${response.status}.`, response.status, text);
  }
  return await response.json();
}

function stripFences(raw: string): string {
  const trimmed = raw.trim();
  const fenced = trimmed.match(/^```(?:json)?\s*([\s\S]*?)\s*```$/i);
  return fenced ? fenced[1].trim() : trimmed;
}

async function anthropic(llm: ResolvedLlm, call: Completion): Promise<string> {
  const data = await post(`${llm.baseUrl}/messages`, { "x-api-key": llm.key, "anthropic-version": "2023-06-01" }, {
    model: llm.model,
    max_tokens: call.maxTokens,
    temperature: 0,
    system: [{ type: "text", text: call.system, cache_control: { type: "ephemeral" } }],
    messages: [{ role: "user", content: call.user }],
  }, "Anthropic") as { content?: { type?: string; text?: string }[] };
  const text = data.content?.find((part) => part.type === "text")?.text;
  if (!text) throw new LlmError("Anthropic returned no text.");
  return text;
}

async function gemini(llm: ResolvedLlm, call: Completion): Promise<string> {
  const data = await post(`${llm.baseUrl}/models/${encodeURIComponent(llm.model)}:generateContent`, { "x-goog-api-key": llm.key }, {
    systemInstruction: { role: "system", parts: [{ text: call.system }] },
    contents: [{ role: "user", parts: [{ text: call.user }] }],
    generationConfig: { temperature: 0, maxOutputTokens: call.maxTokens, responseMimeType: "application/json" },
  }, "Gemini") as { candidates?: { content?: { parts?: { text?: string }[] } }[] };
  const text = data.candidates?.[0]?.content?.parts?.map((part) => part.text ?? "").join("");
  if (!text) throw new LlmError("Gemini returned no text.");
  return text;
}

async function openai(llm: ResolvedLlm, call: Completion): Promise<string> {
  const body: Record<string, unknown> = {
    model: llm.model,
    temperature: 0,
    max_tokens: call.maxTokens,
    messages: [{ role: "system", content: call.system }, { role: "user", content: call.user }],
  };
  // Local servers differ in json mode support; the prompt already asks for JSON only.
  if (!llm.custom) body.response_format = { type: "json_object" };
  const data = await post(`${llm.baseUrl}/chat/completions`, { authorization: `Bearer ${llm.key}` }, body, llm.custom ? "The model server" : "OpenAI") as {
    choices?: { message?: { content?: string } }[];
  };
  const text = data.choices?.[0]?.message?.content;
  if (!text) throw new LlmError("The model returned no text.");
  return text;
}

/** One JSON-producing completion. The system prompt stays a stable prefix so providers can cache it. */
export async function completeJson(llm: ResolvedLlm, call: Completion): Promise<string> {
  const raw = llm.provider === "anthropic" && !llm.custom
    ? await anthropic(llm, call)
    : llm.provider === "gemini" && !llm.custom
    ? await gemini(llm, call)
    : await openai(llm, call);
  return stripFences(raw);
}

/** First complete JSON value in model output, tolerating fences and chatter around it. */
export function extractJsonText(raw: string): string {
  const trimmed = raw.trim();
  const fenced = trimmed.match(/^```(?:json)?\s*([\s\S]*?)\s*```/i);
  const body = (fenced ? fenced[1] : trimmed).trim();
  if (!body) throw new SyntaxError("empty");
  try {
    JSON.parse(body);
    return body;
  } catch {
    // fall through to a bracket scan
  }
  const startObj = body.indexOf("{");
  const startArr = body.indexOf("[");
  const start = startObj >= 0 && (startArr < 0 || startObj < startArr) ? startObj : startArr;
  if (start < 0) throw new SyntaxError("no json");
  const open = body[start];
  const close = open === "{" ? "}" : "]";
  let depth = 0;
  let inString = false;
  let escape = false;
  for (let i = start; i < body.length; i++) {
    const ch = body[i];
    if (inString) {
      if (escape) escape = false;
      else if (ch === "\\") escape = true;
      else if (ch === "\"") inString = false;
      continue;
    }
    if (ch === "\"") inString = true;
    else if (ch === open) depth++;
    else if (ch === close && --depth === 0) {
      const slice = body.slice(start, i + 1);
      JSON.parse(slice);
      return slice;
    }
  }
  throw new SyntaxError("truncated json");
}
