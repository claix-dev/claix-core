import assert from "node:assert/strict";
import { test } from "node:test";
import { completeJson, detectProvider, extractJsonText, LlmError, requireLlm, resolveLlm, type ResolvedLlm } from "../src/llm.ts";
import { startFakeModel } from "./fake-model.ts";

const settings = (over: Partial<{ key: string | null; baseUrl: string | null; model: string | null; provider: string | null }>) => ({
  key: null, baseUrl: null, model: null, provider: null, ...over,
});

test("the provider comes from the key prefix", () => {
  assert.equal(detectProvider("sk-ant-api03-x"), "anthropic");
  assert.equal(detectProvider("AIzaSyx"), "gemini");
  assert.equal(detectProvider("sk-proj-x"), "openai");
  assert.equal(detectProvider("gsk_x"), null);
});

test("resolution: defaults, overrides and clear refusals", () => {
  const anthropic = resolveLlm(settings({ key: "sk-ant-x" }));
  assert.ok(anthropic.ok && anthropic.llm.model === "claude-haiku-4-5" && !anthropic.llm.custom);
  const gemini = resolveLlm(settings({ key: "AIzaX", model: "gemini-pro-latest" }));
  assert.ok(gemini.ok && gemini.llm.provider === "gemini" && gemini.llm.model === "gemini-pro-latest");

  assert.deepEqual(resolveLlm(settings({})).ok, false);
  assert.equal((resolveLlm(settings({})) as { code: string }).code, "user_llm_key_required");
  assert.equal((resolveLlm(settings({ key: "gsk_x" })) as { code: string }).code, "user_llm_provider_unrecognized");
  assert.equal((resolveLlm(settings({ key: "x", provider: "mistral" })) as { code: string }).code, "user_llm_provider_unrecognized");
  assert.equal((resolveLlm(settings({ key: "x", baseUrl: "http://localhost:11434/v1" })) as { code: string }).code, "user_llm_model_required");

  const local = resolveLlm(settings({ key: "ollama", baseUrl: "http://localhost:11434/v1", model: "qwen3" }));
  assert.ok(local.ok && local.llm.custom && local.llm.provider === "openai" && local.llm.model === "qwen3");
  const forced = resolveLlm(settings({ key: "whatever", provider: "claude" }));
  assert.ok(forced.ok && forced.llm.provider === "anthropic");

  assert.throws(() => requireLlm(settings({})), (error: any) => error.status === 400 && error.code === "user_llm_key_required");
});

test("each provider gets its own wire format, and fences are stripped", async () => {
  const fake = await startFakeModel(() => "```json\n{\"value\": 3}\n```");
  try {
    const call = { system: "SYS", user: "USER", maxTokens: 50 };
    const base = (provider: ResolvedLlm["provider"], custom = false): ResolvedLlm => ({ provider, baseUrl: fake.url, model: "m-1", key: "k-1", custom });

    assert.equal(await completeJson(base("anthropic"), call), "{\"value\": 3}");
    const a = fake.seen.at(-1)!;
    assert.equal(a.path, "/v1/messages");
    assert.equal(a.headers["x-api-key"], "k-1");
    assert.equal(a.body.system[0].cache_control.type, "ephemeral");
    assert.equal(a.system, "SYS");

    await completeJson(base("gemini"), call);
    const g = fake.seen.at(-1)!;
    assert.equal(g.path, "/v1/models/m-1:generateContent");
    assert.equal(g.headers["x-goog-api-key"], "k-1");
    assert.ok(!g.path.includes("key="), "the Gemini key never goes in the URL");

    await completeJson(base("openai"), call);
    const o = fake.seen.at(-1)!;
    assert.equal(o.path, "/v1/chat/completions");
    assert.equal(o.headers.authorization, "Bearer k-1");
    assert.deepEqual(o.body.response_format, { type: "json_object" });

    await completeJson(base("openai", true), call);
    assert.equal(fake.seen.at(-1)!.body.response_format, undefined, "custom servers do not get json mode");
  } finally {
    await fake.close();
  }
});

test("provider errors become LlmError with the status", async () => {
  const fake = await startFakeModel(() => ({ status: 429, body: "{\"error\":\"slow down\"}" }));
  try {
    await assert.rejects(
      completeJson({ provider: "openai", baseUrl: fake.url, model: "m", key: "k", custom: true }, { system: "s", user: "u", maxTokens: 5 }),
      (error: unknown) => error instanceof LlmError && error.status === 429 && !/slow down/.test(error.message) && /slow down/.test(error.detail ?? ""),
    );
  } finally {
    await fake.close();
  }
});

test("JSON is found inside chatter", () => {
  assert.equal(extractJsonText("Sure! {\"a\": \"}\"} hope it helps"), "{\"a\": \"}\"}");
  assert.equal(extractJsonText("[1,2]"), "[1,2]");
  assert.throws(() => extractJsonText("no json here"));
});
