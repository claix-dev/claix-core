// A local stand-in for Anthropic, Gemini and OpenAI-compatible servers, so the real
// client code runs in tests without a key or network.
import { createServer, type IncomingMessage } from "node:http";
import type { AddressInfo } from "node:net";

export type Seen = { path: string; headers: IncomingMessage["headers"]; body: any; system: string; user: string };
export type Reply = (call: { system: string; user: string }) => string | { status: number; body: string };

function promptOf(path: string, body: any): { system: string; user: string } {
  if (path.endsWith("/messages")) return { system: body.system?.[0]?.text ?? "", user: body.messages?.[0]?.content ?? "" };
  if (path.includes(":generateContent")) return { system: body.systemInstruction?.parts?.[0]?.text ?? "", user: body.contents?.[0]?.parts?.[0]?.text ?? "" };
  return { system: body.messages?.[0]?.content ?? "", user: body.messages?.[1]?.content ?? "" };
}

function wrap(path: string, text: string): unknown {
  if (path.endsWith("/messages")) return { content: [{ type: "text", text }] };
  if (path.includes(":generateContent")) return { candidates: [{ content: { parts: [{ text }] } }] };
  return { choices: [{ message: { content: text } }] };
}

export async function startFakeModel(reply: Reply) {
  const seen: Seen[] = [];
  const server = createServer(async (req, res) => {
    let raw = "";
    for await (const chunk of req) raw += chunk;
    const body = raw ? JSON.parse(raw) : {};
    const path = req.url ?? "/";
    const prompt = promptOf(path, body);
    seen.push({ path, headers: req.headers, body, ...prompt });
    const out = reply(prompt);
    if (typeof out !== "string") {
      res.writeHead(out.status, { "content-type": "application/json" }).end(out.body);
      return;
    }
    res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(wrap(path, out)));
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${port}/v1`,
    seen,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

/**
 * A scripted model for the quickstart agents: it reads which step is calling (fixed
 * matcher, planner or reasoner) from the system prompt and answers from `script`.
 */
export function quickstartBrain(script: { fixed?: (user: string) => unknown; plan?: (user: string) => unknown; reason?: (user: string) => unknown }): Reply {
  return ({ system, user }) => {
    const step = system.includes("FIXED_ROUTES") ? "fixed" : system.includes("into one typed value") ? "reason" : "plan";
    const answer = script[step]?.(user);
    return JSON.stringify(answer ?? (step === "fixed" ? { route_id: null, variables: {}, reasoning: "no fixed route" } : { route_id: null, sql: null, reasoning: "cannot answer" }));
  };
}
