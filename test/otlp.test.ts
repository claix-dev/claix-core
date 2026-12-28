import assert from "node:assert/strict";
import { createServer } from "node:http";
import test from "node:test";
import {
  configureOtlp,
  emitOtlpSpan,
  flushOtlp,
  parseTraceparent,
  redactOtlpHeaders,
  resetOtlpForTests,
  runWithTraceparent,
} from "../src/telemetry/otlp.ts";

function listen(handler: (body: string, status: number) => void, status = 200, delayMs = 0) {
  const received: string[] = [];
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk) => chunks.push(chunk as Buffer));
    req.on("end", () => {
      const body = Buffer.concat(chunks).toString("utf8");
      received.push(body);
      handler(body, status);
      setTimeout(() => {
        res.statusCode = status;
        res.end("ok");
      }, delayMs);
    });
  });
  return new Promise<{ url: string; received: string[]; close: () => Promise<void> }>((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      const port = typeof address === "object" && address ? address.port : 0;
      resolve({
        url: `http://127.0.0.1:${port}`,
        received,
        close: () => new Promise((done) => server.close(() => done())),
      });
    });
  });
}

test("OTLP JSON export inherits W3C traceparent and omits SQL parameters", async () => {
  resetOtlpForTests();
  const collector = await listen(() => {});
  configureOtlp({ endpoint: collector.url, headers: { authorization: "Bearer secret-token" }, includeSql: false });
  const parent = "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01";
  assert.ok(parseTraceparent(parent));
  runWithTraceparent(parent, () => {
    emitOtlpSpan({
      name: "claix.guard.check",
      startMs: Date.now() - 5,
      endMs: Date.now(),
      ok: true,
      attributes: {
        "db.system": "postgres",
        "claix.operation": "update",
        "claix.verdict": "allow",
        "claix.code": "allowed",
        "claix.principal_id": "user_42",
        "db.statement": "update users set password_hash = $1",
      },
    });
  });
  await flushOtlp();
  await collector.close();
  assert.equal(collector.received.length, 1);
  const payload = JSON.parse(collector.received[0]) as {
    resourceSpans: { scopeSpans: { spans: { traceId: string; parentSpanId?: string; attributes: { key: string }[] }[] }[] }[];
  };
  const span = payload.resourceSpans[0].scopeSpans[0].spans[0];
  assert.equal(span.traceId, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
  assert.equal(span.parentSpanId, "bbbbbbbbbbbbbbbb");
  assert.equal(span.attributes.some((item) => item.key === "db.statement"), false);
  assert.equal(JSON.stringify(payload).includes("password_hash"), false);
  assert.equal(JSON.stringify(payload).includes("secret-token"), false);
});

test("OTLP collector 500 or timeout does not throw and stays off the hot path", async () => {
  resetOtlpForTests();
  const collector = await listen(() => {}, 500, 1_500);
  configureOtlp({ endpoint: collector.url, headers: {}, includeSql: false });
  const started = Date.now();
  emitOtlpSpan({
    name: "claix.retrieve",
    startMs: started,
    endMs: started + 1,
    ok: true,
    attributes: { "claix.operation": "retrieve" },
  });
  const elapsed = Date.now() - started;
  assert.equal(elapsed < 50, true, `emit blocked for ${elapsed}ms`);
  await flushOtlp();
  await collector.close();
  configureOtlp({ endpoint: null, headers: {}, includeSql: false });
});

test("OTLP header redaction hides collector API keys", () => {
  assert.deepEqual(redactOtlpHeaders({ authorization: "Bearer secret-token", "x-honeycomb-team": "abc" }), {
    authorization: "***",
    "x-honeycomb-team": "abc",
  });
});
