import { test } from "node:test";
import assert from "node:assert/strict";
import { must } from "./must.ts";
import { AiGateway, GatewayError } from "../src/index.ts";

const ok = {
  run_id: "r1",
  status: "success",
  provider: "p",
  model: "m",
  fallback_used: false,
  content: "สวัสดี",
  finish_reason: "stop",
  usage: { input_tokens: 1, output_tokens: 1, total_tokens: 2, source: "provider" },
  estimated_cost_usd: 0,
  latency_ms: 5,
  output_trust: "untrusted_model_output",
};

test("generate ส่งบัตรและ body ไปที่ /api/ai/generate", async () => {
  let seen: { url: string; init: RequestInit } | null = null;
  const gw = new AiGateway({
    token: async () => "tok-1",
    fetch: (async (url: string, init: RequestInit) => {
      seen = { url, init };
      return Response.json(ok);
    }) as typeof fetch,
  });
  const r = await gw.generate({
    route: "shop-a.desc",
    prompt_version: "v1",
    messages: [{ role: "user", content: "hi" }],
  });
  assert.equal(r.content, "สวัสดี");
  assert.equal(must(seen).url, "https://api.bookchaowalit.com/api/ai/generate");
  assert.equal((must(seen).init.headers as Record<string, string>).authorization, "Bearer tok-1");
  assert.equal(JSON.parse(must(seen).init.body as string).route, "shop-a.desc");
});

test("ask คืนข้อความ และใส่ system prompt ให้", async () => {
  let body: any;
  const gw = new AiGateway({
    token: "t",
    fetch: (async (_u: string, init: RequestInit) => {
      body = JSON.parse(init.body as string);
      return Response.json(ok);
    }) as typeof fetch,
  });
  assert.equal(await gw.ask("r", "hi", { system: "ตอบสั้น" }), "สวัสดี");
  assert.deepEqual(
    body.messages.map((m: any) => m.role),
    ["system", "user"],
  );
  assert.equal(body.profile, "fast");
});

test("แปลง error ของ gateway: 400 ไม่ต้องลองใหม่, 429/5xx ลองใหม่ได้, เน็ตหลุดลองใหม่ได้", async () => {
  const reply = (status: number, headers: Record<string, string> = {}) =>
    new AiGateway({
      token: "t",
      fetch: (async () =>
        Response.json({ error: "nope", code: "bad" }, { status, headers })) as typeof fetch,
    });
  await assert.rejects(
    reply(400).ask("r", "x"),
    (e: GatewayError) => e.status === 400 && !e.retryable && e.code === "bad",
  );
  await assert.rejects(
    reply(429, { "retry-after": "7" }).ask("r", "x"),
    (e: GatewayError) => e.retryable && e.retryAfterSec === 7,
  );
  await assert.rejects(reply(503).ask("r", "x"), (e: GatewayError) => e.retryable);
  const down = new AiGateway({
    token: "t",
    fetch: (async () => {
      throw new TypeError("fetch failed");
    }) as typeof fetch,
  });
  await assert.rejects(
    down.ask("r", "x"),
    (e: GatewayError) => e.retryable && e.code === "network_error",
  );
});

test("ไม่ยอม baseUrl ที่ไม่ใช่ https", () => {
  assert.throws(() => new AiGateway({ token: "t", baseUrl: "http://api.example.com" }));
  assert.throws(() => new AiGateway({ token: "t", baseUrl: "https://u:p@api.example.com" }));
  new AiGateway({ token: "t", baseUrl: "http://localhost:8787" });
});
