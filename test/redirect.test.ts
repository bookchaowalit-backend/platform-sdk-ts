import { test } from "node:test";
import assert from "node:assert/strict";
import {
  AiGateway,
  GatewayError,
  IdentityClient,
  IdentityError,
  IdentityVerifier,
  AuthUnavailableError,
} from "../src/index.ts";

// Cloudflare Workers โยน TypeError ถ้าเห็น redirect: "error" จึงต้องส่ง "manual" แล้วไม่ตามเอง
function fake() {
  const modes: unknown[] = [];
  const fn = (async (_url: string, init: RequestInit) => {
    if (init.redirect === "error")
      throw new TypeError("Workers: redirect 'error' is not implemented");
    modes.push(init.redirect);
    return new Response(null, { status: 302, headers: { location: "https://evil.test/" } });
  }) as typeof fetch;
  return { fn, modes };
}

test("ทุกการเรียกใช้ redirect: manual และไม่ยอมคำตอบที่เปลี่ยนทาง", async () => {
  const f = fake();
  await assert.rejects(
    new AiGateway({ token: "t", fetch: f.fn }).ask("r", "x"),
    (e: GatewayError) => e.code === "redirect" && !e.retryable,
  );
  await assert.rejects(
    new IdentityClient({ identityUrl: "https://identity.test", fetch: f.fn }).workspaces("idt"),
    (e: IdentityError) => e.kind === "unreachable" && e.status === 0,
  );
  const v = new IdentityVerifier({
    jwksUrl: "https://identity.test/.well-known/jwks.json",
    issuer: "i",
    audience: "a",
    fetch: f.fn,
  });
  const tok = ["e30", "e30", ""].join("."); // {} . {} . (no sig)
  await assert.rejects(
    v.verify(`eyJhbGciOiJSUzI1NiIsImtpZCI6ImsifQ.${tok.split(".")[1]}.AA`),
    AuthUnavailableError,
  );
  assert.deepEqual(f.modes, ["manual", "manual", "manual"]);
});

test("คำตอบแบบ opaqueredirect (สถานะ 0) ก็ถูกปฏิเสธ", async () => {
  const opaque = {
    type: "opaqueredirect",
    status: 0,
    ok: false,
    headers: new Headers(),
    json: async () => null,
  } as unknown as Response;
  const fn = (async () => opaque) as typeof fetch;
  await assert.rejects(
    new AiGateway({ token: "t", fetch: fn }).ask("r", "x"),
    (e: GatewayError) => e.code === "redirect",
  );
});

test("fetch ของระบบถูกเรียกแบบไม่มี this (Workers ไม่ยอม Illegal invocation)", async () => {
  const real = globalThis.fetch;
  globalThis.fetch = function (this: unknown) {
    if (this !== undefined && this !== globalThis) throw new TypeError("Illegal invocation");
    return Promise.resolve(Response.json({ run_id: "r", status: "success", content: "ok" }));
  } as typeof fetch;
  try {
    assert.equal(await new AiGateway({ token: "t" }).ask("r", "x"), "ok");
    const v = new IdentityVerifier({
      jwksUrl: "https://identity.test/jwks",
      issuer: "i",
      audience: "a",
    });
    await assert.rejects(
      v.verify("eyJhbGciOiJSUzI1NiIsImtpZCI6ImsifQ.e30.AA"),
      (e: Error) => !/Illegal/.test(e.message),
    );
  } finally {
    globalThis.fetch = real;
  }
});

test("304 ไม่ใช่ redirect และ body ของ redirect ถูกปิด", async () => {
  let cancelled = 0;
  const body = () =>
    new ReadableStream({
      cancel() {
        cancelled += 1;
      },
    });
  const fn = (async () =>
    new Response(body(), {
      status: 307,
      headers: { location: "https://x.test/" },
    })) as typeof fetch;
  await assert.rejects(
    new AiGateway({ token: "t", fetch: fn }).ask("r", "x"),
    (e: GatewayError) => e.code === "redirect",
  );
  await assert.rejects(
    new IdentityClient({ identityUrl: "https://identity.test", fetch: fn }).workspaces("idt"),
    (e: IdentityError) => e.status === 0,
  );
  assert.equal(cancelled, 2);
  const notModified = (async () => new Response(null, { status: 304 })) as typeof fetch;
  await assert.rejects(
    new IdentityClient({ identityUrl: "https://identity.test", fetch: notModified }).call("/x"),
    (e: IdentityError) => e.kind === "http" && e.status === 304,
  );
});

test("ไม่รอให้ body ที่ค้างปิดเสร็จ", async () => {
  const stuck = {
    type: "default",
    status: 302,
    ok: false,
    headers: new Headers(),
    body: { cancel: () => new Promise(() => {}) },
  } as unknown as Response;
  const fn = (async () => stuck) as typeof fetch;
  await assert.rejects(
    new AiGateway({ token: "t", fetch: fn }).ask("r", "x"),
    (e: GatewayError) => e.code === "redirect",
  );
});
