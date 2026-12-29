import { test } from "node:test";
import assert from "node:assert/strict";
import { must } from "./must.ts";
import { generateKeyPairSync, createVerify } from "node:crypto";
import { IdentityError, ServiceTokenClient } from "../src/index.ts";

const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const PKCS8 = privateKey.export({ type: "pkcs8", format: "pem" }) as string;
const PKCS1 = privateKey.export({ type: "pkcs1", format: "pem" }) as string;
const URL_ = "https://identity.test";
const TOKEN = "service-access-token-0123456789";

function fake(reply: () => Response | Promise<Response>) {
  const calls: { url: string; form: Record<string, string>; init: RequestInit }[] = [];
  const fn = (async (url: string, init: RequestInit) => {
    calls.push({ url, form: Object.fromEntries(new URLSearchParams(init.body as string)), init });
    return reply();
  }) as typeof fetch;
  return { fn, calls };
}
const ok =
  (expires_in: number | undefined = 600) =>
  () =>
    Response.json({ access_token: TOKEN, token_type: "Bearer", expires_in });

function verifyAssertion(jwt: string) {
  const [h, p, s] = jwt.split(".");
  const v = createVerify("RSA-SHA256");
  v.update(`${h}.${p}`);
  assert.ok(v.verify(publicKey, Buffer.from(must(s), "base64url")), "ลายเซ็นของ assertion ถูกต้อง");
  return {
    header: JSON.parse(Buffer.from(must(h), "base64url").toString()),
    claims: JSON.parse(Buffer.from(must(p), "base64url").toString()),
  };
}

test("แลกบัตรบริการด้วย assertion ที่เซ็นแล้ว (PKCS#8 และ PKCS#1)", async () => {
  for (const pem of [PKCS8, PKCS1]) {
    const f = fake(ok());
    const c = new ServiceTokenClient({
      identityUrl: `${URL_}/`,
      clientId: "tracking-web",
      privateKey: pem,
      fetch: f.fn,
    });
    assert.equal(await c.token({ audience: "tracking-api", scopes: ["b:write", "a:read"] }), TOKEN);
    const { url, form, init } = must(f.calls[0]);
    assert.equal(url, `${URL_}/v1/token`);
    assert.equal(init.redirect, "manual");
    assert.equal(form.grant_type, "client_credentials");
    assert.equal(
      form.client_assertion_type,
      "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    );
    assert.equal(form.audience, "tracking-api");
    assert.equal(form.scope, "b:write a:read");
    assert.equal(form.client_id, "tracking-web");
    const { header, claims } = verifyAssertion(must(form.client_assertion));
    assert.equal(header.alg, "RS256");
    assert.equal(claims.iss, "tracking-web");
    assert.equal(claims.sub, "tracking-web");
    assert.equal(claims.aud, `${URL_}/v1/token`);
    assert.equal(claims.exp - claims.iat, 60);
    assert.ok(claims.jti);
  }
});

test("ใช้บัตรเดิมจนใกล้หมดอายุ, ขอพร้อมกันได้คำขอเดียว, invalidate แล้วขอใหม่", async () => {
  let now = 1_000_000;
  const f = fake(ok(300));
  const c = new ServiceTokenClient({
    identityUrl: URL_,
    clientId: "x",
    privateKey: PKCS8,
    fetch: f.fn,
    now: () => now,
    sendClientId: false,
  });
  await Promise.all([
    c.token({ audience: "a" }),
    c.token({ audience: "a" }),
    c.token({ audience: "a" }),
  ]);
  assert.equal(f.calls.length, 1);
  assert.equal(must(f.calls[0]).form.client_id, undefined);
  assert.equal(must(f.calls[0]).form.scope, undefined);
  now += 239_000;
  await c.token({ audience: "a" });
  assert.equal(f.calls.length, 1, "ยังเหลือเกิน 60 วินาที");
  now += 2_000;
  await c.token({ audience: "a" });
  assert.equal(f.calls.length, 2, "เหลือไม่ถึง 60 วินาที ขอใหม่");
  await c.token({ audience: "b" });
  assert.equal(f.calls.length, 3, "audience อื่นเป็นบัตรอีกใบ");
  c.invalidate({ audience: "a" });
  await c.token({ audience: "a" });
  assert.equal(f.calls.length, 4);
});

test("ไม่มี expires_in ใช้ 300 วินาที", async () => {
  let now = 0;
  const f = fake(() => Response.json({ access_token: TOKEN }));
  const c = new ServiceTokenClient({
    identityUrl: URL_,
    clientId: "x",
    privateKey: PKCS8,
    fetch: f.fn,
    now: () => now,
  });
  await c.token({ audience: "a" });
  now = 239_000;
  await c.token({ audience: "a" });
  assert.equal(f.calls.length, 1);
  now = 241_000;
  await c.token({ audience: "a" });
  assert.equal(f.calls.length, 2);
});

test("ข้อผิดพลาด: แจ้ง status แต่ไม่เก็บ body, บัตรผิดรูปแบบ, ติดต่อไม่ได้, กุญแจผิด", async () => {
  const deny = new ServiceTokenClient({
    identityUrl: URL_,
    clientId: "x",
    privateKey: PKCS8,
    fetch: fake(() =>
      Response.json(
        { error: "invalid_client", detail: "SECRET" },
        { status: 401, headers: { "retry-after": "5" } },
      ),
    ).fn,
  });
  await assert.rejects(
    deny.token({ audience: "a" }),
    (e: IdentityError) =>
      e.kind === "http" &&
      e.status === 401 &&
      e.body === null &&
      e.retryAfterSec === 5 &&
      !e.message.includes("SECRET"),
  );
  const bad = new ServiceTokenClient({
    identityUrl: URL_,
    clientId: "x",
    privateKey: PKCS8,
    fetch: fake(() => Response.json({ access_token: "short" })).fn,
  });
  await assert.rejects(
    bad.token({ audience: "a" }),
    (e: IdentityError) => e.kind === "bad_response",
  );
  const down = new ServiceTokenClient({
    identityUrl: URL_,
    clientId: "x",
    privateKey: PKCS8,
    fetch: (async () => {
      throw new TypeError("fetch failed");
    }) as typeof fetch,
  });
  await assert.rejects(
    down.token({ audience: "a" }),
    (e: IdentityError) => e.kind === "unreachable" && e.status === 0,
  );
  const wrongKey = new ServiceTokenClient({
    identityUrl: URL_,
    clientId: "x",
    privateKey: "not a key",
    fetch: fake(ok()).fn,
  });
  await assert.rejects(wrongKey.token({ audience: "a" }), /PEM/);
  assert.throws(
    () =>
      new ServiceTokenClient({
        identityUrl: "http://identity.test",
        clientId: "x",
        privateKey: PKCS8,
      }),
    /identityUrl/,
  );
});

test("signal ของผู้เรียกยกเลิกคำขอได้ (kind timeout)", async () => {
  const hang = (async (_u: string, init: RequestInit) =>
    new Promise<Response>((_, reject) =>
      must(init.signal).addEventListener("abort", () => reject(must(init.signal).reason)),
    )) as typeof fetch;
  const c = new ServiceTokenClient({
    identityUrl: URL_,
    clientId: "x",
    privateKey: PKCS8,
    fetch: hang,
    timeoutMs: 60_000,
  });
  const ctl = new AbortController();
  const p = c.token({ audience: "a", signal: ctl.signal });
  setTimeout(() => ctl.abort(), 10);
  await assert.rejects(p, (e: IdentityError) => e.kind === "timeout" && e.status === 0);
});

test("คำขอที่มี signal แลกบัตรเอง ไม่ล้มตามเส้นตายของคนอื่น", async () => {
  let n = 0;
  // identity ตอบหลัง 50 ms; คำขอที่ถูกยกเลิกก่อนจะล้ม
  const fn = (async (_u: string, init: RequestInit) => {
    n += 1;
    const signal = must(init.signal);
    return new Promise<Response>((resolve, reject) => {
      if (signal.aborted) return reject(signal.reason);
      const t = setTimeout(
        () => resolve(Response.json({ access_token: TOKEN, expires_in: 600 })),
        50,
      );
      signal.addEventListener("abort", () => {
        clearTimeout(t);
        reject(signal.reason);
      });
    });
  }) as typeof fetch;
  const c = new ServiceTokenClient({
    identityUrl: URL_,
    clientId: "x",
    privateKey: PKCS8,
    fetch: fn,
    timeoutMs: 60_000,
  });
  const a = c.token({ audience: "a", signal: AbortSignal.timeout(10) });
  const b = c.token({ audience: "a", signal: new AbortController().signal });
  await assert.rejects(a, (e: IdentityError) => e.kind === "timeout");
  assert.equal(await b, TOKEN);
  assert.equal(
    await c.token({ audience: "a", signal: new AbortController().signal }),
    TOKEN,
    "บัตรที่ได้แล้วใช้ร่วมกัน",
  );
  assert.equal(n, 2);
});

test("คำตอบต้องเป็น JSON ไม่เกินเพดาน และ requireExpiresIn", async () => {
  const mk = (reply: () => Response, extra = {}) =>
    new ServiceTokenClient({
      identityUrl: URL_,
      clientId: "x",
      privateKey: PKCS8,
      fetch: fake(reply).fn,
      ...extra,
    });
  await assert.rejects(
    mk(
      () =>
        new Response(JSON.stringify({ access_token: TOKEN, expires_in: 60 }), {
          headers: { "content-type": "text/plain" },
        }),
    ).token({ audience: "a" }),
    (e: IdentityError) => e.kind === "bad_response",
  );
  await assert.rejects(
    mk(() => Response.json({ access_token: TOKEN, expires_in: 60, pad: "x".repeat(20_000) })).token(
      { audience: "a" },
    ),
    (e: IdentityError) => e.kind === "bad_response",
  );
  assert.equal(
    await mk(
      () => Response.json({ access_token: TOKEN, expires_in: 60, pad: "x".repeat(20_000) }),
      { maxResponseBytes: 64 * 1024 },
    ).token({ audience: "a" }),
    TOKEN,
  );
  await assert.rejects(
    mk(() => Response.json({ access_token: TOKEN }), { requireExpiresIn: true }).token({
      audience: "a",
    }),
    (e: IdentityError) => e.kind === "bad_response",
  );
  await assert.rejects(
    mk(() => Response.json({ access_token: TOKEN, expires_in: 0 }), {
      requireExpiresIn: true,
    }).token({ audience: "a" }),
    (e: IdentityError) => e.kind === "bad_response",
  );
  assert.equal(
    await mk(
      () =>
        new Response(JSON.stringify({ access_token: TOKEN, expires_in: 60 }), {
          headers: { "content-type": "application/json; charset=utf-8" },
        }),
    ).token({ audience: "a" }),
    TOKEN,
  );
});

test("fetch ต่อคำขอ, เหตุผลของ redirect และคำตอบใหญ่เกิน", async () => {
  const base = fake(ok());
  const own = fake(ok());
  const c = new ServiceTokenClient({
    identityUrl: URL_,
    clientId: "x",
    privateKey: PKCS8,
    fetch: base.fn,
  });
  await c.token({ audience: "a", fetch: own.fn });
  assert.equal(own.calls.length, 1);
  assert.equal(base.calls.length, 0);
  const moved = new ServiceTokenClient({
    identityUrl: URL_,
    clientId: "x",
    privateKey: PKCS8,
    fetch: fake(() => new Response(null, { status: 302, headers: { location: "https://x.test/" } }))
      .fn,
  });
  await assert.rejects(
    moved.token({ audience: "a" }),
    (e: IdentityError) =>
      e.kind === "unreachable" && e.status === 0 && e.reason === "redirect" && e.httpStatus === 302,
  );
  const big = new ServiceTokenClient({
    identityUrl: URL_,
    clientId: "x",
    privateKey: PKCS8,
    fetch: fake(() => Response.json({ access_token: TOKEN, pad: "x".repeat(20_000) })).fn,
  });
  await assert.rejects(
    big.token({ audience: "a" }),
    (e: IdentityError) =>
      e.kind === "bad_response" && e.reason === "too_large" && e.httpStatus === 200,
  );
});
