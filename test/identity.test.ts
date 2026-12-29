import { test } from "node:test";
import assert from "node:assert/strict";
import { must } from "./must.ts";
import {
  IdentityVerifier,
  requireScopes,
  exchangeGoogleIdToken,
  AuthError,
  AuthUnavailableError,
} from "../src/index.ts";
import { b64urlEncode } from "../src/identity/jwt.ts";

const ISS = "https://identity.test";
const JWKS = `${ISS}/.well-known/jwks.json`;
const SUB = "11111111-1111-4111-8111-111111111111";
const WS = "22222222-2222-4222-8222-222222222222";
const enc = new TextEncoder();

async function rsaKey(kid: string) {
  const kp = await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"],
  );
  const jwk = {
    ...(await crypto.subtle.exportKey("jwk", kp.publicKey)),
    kid,
    alg: "RS256",
    use: "sig",
  };
  return { kid, priv: kp.privateKey, jwk };
}

async function sign(
  key: { kid: string; priv: CryptoKey },
  claims: Record<string, unknown>,
  header: Record<string, unknown> = {},
) {
  const h = b64urlEncode(
    enc.encode(JSON.stringify({ alg: "RS256", typ: "JWT", kid: key.kid, ...header })),
  );
  const p = b64urlEncode(enc.encode(JSON.stringify(claims)));
  const sig = new Uint8Array(
    await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key.priv, enc.encode(`${h}.${p}`)),
  );
  return `${h}.${p}.${b64urlEncode(sig)}`;
}

const NOW = 1_800_000_000_000;
const base = (over: Record<string, unknown> = {}) => ({
  iss: ISS,
  aud: "ai-api",
  sub: SUB,
  ws: WS,
  iat: NOW / 1000,
  exp: NOW / 1000 + 600,
  jti: "j1",
  scope: "ai:generate ai:read",
  ...over,
});

function setup(keys: { jwk: object }[]) {
  const state = { keys: keys.map((k) => k.jwk), calls: 0, down: false, t: NOW };
  const fetchFn = (async (url: string) => {
    state.calls++;
    if (state.down) throw new TypeError("fetch failed");
    assert.equal(url, JWKS);
    return Response.json({ keys: state.keys });
  }) as typeof fetch;
  const v = new IdentityVerifier({
    jwksUrl: JWKS,
    issuer: ISS,
    audience: "ai-api",
    fetch: fetchFn,
    now: () => state.t,
  });
  return { v, state };
}

test("บัตรถูกต้อง → ได้ identity, workspace, scope", async () => {
  const k = await rsaKey("a");
  const { v } = setup([k]);
  const p = await v.verify(
    await sign(
      k,
      base({ act: { sub: "33333333-3333-4333-8333-333333333333" }, client_id: "shop-a" }),
    ),
  );
  assert.equal(p.id, SUB);
  assert.equal(p.workspaceId, WS);
  assert.deepEqual(p.scopes, ["ai:generate", "ai:read"]);
  assert.equal(p.actorId, "33333333-3333-4333-8333-333333333333");
  assert.equal(p.clientId, "shop-a");
});

test("บัตรเสียทุกแบบถูกปฏิเสธ", async () => {
  const k = await rsaKey("a");
  const other = await rsaKey("a"); // kid เดียวกันแต่คนละกุญแจ = ปลอม
  const { v } = setup([k]);
  const bad: Array<[string, Promise<string> | string]> = [
    ["ผิด API", sign(k, base({ aud: "crm-api" }))],
    ["ผิดผู้ออก", sign(k, base({ iss: "https://evil.test" }))],
    ["หมดอายุ", sign(k, base({ exp: NOW / 1000 - 120 }))],
    ["ออกในอนาคต", sign(k, base({ iat: NOW / 1000 + 600 }))],
    ["sub ไม่ใช่ UUID", sign(k, base({ sub: "google:123" }))],
    ["ไม่มี ws", sign(k, base({ ws: undefined }))],
    ["ไม่มี jti", sign(k, base({ jti: undefined }))],
    ["ลายเซ็นปลอม", sign(other, base())],
    [
      "alg none",
      `${b64urlEncode(enc.encode('{"alg":"none"}'))}.${b64urlEncode(enc.encode(JSON.stringify(base())))}.`,
    ],
    ["HS256", sign(k, base(), { alg: "HS256" })],
    ["ขยะ", "abc"],
  ];
  for (const [name, t] of bad) await assert.rejects(v.verify(await t), AuthError, name);
});

test("aud เป็น array ก็ได้ และเผื่อนาฬิกาคลาด 60 วินาที", async () => {
  const k = await rsaKey("a");
  const { v } = setup([k]);
  await v.verify(await sign(k, base({ aud: ["platform-api", "ai-api"], exp: NOW / 1000 - 30 })));
});

test("เก็บกุญแจไว้ใช้ซ้ำ, เปลี่ยนกุญแจแล้วโหลดใหม่ แต่ไม่ถี่เกินนาทีละครั้ง", async () => {
  const a = await rsaKey("a");
  const b = await rsaKey("b");
  const { v, state } = setup([a]);
  await v.verify(await sign(a, base()));
  await v.verify(await sign(a, base()));
  assert.equal(state.calls, 1);
  state.keys = [a.jwk, b.jwk];
  state.t += 61_000;
  await v.verify(await sign(b, base({ iat: state.t / 1000, exp: state.t / 1000 + 600 })));
  assert.equal(state.calls, 2);
  const c = await rsaKey("c");
  await assert.rejects(
    v.verify(await sign(c, base({ iat: state.t / 1000, exp: state.t / 1000 + 600 }))),
    AuthError,
  );
  assert.equal(state.calls, 2, "kid แปลก ๆ รัว ๆ ต้องไม่ทำให้ยิง identity ถี่");
});

test("identity ล่ม: มีกุญแจเดิม → ใช้ต่อ; ไม่เคยมี → AuthUnavailableError (503)", async () => {
  const k = await rsaKey("a");
  const { v, state } = setup([k]);
  await v.verify(await sign(k, base()));
  state.down = true;
  state.t += 11 * 60_000;
  await v.verify(await sign(k, base({ iat: state.t / 1000, exp: state.t / 1000 + 600 })));

  const fresh = setup([k]);
  fresh.state.down = true;
  await assert.rejects(fresh.v.verify(await sign(k, base())), AuthUnavailableError);
});

test("requireScopes ตอบ 401 / 403 / 503 / ผ่าน", async () => {
  const k = await rsaKey("a");
  const { v } = setup([k]);
  const req = (t?: string) => ({ headers: new Headers(t ? { authorization: `Bearer ${t}` } : {}) });
  assert.equal((await requireScopes(v, req())).response?.status, 401);
  assert.equal((await requireScopes(v, req("x.y.z"))).response?.status, 401);
  const good = await sign(k, base());
  assert.equal((await requireScopes(v, req(good), ["billing:write"])).response?.status, 403);
  assert.equal((await requireScopes(v, req(good), ["ai:generate"])).principal?.id, SUB);
  assert.equal(
    (await requireScopes(v, { headers: { authorization: `Bearer ${good}` } })).principal
      ?.workspaceId,
    WS,
  );

  const down = setup([k]);
  down.state.down = true;
  assert.equal((await requireScopes(down.v, req(good))).response?.status, 503);
});

test("แลก Google id_token เป็นบัตรของ identity", async () => {
  let sent: URLSearchParams | null = null;
  const fetchFn = (async (url: string, init: RequestInit) => {
    assert.equal(url, `${ISS}/v1/token`);
    sent = new URLSearchParams(init.body as string);
    return Response.json({ access_token: "tok", token_type: "Bearer", expires_in: 600 });
  }) as typeof fetch;
  const r = await exchangeGoogleIdToken({
    identityUrl: ISS + "/",
    googleIdToken: "g",
    audience: "ai-api",
    workspaceId: WS,
    scopes: ["ai:generate"],
    fetch: fetchFn,
  });
  assert.deepEqual(r, { accessToken: "tok", expiresIn: 600, scope: null });
  assert.equal(must(sent).get("grant_type"), "urn:ietf:params:oauth:grant-type:token-exchange");
  assert.equal(must(sent).get("subject_token_type"), "urn:ietf:params:oauth:token-type:id_token");
  assert.equal(must(sent).get("workspace"), WS);
  assert.equal(must(sent).get("scope"), "ai:generate");

  const reply = (status: number) =>
    (async () => Response.json({ error: "invalid_grant" }, { status })) as typeof fetch;
  await assert.rejects(
    exchangeGoogleIdToken({
      identityUrl: ISS,
      googleIdToken: "g",
      audience: "ai-api",
      workspaceId: WS,
      fetch: reply(400),
    }),
    AuthError,
  );
  await assert.rejects(
    exchangeGoogleIdToken({
      identityUrl: ISS,
      googleIdToken: "g",
      audience: "ai-api",
      workspaceId: WS,
      fetch: reply(503),
    }),
    AuthUnavailableError,
  );
});
