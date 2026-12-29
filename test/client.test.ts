import { test } from "node:test";
import assert from "node:assert/strict";
import { must } from "./must.ts";
import { IdentityClient, IdentityError } from "../src/index.ts";

const URL_ = "https://identity.test";
type Seen = { url: string; init: RequestInit };

function client(reply: (s: Seen) => Response | Promise<Response>) {
  const seen: Seen[] = [];
  const c = new IdentityClient({
    identityUrl: URL_ + "/",
    fetch: (async (url: string, init: RequestInit) => {
      const s = { url, init };
      seen.push(s);
      return reply(s);
    }) as typeof fetch,
  });
  return { c, seen };
}

test("workspaces กรองตาม product และสถานะ", async () => {
  const { c, seen } = client(() =>
    Response.json({
      workspaces: [
        {
          workspace_id: "w1",
          slug: "a",
          name: "A",
          product: "finance",
          status: "active",
          roles: ["owner"],
        },
        {
          workspace_id: "w2",
          slug: "b",
          name: "B",
          product: "finance",
          status: "suspended",
          roles: [],
        },
        { workspace_id: "w3", slug: "c", name: "C", product: "crm", status: "active" },
      ],
    }),
  );
  const ws = await c.workspaces("idt", { product: "finance" });
  assert.deepEqual(
    ws.map((w) => w.id),
    ["w1"],
  );
  assert.deepEqual(must(ws[0]).roles, ["owner"]);
  assert.equal(must(seen[0]).url, `${URL_}/v1/me/workspaces`);
  assert.equal(must(seen[0]).init.method, "POST");
  assert.equal(must(seen[0]).init.cache, "no-store");
  assert.equal(must(seen[0]).init.redirect, "manual");
  assert.deepEqual(JSON.parse(must(seen[0]).init.body as string), { id_token: "idt" });
  assert.equal((await c.workspaces("idt", { activeOnly: false })).length, 3);
});

test("signup รับ workspace_id ทั้งสองรูปแบบ", async () => {
  const a = client(() => Response.json({ workspace_id: "w1", created: true }));
  assert.deepEqual(
    await a.c.signup("idt", { product: "finance", name: "A", slug: "a", code: "X" }),
    { workspaceId: "w1", created: true },
  );
  assert.deepEqual(JSON.parse(must(a.seen[0]).init.body as string), {
    id_token: "idt",
    product: "finance",
    code: "X",
    name: "A",
    slug: "a",
  });
  const b = client(() => Response.json({ workspace: { id: "w2" } }));
  assert.deepEqual(await b.c.signup("idt", { product: "finance", name: "A", slug: "a" }), {
    workspaceId: "w2",
    created: false,
  });
  const bad = client(() => Response.json({}));
  await assert.rejects(
    bad.c.signup("idt", { product: "finance", name: "A", slug: "a" }),
    (e: IdentityError) => e.kind === "bad_response",
  );
});

test("exchange ส่งฟอร์ม RFC 8693", async () => {
  const { c, seen } = client(() => Response.json({ access_token: "tok", expires_in: 600 }));
  assert.deepEqual(await c.exchange("idt", { workspaceId: "w1", audience: "finance-api" }), {
    accessToken: "tok",
    expiresIn: 600,
    scope: null,
  });
  const f = new URLSearchParams(must(seen[0]).init.body as string);
  assert.equal(f.get("grant_type"), "urn:ietf:params:oauth:grant-type:token-exchange");
  assert.equal(f.get("subject_token_type"), "urn:ietf:params:oauth:token-type:id_token");
  assert.equal(f.get("audience"), "finance-api");
  assert.equal(f.get("workspace"), "w1");
  assert.equal(f.has("scope"), false);
  assert.equal(
    (must(seen[0]).init.headers as Record<string, string>)["content-type"],
    "application/x-www-form-urlencoded",
  );
});

test("ข้อผิดพลาดเก็บ status, body และ retry-after ไว้ให้แอปแปลงเอง", async () => {
  const r = client(() => Response.json({ error: "invalid_grant" }, { status: 400 }));
  await assert.rejects(
    r.c.acceptInvitation("idt", "code"),
    (e: IdentityError) =>
      e.kind === "http" && e.status === 400 && (e.body as any).error === "invalid_grant",
  );
  const rl = client(() => new Response("busy", { status: 429, headers: { "retry-after": "5" } }));
  await assert.rejects(
    rl.c.workspaces("idt"),
    (e: IdentityError) => e.status === 429 && e.retryAfterSec === 5 && e.body === null,
  );
  const cut = client(() => new Response("{not json", { status: 200 }));
  await assert.rejects(cut.c.workspaces("idt"), (e: IdentityError) => e.kind === "bad_response");
  const down = new IdentityClient({
    identityUrl: URL_,
    fetch: (async () => {
      throw new TypeError("fetch failed");
    }) as typeof fetch,
  });
  await assert.rejects(
    down.workspaces("idt"),
    (e: IdentityError) => e.kind === "unreachable" && e.status === 0,
  );
  const slow = new IdentityClient({
    identityUrl: URL_,
    fetch: (async () => {
      throw new DOMException("t", "TimeoutError");
    }) as typeof fetch,
  });
  await assert.rejects(slow.workspaces("idt"), (e: IdentityError) => e.kind === "timeout");
});

test("call ส่งบัตรไปที่ endpoint อื่น และ 204 คืน null", async () => {
  const { c, seen } = client(() => new Response(null, { status: 204 }));
  assert.equal(
    await c.call("/v1/workspaces/w1/members/m1", { method: "DELETE", bearer: "tok" }),
    null,
  );
  assert.equal(must(seen[0]).init.method, "DELETE");
  assert.equal((must(seen[0]).init.headers as Record<string, string>).authorization, "Bearer tok");
});

test("ไม่ยอม URL ที่ไม่ปลอดภัย", () => {
  for (const u of [
    "http://identity.test",
    "https://u:p@identity.test",
    "https://identity.test/?x=1",
    "https://identity.test/#a",
  ]) {
    assert.throws(() => new IdentityClient({ identityUrl: u }), u);
  }
  assert.equal(
    new IdentityClient({ identityUrl: "http://localhost:8000/" }).baseUrl,
    "http://localhost:8000",
  );
});
