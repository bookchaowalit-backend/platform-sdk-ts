/**
 * บัตรของ "บริการ" (ไม่ใช่ของคน): client_credentials + private_key_jwt (platform-identity docs/SERVICE-CLIENTS.md)
 * บริการเซ็นใบยืนยันตัว (assertion) ด้วยกุญแจส่วนตัวของมัน แล้วแลกเป็นบัตรของ API ปลายทาง (audience)
 * ใช้ WebCrypto จึงรันได้ทั้ง Node และ Cloudflare Workers; เก็บบัตรไว้ใช้ซ้ำจนใกล้หมดอายุ
 * ย้ายมาจาก productivity-tracking-web (src/lib/tracking-cell.ts) และ platform-mcp-remote-worker (platformToken)
 * ไม่อ่าน body ของคำตอบที่ผิดพลาด: แจ้งแค่ status (ข้อความจาก identity อาจมีรายละเอียดที่ไม่ควรลง log)
 */
import { IdentityError } from "../errors.ts";
import { discardBody, globalFetch, isRedirect, NO_REDIRECT } from "../redirect.ts";

export const CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

export type ServiceTokenClientOptions = {
  /** เช่น https://identity-api-production-fad1.up.railway.app */
  identityUrl: string;
  /** client id ที่ลงทะเบียนไว้ใน identity เช่น "tracking-web" */
  clientId: string;
  /** กุญแจส่วนตัว RSA แบบ PEM ("BEGIN PRIVATE KEY" หรือ "BEGIN RSA PRIVATE KEY") หรือ CryptoKey ที่ import ไว้แล้ว */
  privateKey: string | CryptoKey;
  /** ต่ออายุก่อนหมดเท่านี้วินาที (ค่าเริ่มต้น 60) */
  refreshMarginSec?: number;
  /** อายุบัตรเมื่อ identity ไม่บอก expires_in (ค่าเริ่มต้น 300) */
  defaultLifetimeSec?: number;
  /** ส่ง client_id ในฟอร์มด้วย (ค่าเริ่มต้น true) */
  sendClientId?: boolean;
  /** ไม่ยอมคำตอบที่ไม่มี expires_in เป็นบวก (ค่าเริ่มต้น false = ใช้ defaultLifetimeSec) */
  requireExpiresIn?: boolean;
  /** อ่านคำตอบของ identity ได้ไม่เกินเท่านี้ไบต์ (ค่าเริ่มต้น 16 KiB) */
  maxResponseBytes?: number;
  timeoutMs?: number;
  fetch?: typeof fetch;
  now?: () => number;
};

export type ServiceTokenRequest = {
  audience: string;
  scopes?: readonly string[];
  /** ยกเลิกคำขอจากฝั่งผู้เรียก (เช่น เส้นตายของงานทั้งงาน) รวมกับ timeoutMs; คำขอที่มี signal ไม่ใช้คำขอร่วมกับคนอื่น (ใช้ร่วมแค่บัตรที่ได้แล้ว) */
  signal?: AbortSignal;
  /** fetch สำหรับคำขอนี้ (แทน fetch ของ client) เช่น fetcher ที่ผูกกับคำขอของ Worker */
  fetch?: typeof fetch;
};

const b64url = (bytes: Uint8Array) =>
  btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
const jsonPart = (v: unknown) => b64url(new TextEncoder().encode(JSON.stringify(v)));

function derLength(n: number): number[] {
  if (n < 0x80) return [n];
  const out: number[] = [];
  for (let v = n; v > 0; v >>= 8) out.unshift(v & 0xff);
  return [0x80 | out.length, ...out];
}
const der = (tag: number, body: Uint8Array) =>
  Uint8Array.from([tag, ...derLength(body.length), ...body]);

/** ห่อกุญแจ PKCS#1 เป็น PKCS#8 (WebCrypto import ได้แต่ PKCS#8) */
function pkcs1ToPkcs8(pkcs1: Uint8Array): Uint8Array {
  const version = Uint8Array.from([0x02, 0x01, 0x00]);
  const algorithm = Uint8Array.from([
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
  ]);
  return der(0x30, Uint8Array.from([...version, ...algorithm, ...der(0x04, pkcs1)]));
}

export async function importRsaPrivateKey(pem: string): Promise<CryptoKey> {
  const m =
    /^-----BEGIN (RSA )?PRIVATE KEY-----([A-Za-z0-9+/=\s]+)-----END (RSA )?PRIVATE KEY-----$/.exec(
      pem.trim(),
    );
  const [, rsa, body, rsaEnd] = m ?? [];
  if (body === undefined || Boolean(rsa) !== Boolean(rsaEnd))
    throw new Error("กุญแจส่วนตัวต้องเป็น PEM แบบ PRIVATE KEY หรือ RSA PRIVATE KEY");
  const raw = Uint8Array.from(atob(body.replace(/\s+/g, "")), (c) => c.charCodeAt(0));
  const keyData = (rsa ? pkcs1ToPkcs8(raw) : raw) as Uint8Array<ArrayBuffer>;
  return crypto.subtle.importKey(
    "pkcs8",
    keyData,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"],
  );
}

export class ServiceTokenClient {
  readonly baseUrl: string;
  private o: Required<Omit<ServiceTokenClientOptions, "privateKey" | "identityUrl">>;
  private key: Promise<CryptoKey>;
  private cache = new Map<string, { token: string; expiresAt: number }>();
  private inflight = new Map<string, Promise<string>>();

  constructor(o: ServiceTokenClientOptions) {
    const u = new URL(o.identityUrl);
    const loopback = ["127.0.0.1", "localhost", "[::1]"].includes(u.hostname);
    if (
      (u.protocol !== "https:" && !(u.protocol === "http:" && loopback)) ||
      u.username ||
      u.password ||
      u.search ||
      u.hash
    ) {
      throw new Error(`identityUrl ไม่ถูกต้อง: ${o.identityUrl}`);
    }
    if (!o.clientId) throw new Error("ต้องมี clientId");
    this.baseUrl = `${u.origin}${u.pathname.replace(/\/+$/, "")}`;
    this.o = {
      clientId: o.clientId,
      refreshMarginSec: o.refreshMarginSec ?? 60,
      defaultLifetimeSec: o.defaultLifetimeSec ?? 300,
      sendClientId: o.sendClientId ?? true,
      requireExpiresIn: o.requireExpiresIn ?? false,
      maxResponseBytes: o.maxResponseBytes ?? 16 * 1024,
      timeoutMs: o.timeoutMs ?? 10_000,
      fetch: o.fetch ?? globalFetch,
      now: o.now ?? Date.now,
    };
    const k = o.privateKey;
    this.key = typeof k === "string" ? importRsaPrivateKey(k) : Promise.resolve(k);
    this.key.catch(() => undefined); // แจ้งตอนขอบัตรครั้งแรก ไม่ใช่ unhandled rejection
  }

  /** บัตรสำหรับ audience นี้ (และ scope เหล่านี้); ใช้บัตรเดิมถ้ายังไม่ใกล้หมดอายุ; ขอพร้อมกันหลายที่ได้คำขอเดียว */
  token(req: ServiceTokenRequest): Promise<string> {
    const id = cacheKey(req);
    const hit = this.cache.get(id);
    if (hit && hit.expiresAt - this.o.refreshMarginSec * 1000 > this.o.now())
      return Promise.resolve(hit.token);
    // เวลาของผู้ขอแต่ละคนต่างกัน: คำขอที่มี signal แลกบัตรเอง ไม่ผูกกับเส้นตายของคนอื่น
    if (req.signal) return this.fetchToken(req);
    const running = this.inflight.get(id);
    if (running) return running;
    const p = this.fetchToken(req).finally(() => this.inflight.delete(id));
    this.inflight.set(id, p);
    return p;
  }

  /** ทิ้งบัตรที่เก็บไว้ (เช่น API ปลายทางตอบ 401) ไม่ใส่ audience = ทิ้งทั้งหมด */
  invalidate(req?: ServiceTokenRequest): void {
    if (req) this.cache.delete(cacheKey(req));
    else this.cache.clear();
  }

  private async assertion(): Promise<string> {
    const now = Math.floor(this.o.now() / 1000);
    const id = this.o.clientId;
    const unsigned = `${jsonPart({ alg: "RS256", typ: "JWT" })}.${jsonPart({ iss: id, sub: id, aud: `${this.baseUrl}/v1/token`, iat: now, exp: now + 60, jti: crypto.randomUUID() })}`;
    const sig = await crypto.subtle.sign(
      "RSASSA-PKCS1-v1_5",
      await this.key,
      new TextEncoder().encode(unsigned),
    );
    return `${unsigned}.${b64url(new Uint8Array(sig))}`;
  }

  private async fetchToken(req: ServiceTokenRequest): Promise<string> {
    const form = new URLSearchParams({
      grant_type: "client_credentials",
      client_assertion_type: CLIENT_ASSERTION_TYPE,
      client_assertion: await this.assertion(),
      audience: req.audience,
    });
    if (req.scopes?.length) form.set("scope", req.scopes.join(" "));
    if (this.o.sendClientId) form.set("client_id", this.o.clientId);
    let res: Response;
    try {
      res = await (req.fetch ?? this.o.fetch)(`${this.baseUrl}/v1/token`, {
        method: "POST",
        headers: {
          accept: "application/json",
          "content-type": "application/x-www-form-urlencoded",
        },
        body: form.toString(),
        cache: "no-store",
        redirect: NO_REDIRECT,
        signal: req.signal
          ? AbortSignal.any([req.signal, AbortSignal.timeout(this.o.timeoutMs)])
          : AbortSignal.timeout(this.o.timeoutMs),
      });
    } catch (err) {
      const timeout =
        (err as Error).name === "TimeoutError" || (err as Error).name === "AbortError";
      throw new IdentityError(timeout ? "identity ตอบช้าเกินเวลา" : "ติดต่อ identity ไม่ได้", {
        status: 0,
        kind: timeout ? "timeout" : "unreachable",
      });
    }
    if (isRedirect(res)) {
      discardBody(res);
      throw new IdentityError("identity ตอบด้วยการเปลี่ยนทาง (redirect)", {
        status: 0,
        kind: "unreachable",
        reason: "redirect",
        httpStatus: res.status || null,
      });
    }
    if (!res.ok) {
      discardBody(res);
      const ra = Number(res.headers.get("retry-after"));
      throw new IdentityError(`identity ไม่ออกบัตรบริการ (${res.status})`, {
        status: res.status,
        kind: "http",
        body: null,
        retryAfterSec: Number.isFinite(ra) && ra > 0 ? ra : null,
      });
    }
    const type = (res.headers.get("content-type") ?? "")
      .split(";", 1)
      .join("")
      .trim()
      .toLowerCase();
    const isJson = type === "application/json" || /^application\/[a-z0-9.+-]+\+json$/.test(type);
    const text = isJson
      ? await readLimited(res, this.o.maxResponseBytes)
      : (discardBody(res), null);
    if (isJson && text === null)
      throw new IdentityError("คำตอบของ identity ใหญ่เกินเพดาน", {
        status: res.status,
        kind: "bad_response",
        reason: "too_large",
      });
    let data: { access_token?: unknown; expires_in?: unknown } | null = null;
    try {
      data = text === null ? null : JSON.parse(text);
    } catch {
      data = null;
    }
    const expiresOk = typeof data?.expires_in === "number" && data.expires_in > 0;
    if (
      !data ||
      typeof data.access_token !== "string" ||
      !/^[\x21-\x7E]{16,8192}$/.test(data.access_token) ||
      (this.o.requireExpiresIn && !expiresOk)
    ) {
      throw new IdentityError("identity ตอบบัตรบริการไม่ถูกรูปแบบ", {
        status: res.status,
        kind: "bad_response",
      });
    }
    const life = expiresOk ? (data.expires_in as number) : this.o.defaultLifetimeSec;
    this.cache.set(cacheKey(req), {
      token: data.access_token,
      expiresAt: this.o.now() + life * 1000,
    });
    return data.access_token;
  }
}

/** อ่าน body เป็นข้อความไม่เกิน limit ไบต์; เกินแล้วหยุดอ่าน คืน null */
async function readLimited(res: Response, limit: number): Promise<string | null> {
  if (!res.body) return "";
  const reader = res.body.getReader();
  const parts: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > limit) {
      reader.cancel().catch(() => undefined);
      return null;
    }
    parts.push(value);
  }
  const all = new Uint8Array(size);
  let at = 0;
  for (const p of parts) {
    all.set(p, at);
    at += p.byteLength;
  }
  return new TextDecoder().decode(all);
}

const cacheKey = (r: ServiceTokenRequest) =>
  `${r.audience}|${[...(r.scopes ?? [])].sort().join(" ")}`;
