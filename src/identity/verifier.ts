/**
 * ตรวจบัตรผ่าน (access token) ที่ platform-identity ออก
 * รูปแบบบัตร (docs/CONTRACT-SURFACE.md ของ platform-identity): RS256 JWT มี iss, aud, sub, ws, iat, exp, jti
 * และอาจมี scope (คั่นด้วยช่องว่าง), act.sub (คนที่สั่งแทน), client_id (บัตรของ service)
 * ตรวจในแอปเองด้วยกุญแจสาธารณะ (JWKS) ที่เก็บไว้ ไม่ต้องถาม identity ทุกครั้ง
 */
import { AuthError, AuthUnavailableError } from "../errors.ts";
import { decodeJwt, verifySignature, type Jwk } from "./jwt.ts";
import { discardBody, globalFetch, isRedirect, NO_REDIRECT } from "../redirect.ts";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export type Principal = {
  /** identity id (UUID) */
  id: string;
  /** workspace (ลูกค้า/ทีม) ที่บัตรนี้ผูกไว้ */
  workspaceId: string;
  scopes: string[];
  /** คนที่สั่งจริง เมื่อเป็นบัตรที่ service ทำแทนคน */
  actorId: string | null;
  /** มีเมื่อเป็นบัตรของ service (client_credentials) */
  clientId: string | null;
  claims: Record<string, unknown>;
};

export type IdentityVerifierOptions = {
  /** เช่น https://identity-api-production-fad1.up.railway.app/.well-known/jwks.json */
  jwksUrl: string;
  /** ค่า iss ที่ต้องตรง (ช่วงย้ายระบบอาจเป็น "empire-platform"; ดู CONTRACT-SURFACE) */
  issuer: string;
  /** API ของแอปนี้ เช่น "ai-api" */
  audience: string;
  /** อายุ cache กุญแจ (ค่าเริ่มต้น 10 นาที ตามที่ cell อื่นใช้) */
  jwksCacheMs?: number;
  /** kid ที่ไม่รู้จัก → โหลดกุญแจใหม่ได้ไม่บ่อยกว่านี้ (ค่าเริ่มต้น 60 วินาที) */
  refetchMinMs?: number;
  clockSkewSec?: number;
  timeoutMs?: number;
  fetch?: typeof fetch;
  now?: () => number;
};

export class IdentityVerifier {
  private o: Required<Omit<IdentityVerifierOptions, "fetch" | "now">> & {
    fetch: typeof fetch;
    now: () => number;
  };
  private keys: Jwk[] | null = null;
  private loadedAt = 0;
  private lastFetchAt = -Infinity;
  private inflight: Promise<Jwk[]> | null = null;

  constructor(o: IdentityVerifierOptions) {
    const url = new URL(o.jwksUrl);
    const local = url.hostname === "localhost" || url.hostname === "127.0.0.1";
    if (url.protocol !== "https:" && !local) throw new Error("jwksUrl ต้องเป็น https");
    if (!o.issuer || !o.audience) throw new Error("ต้องระบุ issuer และ audience");
    this.o = {
      jwksCacheMs: 10 * 60_000,
      refetchMinMs: 60_000,
      clockSkewSec: 60,
      timeoutMs: 5_000,
      ...o,
      fetch: o.fetch ?? globalFetch,
      now: o.now ?? Date.now,
    };
  }

  /** ตรวจบัตร: ผ่าน → Principal; บัตรเสีย → AuthError; identity ติดต่อไม่ได้และไม่มีกุญแจ → AuthUnavailableError */
  async verify(token: string): Promise<Principal> {
    const jwt = decodeJwt(token);
    if (!jwt) throw new AuthError("บัตรรูปแบบไม่ถูกต้อง");
    if (jwt.header.alg !== "RS256") throw new AuthError("รับเฉพาะลายเซ็น RS256");
    const kid = typeof jwt.header.kid === "string" ? jwt.header.kid : undefined;

    let key = this.pick(await this.getKeys(false), kid);
    if (!key && this.canRefetch()) key = this.pick(await this.getKeys(true), kid);
    if (!key) throw new AuthError("ไม่รู้จักกุญแจที่เซ็นบัตรนี้");
    if (!(await verifySignature(jwt, key))) throw new AuthError("ลายเซ็นไม่ถูกต้อง");

    const c = jwt.payload;
    const nowSec = Math.floor(this.o.now() / 1000);
    const skew = this.o.clockSkewSec;
    if (c.iss !== this.o.issuer) throw new AuthError("ผู้ออกบัตรไม่ตรง");
    const aud = Array.isArray(c.aud) ? c.aud : [c.aud];
    if (!aud.includes(this.o.audience)) throw new AuthError("บัตรนี้ไม่ได้ออกให้ API นี้");
    if (typeof c.exp !== "number" || c.exp + skew < nowSec) throw new AuthError("บัตรหมดอายุ");
    if (typeof c.iat !== "number" || c.iat - skew > nowSec) throw new AuthError("เวลาออกบัตรผิด");
    if (typeof c.nbf === "number" && c.nbf - skew > nowSec) throw new AuthError("บัตรยังไม่ถึงเวลาใช้");
    if (typeof c.sub !== "string" || !UUID.test(c.sub)) throw new AuthError("sub ต้องเป็น UUID");
    if (typeof c.ws !== "string" || !UUID.test(c.ws)) throw new AuthError("ws ต้องเป็น UUID");
    if (typeof c.jti !== "string" || !c.jti) throw new AuthError("บัตรไม่มี jti");

    const act =
      c.act && typeof c.act === "object" ? (c.act as Record<string, unknown>).sub : undefined;
    return {
      id: c.sub,
      workspaceId: c.ws,
      scopes: typeof c.scope === "string" ? c.scope.split(" ").filter(Boolean) : [],
      actorId: typeof act === "string" ? act : null,
      clientId: typeof c.client_id === "string" ? c.client_id : null,
      claims: c,
    };
  }

  private pick(keys: Jwk[], kid: string | undefined): Jwk | undefined {
    const usable = keys.filter(
      (k) => k.kty === "RSA" && (!k.alg || k.alg === "RS256") && (!k.use || k.use === "sig"),
    );
    if (kid) return usable.find((k) => k.kid === kid);
    return usable.length === 1 ? usable[0] : undefined;
  }

  private canRefetch() {
    return this.o.now() - this.lastFetchAt >= this.o.refetchMinMs;
  }

  private async getKeys(force: boolean): Promise<Jwk[]> {
    const fresh = this.keys && this.o.now() - this.loadedAt < this.o.jwksCacheMs;
    if (fresh && !force) return this.keys!;
    if (!force && this.keys && !this.canRefetch()) return this.keys;
    try {
      this.inflight ??= this.fetchKeys().finally(() => {
        this.inflight = null;
      });
      return await this.inflight;
    } catch (err) {
      if (this.keys) return this.keys; // identity ล่ม: ใช้กุญแจเดิมไปก่อน
      throw new AuthUnavailableError(`โหลดกุญแจจาก identity ไม่ได้: ${(err as Error).message}`);
    }
  }

  private async fetchKeys(): Promise<Jwk[]> {
    this.lastFetchAt = this.o.now();
    const res = await this.o.fetch(this.o.jwksUrl, {
      signal: AbortSignal.timeout(this.o.timeoutMs),
      redirect: NO_REDIRECT,
    });
    if (isRedirect(res)) {
      discardBody(res);
      throw new Error("JWKS ถูกเปลี่ยนทาง (redirect)");
    }
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const body = (await res.json()) as { keys?: unknown };
    if (!Array.isArray(body.keys)) throw new Error("JWKS ไม่มี keys");
    this.keys = body.keys as Jwk[];
    this.loadedAt = this.o.now();
    return this.keys;
  }
}

/** อ่านบัตรจาก header Authorization: Bearer ... */
export function bearerToken(req: {
  headers: Headers | Record<string, string | string[] | undefined>;
}): string | null {
  const h =
    req.headers instanceof Headers ? req.headers.get("authorization") : req.headers.authorization;
  const v = Array.isArray(h) ? h[0] : h;
  const m = typeof v === "string" ? /^Bearer ([A-Za-z0-9._~+/=-]+)$/.exec(v.trim()) : null;
  return m?.[1] ?? null;
}

export type RequireResult =
  { principal: Principal; response?: undefined } | { principal?: undefined; response: Response };

/** ใช้ใน route: ต้องมีบัตรที่ถูกต้องและมีครบทุก scope ที่ระบุ ไม่งั้นได้ Response 401/403/503 กลับไปส่งต่อ */
export async function requireScopes(
  verifier: IdentityVerifier,
  req: Parameters<typeof bearerToken>[0],
  scopes: string[] = [],
): Promise<RequireResult> {
  const json = (status: number, error: string) =>
    new Response(JSON.stringify({ error }), {
      status,
      headers: {
        "content-type": "application/json",
        ...(status === 401 ? { "www-authenticate": "Bearer" } : {}),
      },
    });
  const token = bearerToken(req);
  if (!token) return { response: json(401, "ต้องเข้าสู่ระบบ") };
  try {
    const principal = await verifier.verify(token);
    if (!scopes.every((s) => principal.scopes.includes(s)))
      return { response: json(403, "ไม่มีสิทธิ์") };
    return { principal };
  } catch (err) {
    if (err instanceof AuthUnavailableError)
      return { response: json(503, "ระบบตรวจสิทธิ์ขัดข้อง ลองใหม่อีกครั้ง") };
    return { response: json(401, "บัตรผ่านไม่ถูกต้อง") };
  }
}
