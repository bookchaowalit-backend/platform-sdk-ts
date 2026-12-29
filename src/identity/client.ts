/**
 * คุยกับ platform-identity แทนแอป: workspace ของฉัน, สมัคร, รับคำเชิญ, แลกบัตร
 * ย้ายมาจาก finance-suite-web (lib/server/identity.ts) เพื่อให้ SaaS ทุกตัวใช้ร่วมกัน
 * ทุกคำขอมีเวลาจำกัด ไม่ตาม redirect ไม่ใช้ cache; ข้อผิดพลาดเป็น IdentityError ที่มี status และ body ให้แอปแปลงเอง
 */
import { IdentityError } from "../errors.ts";
import { discardBody, isRedirect, NO_REDIRECT } from "../redirect.ts";

export const TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange";
export const ID_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:id_token";

export type Workspace = {
  id: string;
  slug: string;
  name: string;
  product: string;
  status: string;
  roles: string[];
};

export type IdentityClientOptions = {
  /** เช่น https://identity-api-production-fad1.up.railway.app */
  identityUrl: string;
  timeoutMs?: number;
  fetch?: typeof fetch;
};

type RawWorkspace = {
  workspace_id: string;
  slug: string;
  name: string;
  product: string;
  status: string;
  roles?: string[];
};

export class IdentityClient {
  readonly baseUrl: string;
  private timeoutMs: number;
  private fetchImpl: typeof fetch | undefined;

  constructor(o: IdentityClientOptions) {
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
    this.baseUrl = `${u.origin}${u.pathname.replace(/\/+$/, "")}`;
    this.timeoutMs = o.timeoutMs ?? 25_000;
    this.fetchImpl = o.fetch;
  }

  url(path: string): string {
    return `${this.baseUrl}${path}`;
  }

  /** workspace ทั้งหมดของคนนี้ (identity ตรวจ id_token ที่นี่); ส่ง product เพื่อเอาเฉพาะของแอปนี้ที่ยังใช้งานได้ */
  async workspaces(
    idToken: string,
    filter: { product?: string; activeOnly?: boolean } = {},
  ): Promise<Workspace[]> {
    const body = await this.request<{ workspaces?: RawWorkspace[] }>("/v1/me/workspaces", {
      json: { id_token: idToken },
    });
    return (body?.workspaces ?? [])
      .filter((w) => !filter.product || w.product === filter.product)
      .filter((w) => filter.activeOnly === false || w.status === "active")
      .map((w) => ({
        id: w.workspace_id,
        slug: w.slug,
        name: w.name,
        product: w.product,
        status: w.status,
        roles: w.roles ?? [],
      }));
  }

  /** สร้าง workspace ใหม่ให้คนนี้ (หรือคืนอันเดิมถ้ามีแล้ว) */
  async signup(
    idToken: string,
    input: { product: string; name: string; slug: string; code?: string },
  ): Promise<{ workspaceId: string; created: boolean }> {
    const body = await this.request<{
      workspace_id?: string;
      workspace?: { id?: string };
      created?: boolean;
    }>("/v1/signup", {
      json: {
        id_token: idToken,
        product: input.product,
        code: input.code ?? "",
        name: input.name,
        slug: input.slug,
      },
    });
    const workspaceId = body?.workspace_id ?? body?.workspace?.id;
    if (!workspaceId)
      throw new IdentityError("identity ตอบไม่มี workspace_id", {
        status: 200,
        kind: "bad_response",
      });
    return { workspaceId, created: Boolean(body?.created) };
  }

  /** คนที่ถูกเชิญเข้าร่วมด้วย id_token ของตัวเองและรหัสจากลิงก์เชิญ */
  async acceptInvitation(idToken: string, code: string): Promise<string> {
    const body = await this.request<{ workspace_id?: string }>("/v1/invitations/accept", {
      json: { id_token: idToken, code },
    });
    if (!body?.workspace_id)
      throw new IdentityError("identity ตอบไม่มี workspace_id", {
        status: 200,
        kind: "bad_response",
      });
    return body.workspace_id;
  }

  /** แลก Google id_token เป็นบัตรของ API หนึ่งตัวใน workspace หนึ่ง (POST /v1/token, RFC 8693) */
  async exchange(
    idToken: string,
    input: { workspaceId: string; audience: string; scopes?: string[] },
  ): Promise<{ accessToken: string; expiresIn: number | null; scope: string | null }> {
    const form: Record<string, string> = {
      grant_type: TOKEN_EXCHANGE,
      subject_token: idToken,
      subject_token_type: ID_TOKEN_TYPE,
      audience: input.audience,
      workspace: input.workspaceId,
    };
    if (input.scopes?.length) form.scope = input.scopes.join(" ");
    const body = await this.request<{ access_token?: string; expires_in?: number; scope?: string }>(
      "/v1/token",
      { form },
    );
    if (typeof body?.access_token !== "string" || !body.access_token)
      throw new IdentityError("identity ตอบไม่มี access_token", {
        status: 200,
        kind: "bad_response",
      });
    return {
      accessToken: body.access_token,
      expiresIn: typeof body.expires_in === "number" ? body.expires_in : null,
      scope: typeof body.scope === "string" ? body.scope : null,
    };
  }

  /** เรียก endpoint อื่นของ identity ด้วยบัตร (เช่นจัดการสมาชิก) */
  call<T = unknown>(
    path: string,
    o: { method?: string; bearer?: string; json?: unknown } = {},
  ): Promise<T> {
    return this.request<T>(path, o);
  }

  private async request<T>(
    path: string,
    o: { method?: string; bearer?: string; json?: unknown; form?: Record<string, string> },
  ): Promise<T> {
    const headers: Record<string, string> = { accept: "application/json" };
    if (o.bearer) headers.authorization = `Bearer ${o.bearer}`;
    let body: string | undefined;
    if (o.json !== undefined) {
      headers["content-type"] = "application/json";
      body = JSON.stringify(o.json);
    } else if (o.form) {
      headers["content-type"] = "application/x-www-form-urlencoded";
      body = new URLSearchParams(o.form).toString();
    }
    let res: Response;
    try {
      res = await (this.fetchImpl ?? fetch)(this.url(path), {
        method: o.method ?? (body === undefined ? "GET" : "POST"),
        headers,
        body,
        cache: "no-store",
        redirect: NO_REDIRECT,
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch (err) {
      const name = err instanceof Error ? err.name : "";
      const timeout = name === "TimeoutError" || name === "AbortError";
      throw new IdentityError(timeout ? "identity ตอบช้าเกินเวลา" : "ติดต่อ identity ไม่ได้", {
        status: 0,
        kind: timeout ? "timeout" : "unreachable",
      });
    }
    // เดิมใช้ redirect: "error" ซึ่งทำให้ fetch ล้ม จึงยังนับเป็น "ติดต่อไม่ได้" เหมือนเดิม
    if (isRedirect(res)) {
      discardBody(res);
      throw new IdentityError("identity ตอบด้วยการเปลี่ยนทาง (redirect)", {
        status: 0,
        kind: "unreachable",
      });
    }
    if (res.status === 204) return null as T;
    let parsed: unknown = null;
    let readable = true;
    try {
      parsed = await res.json();
    } catch {
      readable = false;
    }
    if (!res.ok) {
      const after = Number(res.headers.get("retry-after"));
      throw new IdentityError(`identity ตอบ ${res.status}`, {
        status: res.status,
        kind: "http",
        body: readable ? parsed : null,
        retryAfterSec:
          res.headers.has("retry-after") && Number.isFinite(after) && after >= 0 ? after : null,
      });
    }
    // คำตอบสำเร็จที่อ่านไม่ได้ ไม่ใช่ "ไม่มีข้อมูล"
    if (!readable)
      throw new IdentityError("identity ตอบสำเร็จแต่อ่าน body ไม่ได้", {
        status: res.status,
        kind: "bad_response",
      });
    return parsed as T;
  }
}
