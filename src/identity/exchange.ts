/**
 * แลก Google id_token ของคนที่ login แล้ว เป็นบัตรของ platform-identity สำหรับ API หนึ่งตัวใน workspace หนึ่ง
 * (POST /v1/token แบบ RFC 8693; owner decision D3: Google ยืนยันตัวคน, identity ไม่เก็บรหัสผ่าน)
 */
import { AuthError, AuthUnavailableError } from "../errors.ts";

export type ExchangeOptions = {
  /** URL ของ platform-identity เช่น https://identity-api-production-fad1.up.railway.app */
  identityUrl: string;
  googleIdToken: string;
  audience: string;
  workspaceId: string;
  scopes?: string[];
  timeoutMs?: number;
  fetch?: typeof fetch;
};

export type IdentityToken = { accessToken: string; expiresIn: number | null; scope: string | null };

export async function exchangeGoogleIdToken(o: ExchangeOptions): Promise<IdentityToken> {
  const body = new URLSearchParams({
    grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
    subject_token_type: "urn:ietf:params:oauth:token-type:id_token",
    subject_token: o.googleIdToken,
    audience: o.audience,
    workspace: o.workspaceId,
  });
  if (o.scopes?.length) body.set("scope", o.scopes.join(" "));
  let res: Response;
  try {
    res = await (o.fetch ?? fetch)(`${o.identityUrl.replace(/\/$/, "")}/v1/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
      body,
      redirect: "error",
      signal: AbortSignal.timeout(o.timeoutMs ?? 10_000),
    });
  } catch (err) {
    throw new AuthUnavailableError(`ติดต่อ identity ไม่ได้: ${(err as Error).message}`);
  }
  const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  if (res.status >= 500 || res.status === 429) throw new AuthUnavailableError(`identity ตอบ ${res.status}`);
  if (!res.ok) throw new AuthError(`แลกบัตรไม่ได้: ${String(data.error ?? res.status)}`);
  if (typeof data.access_token !== "string") throw new AuthUnavailableError("identity ตอบไม่มี access_token");
  return {
    accessToken: data.access_token,
    expiresIn: typeof data.expires_in === "number" ? data.expires_in : null,
    scope: typeof data.scope === "string" ? data.scope : null,
  };
}
