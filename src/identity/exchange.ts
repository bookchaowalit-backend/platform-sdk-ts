/**
 * ทางลัด: แลก Google id_token เป็นบัตรของ platform-identity แล้วแปลงข้อผิดพลาดเป็น AuthError / AuthUnavailableError
 * (owner decision D3: Google ยืนยันตัวคน, identity ไม่เก็บรหัสผ่าน) ถ้าต้องการ status และ body เต็ม ใช้ IdentityClient.exchange
 */
import { AuthError, AuthUnavailableError, IdentityError } from "../errors.ts";
import { IdentityClient } from "./client.ts";

export type ExchangeOptions = {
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
  const client = new IdentityClient({
    identityUrl: o.identityUrl,
    timeoutMs: o.timeoutMs ?? 10_000,
    fetch: o.fetch,
  });
  try {
    return await client.exchange(o.googleIdToken, {
      workspaceId: o.workspaceId,
      audience: o.audience,
      scopes: o.scopes,
    });
  } catch (err) {
    if (
      err instanceof IdentityError &&
      err.kind === "http" &&
      err.status < 500 &&
      err.status !== 429
    ) {
      const code = (err.body as { error?: unknown } | null)?.error;
      throw new AuthError(`แลกบัตรไม่ได้: ${String(code ?? err.status)}`);
    }
    throw new AuthUnavailableError((err as Error).message);
  }
}
