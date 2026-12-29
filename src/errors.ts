/** บัตรไม่ผ่าน (ปลอม, หมดอายุ, ผิด API) → ตอบ 401 */
export class AuthError extends Error {
  override name = "AuthError";
}

/** ตรวจบัตรไม่ได้เพราะระบบ identity ติดต่อไม่ได้ → ตอบ 503 ไม่ใช่ 401 */
export class AuthUnavailableError extends Error {
  override name = "AuthUnavailableError";
}

/** AI gateway ตอบผิดพลาด; retryable = ลองใหม่ภายหลังได้ (429, 5xx, เน็ตหลุด, หมดเวลา) */
export class GatewayError extends Error {
  override name = "GatewayError";
  status: number;
  code: string | null;
  retryable: boolean;
  retryAfterSec: number | null;
  constructor(
    message: string,
    o: { status: number; code?: string | null; retryable: boolean; retryAfterSec?: number | null },
  ) {
    super(message);
    this.status = o.status;
    this.code = o.code ?? null;
    this.retryable = o.retryable;
    this.retryAfterSec = o.retryAfterSec ?? null;
  }
}

/**
 * platform-identity ตอบผิดพลาด
 * kind: "http" (มี status และ body ของ identity), "timeout", "unreachable" (status 0), "bad_response"
 */
export class IdentityError extends Error {
  override name = "IdentityError";
  status: number;
  kind: "http" | "timeout" | "unreachable" | "bad_response";
  body: unknown;
  retryAfterSec: number | null;
  /** รายละเอียดเพิ่ม: "redirect" = identity ตอบเปลี่ยนทาง, "too_large" = คำตอบใหญ่เกินเพดาน */
  reason: "redirect" | "too_large" | null;
  /** สถานะ HTTP ที่ identity ตอบจริง (เช่น 302 ตอน redirect ซึ่ง status เป็น 0); null = ไม่มีคำตอบ */
  httpStatus: number | null;
  constructor(
    message: string,
    o: {
      status: number;
      kind: IdentityError["kind"];
      body?: unknown;
      retryAfterSec?: number | null;
      reason?: IdentityError["reason"];
      httpStatus?: number | null;
    },
  ) {
    super(message);
    this.status = o.status;
    this.kind = o.kind;
    this.body = o.body ?? null;
    this.retryAfterSec = o.retryAfterSec ?? null;
    this.reason = o.reason ?? null;
    this.httpStatus = o.httpStatus ?? (o.status || null);
  }
}
