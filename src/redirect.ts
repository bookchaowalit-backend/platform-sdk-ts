/**
 * ไม่ตามการเปลี่ยนทาง (redirect) เพื่อไม่ให้บัตรใน header หลุดไปที่อื่น
 * ใช้ redirect: "manual" แล้วตรวจคำตอบเอง เพราะ Cloudflare Workers ไม่รองรับ redirect: "error" (โยน TypeError ทันที)
 */
export const NO_REDIRECT = "manual" as const;

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

/** คำตอบเป็นการเปลี่ยนทาง: Node ให้ 301/302/303/307/308, เบราว์เซอร์/Workers อาจให้ type "opaqueredirect" สถานะ 0 (304 ไม่ใช่) */
export function isRedirect(res: Response): boolean {
  return res.type === "opaqueredirect" || REDIRECT_STATUSES.has(res.status);
}

/** ปิด body ของคำตอบที่ไม่ใช้ ให้คืนการเชื่อมต่อเร็ว; ปิดไม่ได้ก็ไม่เป็นไร */
export async function discardBody(res: Response): Promise<void> {
  try { await res.body?.cancel(); } catch { /* ข้อผิดพลาดเดิมสำคัญกว่า */ }
}

/**
 * fetch ของระบบที่เรียกแบบไม่มี this: Workers โยน "Illegal invocation" ถ้าเรียก fetch เป็น method ของ object อื่น
 * (เช่น this.o.fetch(...)) จึงห่อไว้ทุกครั้งที่ใช้ค่า default
 */
export const globalFetch: typeof fetch = (input, init) => globalThis.fetch(input, init);
