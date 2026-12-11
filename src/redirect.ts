/**
 * ไม่ตามการเปลี่ยนทาง (redirect) เพื่อไม่ให้บัตรใน header หลุดไปที่อื่น
 * ใช้ redirect: "manual" แล้วตรวจคำตอบเอง เพราะ Cloudflare Workers ไม่รองรับ redirect: "error" (โยน TypeError ทันที)
 */
export const NO_REDIRECT = "manual" as const;

/** คำตอบเป็นการเปลี่ยนทาง: Node ให้สถานะ 3xx, เบราว์เซอร์/Workers อาจให้ type "opaqueredirect" สถานะ 0 */
export function isRedirect(res: Response): boolean {
  return res.type === "opaqueredirect" || (res.status >= 300 && res.status < 400);
}

/**
 * fetch ของระบบที่เรียกแบบไม่มี this: Workers โยน "Illegal invocation" ถ้าเรียก fetch เป็น method ของ object อื่น
 * (เช่น this.o.fetch(...)) จึงห่อไว้ทุกครั้งที่ใช้ค่า default
 */
export const globalFetch: typeof fetch = (input, init) => globalThis.fetch(input, init);
