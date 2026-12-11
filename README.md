# platform-sdk-ts

ไลบรารี TypeScript ให้แอป SaaS ใช้ระบบกลางที่มีอยู่แล้ว ไม่ใช่ระบบใหม่:

| ส่วน | คุยกับ | ทำอะไร |
|---|---|---|
| `AiGateway` | AI gateway (`platform-ai-gateway-api`, https://api.bookchaowalit.com) | เรียก `POST /api/ai/generate`, `GET /api/ai/status`; gateway เลือกโมเดล ตัวสำรอง งบ และ rate limit เอง |
| `IdentityVerifier`, `requireScopes` | platform-identity | ตรวจบัตร RS256 ในแอปเองด้วยกุญแจจาก JWKS (เก็บไว้ 10 นาที) |
| `IdentityClient` | platform-identity | workspace ของฉัน (`/v1/me/workspaces`), สมัคร (`/v1/signup`), รับคำเชิญ, แลก Google id_token เป็นบัตร (`/v1/token`, owner decision D3: Google ยืนยันตัวคน ไม่เก็บรหัสผ่าน), เรียก endpoint อื่นด้วยบัตร; ข้อผิดพลาดเป็น `IdentityError` ที่มี `status` และ `body` ให้แอปแปลงเป็นข้อความของตัวเอง |
| `ServiceTokenClient` | platform-identity `POST /v1/token` | บัตรของบริการ (client_credentials + private_key_jwt): เซ็นใบยืนยันตัวด้วยกุญแจ RSA ของบริการ (WebCrypto, รันได้ทั้ง Node และ Workers), เก็บบัตรไว้ใช้ซ้ำแยกตาม audience, `invalidate()` เมื่อปลายทางตอบ 401; ข้อผิดพลาดไม่เก็บ body ของ identity |
| `exchangeGoogleIdToken` | platform-identity `POST /v1/token` | ทางลัดของ `IdentityClient.exchange` ที่แปลงข้อผิดพลาดเป็น `AuthError` / `AuthUnavailableError` |
| `Logger` | ปลายทางที่แอปกำหนด | log แบบ JSON, เก็บไว้ในเครื่องเมื่อปลายทางล่ม แล้วส่งภายหลัง |

ไม่มี dependency ตอนรัน ใช้ WebCrypto และ `fetch` (Node 22.18 ขึ้นไป, Cloudflare Workers, Next.js)

## ติดตั้ง

repo นี้เป็น public จึงติดตั้งจาก GitHub ได้โดยไม่ต้องมี token; ตอนติดตั้ง npm สร้าง `dist/` (JS + types) ให้เอง:

```bash
npm install github:bookchaowalit-backend/platform-sdk-ts#<commit หรือ tag>
```

## ตัวอย่าง

```ts
import { AiGateway, IdentityVerifier, requireScopes } from "@empire/platform-sdk";

const identity = new IdentityVerifier({
  jwksUrl: "https://identity-api-production-fad1.up.railway.app/.well-known/jwks.json",
  issuer: process.env.IDENTITY_ISSUER!,   // ค่า iss ที่ identity ใช้ตอนนี้ (ดู CONTRACT-SURFACE)
  audience: "shop-a-api",
});

// ใน route
const auth = await requireScopes(identity, req, ["shop.orders:read"]);
if (auth.response) return auth.response;   // 401 / 403 / 503
auth.principal.workspaceId;                 // ลูกค้ารายไหน

const ai = new AiGateway({ token: () => getServiceToken() });   // บัตร aud "ai-api" + scope ai:generate
const text = await ai.ask("shop-a.product-description", "เขียนคำอธิบายสินค้า...");
```

## กฎที่ตั้งใจไว้

- รับเฉพาะ RS256; `none` และ `HS*` ถูกปฏิเสธ
- บัตรต้องมี `iss`, `aud` (ตรงกับ API นี้), `sub` และ `ws` เป็น UUID, `exp`, `iat`, `jti`; เผื่อนาฬิกาคลาด 60 วินาที
- กุญแจที่ไม่รู้จัก → โหลด JWKS ใหม่ได้ไม่บ่อยกว่านาทีละครั้ง
- identity ล่ม: ใช้กุญแจเดิมต่อ; ถ้าไม่เคยโหลดได้เลย → 503 ไม่ใช่ 401
- AI gateway: 429 และ 5xx และเน็ตหลุด = `retryable`; SDK ไม่ลองซ้ำเอง (gateway มีตัวสำรองแล้ว)
- URL ต้องเป็น https (ยกเว้น localhost) ไม่ตาม redirect

## ทดสอบ

```bash
npm ci
npm run typecheck
npm test        # รัน .ts ตรง ๆ ด้วย Node
```

## ยังไม่ได้ทำ

- ใช้จริงในแอปแรก: finance-suite-web (ย้าย `IdentityClient` มาจากที่นั่น)
- บัตรของ service แบบ `client_credentials` + `private_key_jwt` (ดู SERVICE-CLIENTS.md ของ platform-identity)
- เรียก `POST /v1/authz/decide` (ถามสิทธิ์ละเอียดกว่า scope)
- login ของลูกค้าในแอป SaaS: รอ platform-identity ย้ายระบบเสร็จ (เร็วสุด 2026-12-21) และระบบ workspace/สมาชิก
