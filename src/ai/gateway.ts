/**
 * เรียก AI gateway กลาง (platform-ai-gateway-api, https://api.bookchaowalit.com)
 * gateway จัดการเลือกโมเดล, ตัวสำรอง, งบ และ rate limit เอง แอปจึงไม่ต้องทำซ้ำ
 * บัตร: บัตรของ platform-identity ที่ aud = "ai-api" และมี scope ai:generate (หรือ token แบบเดิมของ gateway)
 */
import { GatewayError } from "../errors.ts";
import { discardBody, globalFetch, isRedirect, NO_REDIRECT } from "../redirect.ts";

export type AiProfile = "fast" | "balanced" | "quality";
export type AiMessage = { role: "system" | "user" | "assistant"; content: string };

export type GenerateRequest = {
  /** ชื่องาน เช่น "shop-a.product-description" ใช้ในรายงานค่าใช้จ่าย */
  route: string;
  /** รุ่นของ prompt เช่น "v1" */
  prompt_version: string;
  messages: AiMessage[] | Array<Record<string, unknown>>;
  profile?: AiProfile;
  privacy_class?: "public" | "internal" | "private";
  token_budget?: number;
  max_output_tokens?: number;
  temperature?: number;
  response_format?: { type: string; json_schema?: Record<string, unknown> };
  tools?: Array<Record<string, unknown>>;
  tool_choice?: string | Record<string, unknown>;
};

export type GenerateResponse = {
  run_id: string;
  status: "success" | "budget_exceeded";
  provider: string;
  model: string;
  fallback_used: boolean;
  /** คำตอบของโมเดล: ถือว่าเชื่อไม่ได้ (output_trust = untrusted_model_output) */
  content: string | null;
  tool_calls?: unknown[];
  finish_reason: string | null;
  usage: {
    input_tokens: number | null;
    output_tokens: number | null;
    total_tokens: number | null;
    source: string;
  };
  estimated_cost_usd: number | null;
  latency_ms: number;
  [k: string]: unknown;
};

export type AiGatewayOptions = {
  baseUrl?: string;
  /** บัตร หรือฟังก์ชันที่คืนบัตร (เรียกทุกครั้งก่อนส่ง จึงต่ออายุบัตรเองได้) */
  token: string | (() => string | Promise<string>);
  timeoutMs?: number;
  fetch?: typeof fetch;
};

export class AiGateway {
  private o: Required<Omit<AiGatewayOptions, "fetch">> & { fetch: typeof fetch };

  constructor(o: AiGatewayOptions) {
    const baseUrl = (o.baseUrl ?? "https://api.bookchaowalit.com").replace(/\/$/, "");
    const u = new URL(baseUrl);
    const local = u.hostname === "localhost" || u.hostname === "127.0.0.1";
    if ((u.protocol !== "https:" && !local) || u.username || u.password || u.search)
      throw new Error("baseUrl ต้องเป็น https และไม่มีรหัสหรือ query");
    this.o = { timeoutMs: 120_000, ...o, baseUrl, fetch: o.fetch ?? globalFetch };
  }

  generate(req: GenerateRequest): Promise<GenerateResponse> {
    return this.call("POST", "/api/ai/generate", req) as Promise<GenerateResponse>;
  }

  /** ถามเรื่องสั้น ๆ ได้คำตอบเป็นข้อความ */
  async ask(
    route: string,
    prompt: string,
    o: { system?: string; profile?: AiProfile; prompt_version?: string } = {},
  ): Promise<string> {
    const messages: AiMessage[] = [
      ...(o.system ? [{ role: "system" as const, content: o.system }] : []),
      { role: "user", content: prompt },
    ];
    const r = await this.generate({
      route,
      prompt_version: o.prompt_version ?? "v1",
      profile: o.profile ?? "fast",
      messages,
    });
    if (r.status !== "success" || r.content == null)
      throw new GatewayError(`AI ไม่ได้ตอบข้อความ (${r.status})`, {
        status: 200,
        code: r.status,
        retryable: false,
      });
    return r.content;
  }

  status(): Promise<Record<string, unknown>> {
    return this.call("GET", "/api/ai/status") as Promise<Record<string, unknown>>;
  }

  private async call(method: string, path: string, body?: unknown): Promise<unknown> {
    const token = typeof this.o.token === "function" ? await this.o.token() : this.o.token;
    let res: Response;
    try {
      res = await this.o.fetch(this.o.baseUrl + path, {
        method,
        headers: {
          authorization: `Bearer ${token}`,
          accept: "application/json",
          ...(body ? { "content-type": "application/json" } : {}),
        },
        body: body ? JSON.stringify(body) : undefined,
        redirect: NO_REDIRECT,
        signal: AbortSignal.timeout(this.o.timeoutMs),
      });
    } catch (err) {
      const timeout = (err as Error).name === "TimeoutError";
      throw new GatewayError(timeout ? "AI gateway ตอบช้าเกินเวลา" : "ติดต่อ AI gateway ไม่ได้", {
        status: 0,
        code: timeout ? "timeout" : "network_error",
        retryable: true,
      });
    }
    if (isRedirect(res)) {
      discardBody(res);
      throw new GatewayError("AI gateway ตอบด้วยการเปลี่ยนทาง (redirect)", {
        status: res.status,
        code: "redirect",
        retryable: false,
      });
    }
    const data = (await res.json().catch(() => null)) as Record<string, unknown> | null;
    if (res.ok && data) return data;
    const ra = Number(res.headers.get("retry-after"));
    throw new GatewayError(String(data?.error ?? `AI gateway ตอบ ${res.status}`), {
      status: res.status,
      code: typeof data?.code === "string" ? data.code : null,
      retryable: res.status === 429 || res.status >= 500,
      retryAfterSec: Number.isFinite(ra) && ra > 0 ? ra : null,
    });
  }
}
