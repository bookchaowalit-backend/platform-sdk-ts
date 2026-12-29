const enc = new TextEncoder();
const dec = new TextDecoder();

export function b64urlDecode(s: string): Uint8Array {
  let b = s.replace(/-/g, "+").replace(/_/g, "/");
  while (b.length % 4) b += "=";
  const bin = atob(b);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

export function b64urlEncode(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export type Jwk = JsonWebKey & { kid?: string; alg?: string; use?: string };

/** อัลกอริทึมที่ยอมรับ: platform-identity เซ็นด้วย RS256 เท่านั้น ("none", HS* ถูกปฏิเสธโดยตั้งใจ) */
const ALGS = {
  RS256: {
    kty: "RSA",
    crv: undefined as string | undefined,
    import: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    verify: { name: "RSASSA-PKCS1-v1_5" },
  },
} as const;
type Alg = keyof typeof ALGS;

export type DecodedJwt = {
  header: { alg?: string; kid?: string; typ?: string };
  payload: Record<string, unknown>;
  signingInput: Uint8Array;
  signature: Uint8Array;
};

export function decodeJwt(token: string): DecodedJwt | null {
  const [head, body, signature, ...rest] = token.split(".");
  if (head === undefined || body === undefined || signature === undefined || rest.length > 0)
    return null;
  try {
    const header = JSON.parse(dec.decode(b64urlDecode(head)));
    const payload = JSON.parse(dec.decode(b64urlDecode(body)));
    if (typeof header !== "object" || typeof payload !== "object" || !header || !payload)
      return null;
    return {
      header,
      payload,
      signingInput: enc.encode(`${head}.${body}`),
      signature: b64urlDecode(signature),
    };
  } catch {
    return null;
  }
}

export function isSupportedAlg(alg: unknown): alg is Alg {
  return typeof alg === "string" && Object.hasOwn(ALGS, alg);
}

/** ตรวจลายเซ็นด้วยกุญแจสาธารณะ; คืน false ถ้ากุญแจไม่เข้ากับอัลกอริทึม */
export async function verifySignature(jwt: DecodedJwt, jwk: Jwk): Promise<boolean> {
  const alg = jwt.header.alg;
  if (!isSupportedAlg(alg)) return false;
  const spec = ALGS[alg];
  if (jwk.kty !== spec.kty) return false;
  if (spec.crv && jwk.crv !== spec.crv) return false;
  if (jwk.alg && jwk.alg !== alg) return false;
  if (jwk.use && jwk.use !== "sig") return false;
  try {
    const { kid: _k, alg: _a, use: _u, key_ops: _o, ...material } = jwk;
    const key = await crypto.subtle.importKey("jwk", material, spec.import, false, ["verify"]);
    return await crypto.subtle.verify(
      spec.verify,
      key,
      jwt.signature as BufferSource,
      jwt.signingInput as BufferSource,
    );
  } catch {
    return false;
  }
}
