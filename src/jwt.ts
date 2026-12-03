/**
 * JSON Web Tokens with WebCrypto alone: signing the sessions' access tokens (ES256) and checking the tokens others
 * sign (Apple's and Google's ID tokens, RS256; this server's own, ES256). Nothing here throws on a bad token: a check
 * answers what is wrong with it, so a caller can log the reason without the token.
 */

import { b64url, fromBase64, fromUtf8, utf8, type Bytes } from "./base64.ts";

export type Claims = Record<string, unknown> & {
  iss?: string;
  sub?: string;
  aud?: string | string[];
  exp?: number;
  iat?: number;
  nbf?: number;
  nonce?: string;
};

export interface Header {
  alg: string;
  kid?: string;
  typ?: string;
}

/** A public key as a JWKS lists it. */
export interface PublicJwk extends JsonWebKey {
  kid?: string;
  alg?: string;
  use?: string;
}

const ALGORITHMS = {
  ES256: { import: { name: "ECDSA", namedCurve: "P-256" }, verify: { name: "ECDSA", hash: "SHA-256" } },
  RS256: { import: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, verify: { name: "RSASSA-PKCS1-v1_5" } },
} as const;

export type Algorithm = keyof typeof ALGORITHMS;

export async function signJwt(header: Header, claims: Claims, key: CryptoKey): Promise<string> {
  const input = `${b64url(JSON.stringify(header))}.${b64url(JSON.stringify(claims))}`;
  // WebCrypto's ECDSA signature is r and s side by side (IEEE P1363), which is what a JWT carries.
  const signature = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, utf8(input)));
  return `${input}.${b64url(signature)}`;
}

/** The parts of a token, read but not checked; null when it isn't three base64url parts with JSON in the first two. */
export function decodeJwt(token: string): { header: Header; claims: Claims; input: string; signature: Bytes } | null {
  const parts = token.split(".");
  if (parts.length !== 3 || parts.some((p) => !/^[A-Za-z0-9_-]*$/.test(p))) return null;
  try {
    const header = JSON.parse(fromUtf8(fromBase64(parts[0]!))) as Header;
    const claims = JSON.parse(fromUtf8(fromBase64(parts[1]!))) as Claims;
    if (typeof header !== "object" || header === null || typeof claims !== "object" || claims === null) return null;
    return { header, claims, input: `${parts[0]}.${parts[1]}`, signature: fromBase64(parts[2]!) };
  } catch {
    return null;
  }
}

export type JwtFailure =
  | "malformed"
  | "algorithm"
  | "unknown_key"
  | "signature"
  | "issuer"
  | "audience"
  | "expired"
  | "not_yet_valid"
  | "nonce"
  | "keys_unavailable";

export type JwtResult = { ok: true; claims: Claims; header: Header } | { ok: false; reason: JwtFailure };

export interface VerifyOptions {
  /** The keys that may have signed it, by `kid`: a JWKS, or a function that finds one (and may fetch). */
  key: (kid: string | undefined, alg: Algorithm) => Promise<PublicJwk | null | "unavailable">;
  /** One issuer, or any of several (Google writes it two ways). */
  issuer: string | readonly string[];
  /** The token's `aud` must be one of these. */
  audience: string | readonly string[];
  algorithms?: readonly Algorithm[];
  /**
   * The raw nonce the client asked with. A token that carries a nonce is refused without it. The token's must be
   * this, or with `nonceHashed` its SHA-256 hex and only that (Apple is given the hash, so the raw value never
   * travels with the token, and a copied token's nonce is no use to whoever copied it).
   */
  nonce?: string;
  nonceHashed?: boolean;
  /** False for tokens that carry no `exp` (Apple's notifications); `maxAge` then bounds their `iat`. */
  requireExp?: boolean;
  /** Seconds a token may be old, by its `iat`. */
  maxAge?: number;
  /** Seconds of clock difference allowed (60). */
  leeway?: number;
  now?: number;
}

const imported = new WeakMap<object, Promise<CryptoKey>>();

function importJwk(jwk: PublicJwk, alg: Algorithm): Promise<CryptoKey> {
  let key = imported.get(jwk);
  if (!key) {
    const { kid: _kid, alg: _alg, use: _use, key_ops: _ops, ...material } = jwk;
    key = crypto.subtle.importKey("jwk", material, ALGORITHMS[alg].import, false, ["verify"]);
    imported.set(jwk, key);
  }
  return key;
}

const list = (v: string | readonly string[]) => (typeof v === "string" ? [v] : v);

async function sha256Hex(text: string): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", utf8(text)));
  return Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("");
}

export async function verifyJwt(token: string, o: VerifyOptions): Promise<JwtResult> {
  const parsed = decodeJwt(token);
  if (!parsed) return { ok: false, reason: "malformed" };
  const { header, claims, input, signature } = parsed;
  const allowed = o.algorithms ?? (["ES256", "RS256"] as const);
  if (!(allowed as readonly string[]).includes(header.alg)) return { ok: false, reason: "algorithm" };
  const alg = header.alg as Algorithm;

  const jwk = await o.key(header.kid, alg);
  if (jwk === "unavailable") return { ok: false, reason: "keys_unavailable" };
  if (!jwk) return { ok: false, reason: "unknown_key" };
  let valid = false;
  try {
    valid = await crypto.subtle.verify(ALGORITHMS[alg].verify, await importJwk(jwk, alg), signature, utf8(input));
  } catch {
    valid = false;
  }
  if (!valid) return { ok: false, reason: "signature" };

  const now = Math.floor((o.now ?? Date.now()) / 1000);
  const leeway = o.leeway ?? 60;
  if (typeof claims.iss !== "string" || !list(o.issuer).includes(claims.iss)) return { ok: false, reason: "issuer" };
  const aud = list(claims.aud ?? []);
  if (!aud.some((a) => list(o.audience).includes(a))) return { ok: false, reason: "audience" };
  if (o.requireExp === false) {
    if (claims.exp !== undefined && (typeof claims.exp !== "number" || claims.exp + leeway < now)) return { ok: false, reason: "expired" };
  } else if (typeof claims.exp !== "number" || claims.exp + leeway < now) return { ok: false, reason: "expired" };
  if (o.maxAge !== undefined && (typeof claims.iat !== "number" || claims.iat + o.maxAge + leeway < now)) return { ok: false, reason: "expired" };
  if (typeof claims.nbf === "number" && claims.nbf - leeway > now) return { ok: false, reason: "not_yet_valid" };
  if (typeof claims.iat === "number" && claims.iat - leeway > now) return { ok: false, reason: "not_yet_valid" };
  if (o.nonce !== undefined || claims.nonce !== undefined) {
    const n = claims.nonce;
    if (typeof n !== "string" || o.nonce === undefined) return { ok: false, reason: "nonce" };
    const expected = o.nonceHashed ? await sha256Hex(o.nonce) : o.nonce;
    if (n !== expected) return { ok: false, reason: "nonce" };
  }
  return { ok: true, claims, header };
}
