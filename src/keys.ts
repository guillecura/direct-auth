/**
 * The server's own signing keys: ES256 (P-256) key pairs kept as private JWKs, each with its `kid` (its RFC 7638
 * thumbprint). The first one signs; all of them are published, so a rotation is: add a new key at the front, wait an
 * access token's lifetime, drop the old one.
 *
 * Kept in one secret, `DIRECT_AUTH_SIGNING_KEYS`: a JSON array of private JWKs (one line), or base64 of it.
 */

import { b64url, fromBase64, fromUtf8, utf8 } from "./base64.ts";
import type { PublicJwk } from "./jwt.ts";

export interface PrivateJwk extends JsonWebKey {
  kid: string;
  alg: "ES256";
}

export interface SigningKeys {
  /** The key that signs, and its kid. */
  signer: { kid: string; key: CryptoKey };
  /** Every key's public half, for the JWKS. */
  public: PublicJwk[];
  /** The signing key's private scalar: what other secrets here (the codes' HMAC) are derived from. Never sent. */
  secret: string;
}

export class KeyError extends Error {
  override name = "KeyError";
}

const EC = { name: "ECDSA", namedCurve: "P-256" } as const;

/** The RFC 7638 thumbprint of an EC public key, base64url: a kid that is the same wherever it is computed. */
export async function thumbprint(jwk: JsonWebKey): Promise<string> {
  const canonical = JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y });
  return b64url(new Uint8Array(await crypto.subtle.digest("SHA-256", utf8(canonical))));
}

/** A new key pair, as the private JWK to keep. */
export async function generateSigningKey(): Promise<PrivateJwk> {
  const pair = (await crypto.subtle.generateKey(EC, true, ["sign", "verify"])) as CryptoKeyPair;
  const jwk = await crypto.subtle.exportKey("jwk", pair.privateKey);
  return { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y, d: jwk.d, kid: await thumbprint(jwk), alg: "ES256" };
}

export function publicHalf(jwk: PrivateJwk): PublicJwk {
  return { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y, kid: jwk.kid, alg: "ES256", use: "sig" };
}

/** The keys from the secret's text (a JSON array or base64 of one); a `KeyError` that never quotes the keys. */
export async function loadSigningKeys(text: string | readonly PrivateJwk[]): Promise<SigningKeys> {
  let keys: unknown = text;
  if (typeof text === "string") {
    const trimmed = text.trim();
    try {
      keys = JSON.parse(trimmed.startsWith("[") ? trimmed : fromUtf8(fromBase64(trimmed)));
    } catch {
      throw new KeyError("DIRECT_AUTH_SIGNING_KEYS is not a JSON array of keys (nor base64 of one)");
    }
  }
  if (!Array.isArray(keys) || !keys.length) throw new KeyError("DIRECT_AUTH_SIGNING_KEYS has no keys");
  const valid = keys.every(
    (k) => typeof k === "object" && k && k.kty === "EC" && k.crv === "P-256" && typeof k.d === "string" && typeof k.kid === "string",
  );
  if (!valid) throw new KeyError("every signing key must be a private P-256 JWK with a kid (npx direct-auth keys makes one)");
  const list = keys as PrivateJwk[];
  let signer: CryptoKey;
  try {
    const { kid: _kid, alg: _alg, ...material } = list[0]!;
    signer = await crypto.subtle.importKey("jwk", material, EC, false, ["sign"]);
  } catch {
    throw new KeyError("the first signing key does not load");
  }
  return { signer: { kid: list[0]!.kid, key: signer }, public: list.map(publicHalf), secret: list[0]!.d! };
}
