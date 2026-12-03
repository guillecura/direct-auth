/**
 * Revoking Sign in with Apple when an account is deleted, as App Store guideline 5.1.1(v) asks: the app's
 * authorization code is exchanged at sign-in for Apple's refresh token, which is kept (encrypted) until the account
 * is deleted, and then revoked. Both calls are signed with a client secret: a short ES256 JWT made with the team's
 * Sign in with Apple key (a `.p8`).
 *
 * The refresh token is encrypted with AES-GCM under a key derived from the `.p8` itself, so there is no other secret
 * to keep. A replaced `.p8` stays readable for tokens kept before it while it is listed in `previousPrivateKeys`.
 */

import { b64url, fromBase64, fromUtf8, utf8 } from "../base64.ts";
import { signJwt } from "../jwt.ts";

export const APPLE_TOKEN_URL = "https://appleid.apple.com/auth/token";
export const APPLE_REVOKE_URL = "https://appleid.apple.com/auth/revoke";

export interface AppleKeyOptions {
  /** The team's ID (10 characters, top right in the developer portal). */
  teamId: string;
  /** The Sign in with Apple key's ID. */
  keyId: string;
  /** The `.p8`'s text (`-----BEGIN PRIVATE KEY-----…`), as kept in a secret. */
  privateKey: string;
  /** Keys this one replaced, only to read tokens kept under them. */
  previousPrivateKeys?: readonly string[];
  fetch?: typeof fetch;
  timeoutMs?: number;
}

export interface AppleRevoker {
  /** Exchanges an authorization code for Apple's refresh token, encrypted for keeping; null when Apple refuses. */
  exchange(code: string, clientId: string, redirectUri?: string): Promise<{ ok: true; sealed: string } | { ok: false; reason: string }>;
  /** Revokes a token kept by `exchange`. */
  revoke(sealed: string, clientId: string): Promise<{ ok: true } | { ok: false; reason: string }>;
  /** Exchanges a fresh code and revokes what it gives at once: for an account that has no token kept. */
  revokeCode(code: string, clientId: string, redirectUri?: string): Promise<{ ok: true } | { ok: false; reason: string }>;
  /** Whether Apple takes this key for `clientId` (a made-up code: `invalid_grant` means the key is good). */
  check(clientId: string): Promise<{ ok: true } | { ok: false; reason: string }>;
}

function pemBytes(pem: string): Uint8Array<ArrayBuffer> {
  const body = pem.replace(/-----[^-]+-----/g, "").replace(/\\n/g, "").replace(/\s+/g, "");
  if (!body) throw new Error("apple: privateKey is empty");
  return fromBase64(body);
}

async function aesKey(pem: string): Promise<CryptoKey> {
  const base = await crypto.subtle.importKey("raw", pemBytes(pem), "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: utf8("direct-auth"), info: utf8("apple refresh token") },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

export function appleRevoker(o: AppleKeyOptions): AppleRevoker {
  const fetcher = o.fetch ?? fetch;
  let signing: Promise<CryptoKey> | null = null;
  const signer = () =>
    (signing ??= crypto.subtle.importKey("pkcs8", pemBytes(o.privateKey), { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]));
  const sealKey = aesKey(o.privateKey);
  const openKeys = [sealKey, ...(o.previousPrivateKeys ?? []).map(aesKey)];

  const clientSecret = async (clientId: string) => {
    const now = Math.floor(Date.now() / 1000);
    return signJwt(
      { alg: "ES256", kid: o.keyId },
      { iss: o.teamId, iat: now, exp: now + 300, aud: "https://appleid.apple.com", sub: clientId },
      await signer(),
    );
  };

  const call = async (url: string, fields: Record<string, string>) => {
    try {
      const res = await fetcher(url, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams(fields).toString(),
        signal: AbortSignal.timeout(o.timeoutMs ?? 15_000),
      });
      const body = (await res.json().catch(() => ({}))) as { error?: string; refresh_token?: string };
      return { status: res.status, body };
    } catch {
      return { status: 0, body: { error: "network" } };
    }
  };

  const seal = async (token: string) => {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await sealKey, utf8(token)));
    return `v1.${b64url(iv)}.${b64url(ct)}`;
  };

  const open = async (sealed: string): Promise<string | null> => {
    const [v, iv, ct] = sealed.split(".");
    if (v !== "v1" || !iv || !ct) return null;
    for (const key of openKeys) {
      try {
        return fromUtf8(new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: fromBase64(iv) }, await key, fromBase64(ct))));
      } catch {
        // Not this key: the next one.
      }
    }
    return null;
  };

  const exchangeRaw = async (code: string, clientId: string, redirectUri?: string) => {
    const fields: Record<string, string> = {
      client_id: clientId,
      client_secret: await clientSecret(clientId),
      code,
      grant_type: "authorization_code",
    };
    if (redirectUri) fields.redirect_uri = redirectUri;
    const r = await call(APPLE_TOKEN_URL, fields);
    if (r.status === 200 && r.body.refresh_token) return { ok: true as const, token: r.body.refresh_token };
    return { ok: false as const, reason: `apple_${r.body.error ?? `http_${r.status}`}` };
  };

  const revokeRaw = async (token: string, clientId: string) => {
    const r = await call(APPLE_REVOKE_URL, {
      client_id: clientId,
      client_secret: await clientSecret(clientId),
      token,
      token_type_hint: "refresh_token",
    });
    return r.status === 200 ? { ok: true as const } : { ok: false as const, reason: `apple_${r.body.error ?? `http_${r.status}`}` };
  };

  return {
    async exchange(code, clientId, redirectUri) {
      const r = await exchangeRaw(code, clientId, redirectUri);
      return r.ok ? { ok: true, sealed: await seal(r.token) } : r;
    },
    async revoke(sealed, clientId) {
      const token = await open(sealed);
      if (!token) return { ok: false, reason: "apple_token_unreadable" };
      return revokeRaw(token, clientId);
    },
    async revokeCode(code, clientId, redirectUri) {
      const r = await exchangeRaw(code, clientId, redirectUri);
      return r.ok ? revokeRaw(r.token, clientId) : r;
    },
    async check(clientId) {
      const r = await exchangeRaw("direct-auth-check", clientId);
      if (!r.ok && r.reason === "apple_invalid_grant") return { ok: true };
      return r.ok ? { ok: true } : r;
    },
  };
}
