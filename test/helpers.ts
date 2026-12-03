import { b64url, utf8 } from "../src/base64.ts";
import { generateSigningKey } from "../src/keys.ts";
import type { PublicJwk } from "../src/jwt.ts";
import { staticJwks } from "../src/jwks.ts";
import type { Outgoing, Sender } from "../src/senders/types.ts";

/** A provider of its own (an RS256 key, as Apple and Google sign with), to mint the ID tokens the tests check. */
export async function fakeProvider(issuer: string) {
  const pair = (await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const pub = (await crypto.subtle.exportKey("jwk", pair.publicKey)) as PublicJwk;
  const kid = "test-key";
  const jwk: PublicJwk = { kty: pub.kty, n: pub.n, e: pub.e, kid, alg: "RS256", use: "sig" };
  return {
    jwks: staticJwks([jwk]),
    async token(claims: Record<string, unknown>, o: { kid?: string; key?: CryptoKey } = {}) {
      const now = Math.floor(Date.now() / 1000);
      const body = { iss: issuer, iat: now, exp: now + 600, ...claims };
      const input = `${b64url(JSON.stringify({ alg: "RS256", kid: o.kid ?? kid }))}.${b64url(JSON.stringify(body))}`;
      const sig = new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", o.key ?? pair.privateKey, utf8(input)));
      return `${input}.${b64url(sig)}`;
    },
  };
}

/** A sender that keeps what it was given, so a test can read the code. */
export function inbox(): Sender & { sent: Outgoing[]; last(): Outgoing | undefined } {
  const sent: Outgoing[] = [];
  const send = (async (m: Outgoing) => {
    sent.push(m);
    return { ok: true as const };
  }) as Sender & { sent: Outgoing[]; last(): Outgoing | undefined };
  send.sent = sent;
  send.last = () => sent[sent.length - 1];
  return send;
}

export const keysText = async () => JSON.stringify([await generateSigningKey()]);

/**
 * GitHub's OAuth and API, faked: `grant(user, emails)` makes a code for them (tied to a PKCE challenge when given);
 * the token endpoint checks the client secret, the redirect URI and the verifier, as GitHub does.
 */
export function fakeGitHub(clientId = "gh-client", clientSecret = "gh-secret") {
  type Grant = { user: Record<string, unknown>; emails: { email: string; primary: boolean; verified: boolean }[]; challenge?: string; redirectUri?: string };
  const codes = new Map<string, Grant>();
  const tokens = new Map<string, Grant>();
  const calls: string[] = [];
  let down = false;
  const s256 = async (v: string) => {
    const d = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(v)));
    return btoa(String.fromCharCode(...d)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };
  const f = (async (url: string, init: RequestInit = {}) => {
    calls.push(`${init.method ?? "GET"} ${url}`);
    if (down) return new Response("down", { status: 502 });
    if (url === "https://github.com/login/oauth/access_token") {
      const b = JSON.parse(String(init.body)) as Record<string, string>;
      const g = codes.get(b.code!);
      codes.delete(b.code!);
      const ok = g && b.client_id === clientId && b.client_secret === clientSecret && (!g.redirectUri || g.redirectUri === b.redirect_uri)
        && (!g.challenge || (b.code_verifier && (await s256(b.code_verifier)) === g.challenge));
      if (!ok) return Response.json({ error: "bad_verification_code" });
      const token = `gho_${crypto.randomUUID()}`;
      tokens.set(token, g!);
      return Response.json({ access_token: token, token_type: "bearer", scope: "read:user,user:email" });
    }
    const g = tokens.get(new Headers(init.headers).get("authorization")?.replace(/^Bearer /, "") ?? "");
    if (!g) return Response.json({ message: "Bad credentials" }, { status: 401 });
    if (url === "https://api.github.com/user") return Response.json(g.user);
    if (url === "https://api.github.com/user/emails") return Response.json(g.emails);
    return new Response("", { status: 404 });
  }) as unknown as typeof fetch;
  return {
    fetch: f,
    calls,
    options: { clientId, clientSecret, fetch: f },
    down: (v: boolean) => void (down = v),
    grant(user: Record<string, unknown>, emails: Grant["emails"] = [], o: { challenge?: string; redirectUri?: string } = {}) {
      const code = crypto.randomUUID().replace(/-/g, "").slice(0, 20);
      codes.set(code, { user, emails, ...o });
      return code;
    },
  };
}
