/**
 * The HTTP API (docs/API.md) as one `fetch(request) → response`, for anything that speaks Request and Response:
 * Supabase's Edge Functions, Deno, Bun, Cloudflare Workers, Vercel and Netlify functions; on Node, `serve()` from
 * `direct-auth/node`.
 *
 *   const server = await createAuthServer({ sql, issuer, keys, app: "Example", apple: { … }, email: { … } });
 *   Deno.serve(server.fetch);
 */

import { createAuth, type AccountResult, type Auth, type AuthOptions, type Context, type SignInResult } from "./auth.ts";
import type { User } from "./accounts.ts";
import { hit } from "./db/limits.ts";
import { same } from "./crypto.ts";

export interface AuthServerOptions extends AuthOptions {
  /** Where the API answers (`/auth`). The issuer's URL ends with it. */
  basePath?: string;
  /** The browser origins allowed to call it (`https://example.com`). Same-origin and apps need nothing here. */
  origins?: readonly string[];
  /**
   * The caller's IP, for the rate limits. By default, only what can't be forged: on Cloudflare Workers
   * `cf-connecting-ip` (Cloudflare sets it); on Supabase's Edge Functions the last `x-forwarded-for` entry, which
   * Supabase's gateway appends (an assumption about a gateway we don't run: for per-IP limits that hold whatever it
   * does, put the proxy Worker `direct-auth init` makes in front, with `proxySecret`, and leave `trustProxy` off);
   * under `Deno.serve` and `Bun.serve` the connection's own address, which they hand
   * `fetch` as its second argument (`Deno.serve(server.fetch)`, `Bun.serve({ fetch: server.fetch })`); under `serve()`
   * from `direct-auth/node`, the socket's (or, with its `behindProxy`, the proxy's `x-forwarded-for`). Behind a proxy
   * of your own in front of Deno or Bun (nginx, Caddy, a load balancer), or on Vercel or Netlify, set `trustProxy`.
   * Behind Cloudflare's proxy on a server of your own, give `(req) => req.headers.get("cf-connecting-ip")`. Without
   * an IP the per-IP limits don't apply (the per-address ones still do). IPv6 addresses count by their /64, an IPv4
   * one written as IPv6 (`::ffff:203.0.113.7`) as the IPv4 it is.
   */
  ip?: (req: Request) => string | null | undefined;
  /**
   * A proxy you run (or the platform's) is in front and sets `x-forwarded-for`: its last entry is the caller's IP,
   * then `x-real-ip`. Off by default, as a client sets those headers to anything when nothing in front replaces them.
   */
  trustProxy?: boolean;
  /**
   * A proxy of your own in front (the Worker `direct-auth init` makes for an address of your own on Supabase): the
   * secret it sends in `x-direct-auth-proxy`. With it, `x-direct-auth-ip` is the caller's IP; without it, those
   * headers are ignored.
   */
  proxySecret?: string;
  /**
   * A check that a person is asking, before a code is sent (a Turnstile or hCaptcha token in the body, say): false
   * answers `403 human_check_failed`. Worth it for SMS, which costs per message.
   */
  humanCheck?: (req: Request, body: Record<string, unknown>, channel: "email" | "sms" | "guest") => boolean | Promise<boolean>;
  /**
   * Minutes since sign-in within which a session may change how the account is reached (10): add a passkey, link
   * or unlink a way in, set a password, change the address. Later it answers `401 reauth_needed`. A guest, who has
   * nothing to sign in again with, is never asked.
   */
  freshMinutes?: number;
  /** The refresh cookie's name in cookie mode (`direct_auth_refresh`). */
  cookieName?: string;
  /** Told of each failure worth a look (a provider refusing, a send failing), without tokens or codes. */
  observe?: (event: { route: string; reason: string; detail?: string }) => void;
}

export interface AuthServer {
  /** `info`: what `Deno.serve` or `Bun.serve` pass a handler, from which the caller's address is read. */
  fetch(req: Request, info?: unknown): Promise<Response>;
  auth: Auth;
}

const STATUS: Record<string, number> = {
  bad_request: 400,
  invalid_email: 400,
  invalid_phone: 400,
  unauthorized: 401,
  invalid_code: 401,
  invalid_credentials: 401,
  password_too_short: 400,
  password_too_long: 400,
  email_needed: 400,
  expired: 401,
  too_many_attempts: 401,
  invalid_token: 401,
  session_ended: 401,
  token_reused: 401,
  reauth_needed: 401,
  country_not_allowed: 403,
  human_check_failed: 403,
  too_large: 413,
  google_domain: 403,
  not_found: 404,
  apple_code_needed: 409,
  identity_in_use: 409,
  nonce_needed: 400,
  last_way_in: 409,
  rate_limited: 429,
  too_soon: 429,
  send_failed: 502,
  apple_keys_unavailable: 503,
  migration_pending: 503,
  google_keys_unavailable: 503,
  github_unavailable: 503,
};

function statusOf(reason: string): number {
  if (STATUS[reason]) return STATUS[reason]!;
  if (reason.endsWith("_not_configured")) return 404;
  if (/^(apple|google|github|passkey)_/.test(reason)) return 401;
  return 400;
}

const onWorkers = () => (globalThis as { navigator?: { userAgent?: string } }).navigator?.userAgent === "Cloudflare-Workers";

/** Supabase's Edge Functions (its edge runtime has an `EdgeRuntime` object, and Deno). */
const onSupabaseEdge = () => {
  const g = globalThis as { EdgeRuntime?: unknown; Deno?: unknown };
  return typeof g.EdgeRuntime === "object" && g.EdgeRuntime !== null && typeof g.Deno === "object";
};

const lastForwarded = (req: Request) => {
  const forwarded = req.headers.get("x-forwarded-for")?.split(",").map((s) => s.trim()).filter(Boolean);
  return forwarded?.length ? forwarded[forwarded.length - 1] : undefined;
};

/** The connection's address as the runtime gives it: Deno's `info.remoteAddr`, Bun's `server.requestIP(req)`. */
const connectionIp = (req: Request, info: unknown): string | undefined => {
  if (!info || typeof info !== "object") return undefined;
  const deno = (info as { remoteAddr?: { hostname?: unknown } }).remoteAddr;
  if (deno && typeof deno.hostname === "string") return deno.hostname;
  const bun = info as { requestIP?: unknown };
  if (typeof bun.requestIP === "function") {
    try {
      const a = (bun.requestIP as (r: Request) => { address?: unknown } | null)(req);
      return a && typeof a.address === "string" ? a.address : undefined;
    } catch {
      return undefined;
    }
  }
  return undefined;
};

const defaultIp = (req: Request, info: unknown, trustProxy: boolean) => {
  if (onWorkers()) return req.headers.get("cf-connecting-ip");
  if (trustProxy) return lastForwarded(req) ?? req.headers.get("x-real-ip");
  // Supabase's gateway appends the caller's address to x-forwarded-for, so its last entry is the one a client can't set.
  if (onSupabaseEdge()) return lastForwarded(req);
  return connectionIp(req, info);
};

/** An IP as a limit's key: IPv6 by its /64 (one host holds a whole one), an IPv4 one written as IPv6 as itself. */
export function ipKey(ip: string | null | undefined): string | undefined {
  let v = ip?.trim();
  if (!v) return undefined;
  // A port, as some proxies write it: [IPv6]:port, IPv4:port.
  v = /^\[([^\]]*)\](?::\d*)?$/.exec(v)?.[1] ?? /^(\d{1,3}(?:\.\d{1,3}){3}):\d*$/.exec(v)?.[1] ?? v;
  v = v.replace(/%.*$/, "");
  if (!v) return undefined;
  // IPv4-mapped (::ffff:203.0.113.7, ::ffff:cb00:7107): a dual-stack socket's way of saying an IPv4 caller.
  const mapped = /^(?:0{0,4}:){0,4}:?(?:0{0,4}:)?ffff:(.+)$/i.exec(v);
  if (mapped) {
    const rest = mapped[1]!;
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(rest)) v = rest;
    else {
      const hex = /^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(rest);
      if (hex) {
        const a = parseInt(hex[1]!, 16);
        const b = parseInt(hex[2]!, 16);
        v = `${a >> 8}.${a & 255}.${b >> 8}.${b & 255}`;
      }
    }
  }
  if (!v.includes(":")) return v.slice(0, 45);
  const [head = "", tail = ""] = v.split("::");
  const h = head ? head.split(":") : [];
  const t = tail ? tail.split(":") : [];
  const groups = v.includes("::") ? [...h, ...Array(Math.max(0, 8 - h.length - t.length)).fill("0"), ...t] : h;
  return `${groups.slice(0, 4).map((g) => g.toLowerCase().replace(/^0+(?=.)/, "")).join(":")}::/64`.slice(0, 45);
}

const MAX_BODY = 64 * 1024;

const str = (v: unknown) => (typeof v === "string" ? v : undefined);

export async function createAuthServer(o: AuthServerOptions): Promise<AuthServer> {
  const auth = await createAuth(o);
  const base = `/${(o.basePath ?? "/auth").replace(/^\/+|\/+$/g, "")}`.replace(/^\/$/, "");
  // `__Host-`: the browser takes it only from this host, over HTTPS, on Path=/, so a sibling subdomain can't plant
  // a session of its own in it.
  const cookieName = o.cookieName ?? "__Host-direct_auth_refresh";
  const origins = new Set(o.origins ?? []);
  const proxied = (req: Request) => {
    const said = req.headers.get("x-direct-auth-proxy");
    return !!o.proxySecret && !!said && same(said, o.proxySecret) ? req.headers.get("x-direct-auth-ip") : undefined;
  };
  const ipOf = (req: Request, info: unknown) => ipKey(proxied(req) || (o.ip ? o.ip(req) : defaultIp(req, info, o.trustProxy ?? false)));
  const fresh = (o.freshMinutes ?? 10) * 60_000;

  const cors = (req: Request): Record<string, string> => {
    const origin = req.headers.get("origin");
    if (!origin || !origins.has(origin)) return {};
    return {
      "access-control-allow-origin": origin,
      "access-control-allow-credentials": "true",
      "access-control-allow-headers": "authorization, content-type, x-direct-auth-cookie",
      "access-control-allow-methods": "GET, POST, DELETE, OPTIONS",
      "access-control-max-age": "600",
      vary: "origin",
    };
  };

  const json = (req: Request, status: number, body: unknown, headers: Record<string, string> = {}) =>
    new Response(status === 204 ? null : JSON.stringify(body), {
      status,
      headers: { "content-type": "application/json", "cache-control": "no-store", ...cors(req), ...headers },
    });

  const fail = (req: Request, route: string, reason: string, detail?: string) => {
    o.observe?.({ route, reason, detail });
    const headers: Record<string, string> = reason === "rate_limited" || reason === "too_soon" ? { "retry-after": reason === "too_soon" ? "30" : "600" } : {};
    return json(req, statusOf(reason), { error: reason }, headers);
  };

  const cookieMode = (req: Request) => req.headers.get("x-direct-auth-cookie") === "1";
  const cookie = (value: string, maxAge: number) =>
    `${cookieName}=${value}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
  const readCookie = (req: Request) =>
    (req.headers.get("cookie") ?? "")
      .split(/;\s*/)
      .find((c) => c.startsWith(`${cookieName}=`))
      ?.slice(cookieName.length + 1);

  const userJson = (user: User) => ({
    id: user.id,
    email: user.email,
    phone: user.phone,
    name: user.name,
    picture: user.picture,
    createdAt: user.createdAt,
    isGuest: user.isGuest,
    hasPassword: user.hasPassword,
  });

  const session = (req: Request, route: string, r: SignInResult) => {
    if (!r.ok) return fail(req, route, r.reason);
    const { user, tokens, created } = r;
    const body = {
      user: userJson(user),
      accessToken: tokens.accessToken,
      refreshToken: tokens.refreshToken as string | undefined,
      expiresIn: tokens.expiresIn,
      tokenType: tokens.tokenType,
      sessionId: tokens.sessionId,
      created,
    };
    if (!cookieMode(req)) return json(req, 200, body);
    delete body.refreshToken;
    return json(req, 200, body, { "set-cookie": cookie(tokens.refreshToken, (o.maxDays ?? 365) * 86_400) });
  };

  const account = (req: Request, route: string, r: AccountResult) =>
    r.ok ? json(req, 200, { user: userJson(r.user), accessToken: r.accessToken, expiresIn: r.expiresIn, tokenType: "Bearer" }) : fail(req, route, r.reason);

  const signedIn = async (req: Request) => {
    const token = (req.headers.get("authorization") ?? "").replace(/^Bearer\s+/i, "").trim();
    return token ? auth.signedIn(token) : null;
  };

  const body = async (req: Request): Promise<Record<string, unknown> | null | "too_large"> => {
    if (req.method === "GET" || req.method === "HEAD") return {};
    if (Number(req.headers.get("content-length") ?? 0) > MAX_BODY) return "too_large";
    const text = await req.text();
    if (text.length > MAX_BODY) return "too_large";
    if (!text.trim()) return {};
    const type = req.headers.get("content-type") ?? "";
    if (type.includes("application/x-www-form-urlencoded")) return Object.fromEntries(new URLSearchParams(text));
    try {
      const v = JSON.parse(text);
      return v && typeof v === "object" && !Array.isArray(v) ? v : null;
    } catch {
      return null;
    }
  };

  async function handle(req: Request, info: unknown): Promise<Response> {
    const url = new URL(req.url);
    if (base && url.pathname !== base && !url.pathname.startsWith(`${base}/`)) return json(req, 404, { error: "not_found" });
    const path = url.pathname.slice(base.length).replace(/\/+$/, "") || "/";
    const route = `${req.method} ${path}`;
    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: cors(req) });

    if (req.method === "GET" && path === "/.well-known/openid-configuration") {
      return json(req, 200, auth.discovery(), { "cache-control": "public, max-age=3600" });
    }
    if (req.method === "GET" && path === "/.well-known/jwks.json") {
      return json(req, 200, auth.jwks(), { "cache-control": "public, max-age=600" });
    }

    const b = await body(req);
    if (b === "too_large") return fail(req, route, "too_large");
    if (!b) return fail(req, route, "bad_request");
    const c: Context = { ip: ipOf(req, info), userAgent: req.headers.get("user-agent") ?? undefined };

    switch (route) {
      case "POST /apple": {
        const idToken = str(b.idToken);
        if (!idToken) return fail(req, route, "bad_request");
        return session(req, route, await auth.signInWithApple(
          { idToken, nonce: str(b.nonce), name: str(b.name), authorizationCode: str(b.authorizationCode), redirectUri: str(b.redirectUri) },
          c,
        ));
      }
      case "POST /apple/notifications": {
        const payload = str(b.payload);
        if (!payload) return fail(req, route, "bad_request");
        const r = await auth.appleNotification(payload, c);
        return r.ok ? json(req, 200, { ok: true }) : fail(req, route, r.reason);
      }
      case "POST /google": {
        const idToken = str(b.idToken);
        if (!idToken) return fail(req, route, "bad_request");
        return session(req, route, await auth.signInWithGoogle({ idToken, nonce: str(b.nonce) }, c));
      }
      case "POST /github": {
        const code = str(b.code);
        if (!code) return fail(req, route, "bad_request");
        return session(req, route, await auth.signInWithGitHub({ code, redirectUri: str(b.redirectUri), codeVerifier: str(b.codeVerifier) }, c));
      }
      case "POST /email/start":
      case "POST /sms/start": {
        const sms = path === "/sms/start";
        const target = str(sms ? b.phone : b.email);
        if (!target) return fail(req, route, "bad_request");
        if (o.humanCheck && !(await o.humanCheck(req, b, sms ? "sms" : "email"))) return fail(req, route, "human_check_failed");
        const r = sms ? await auth.startSms({ phone: target, locale: str(b.locale) }, c) : await auth.startEmail({ email: target, locale: str(b.locale) }, c);
        if (r.ok) return json(req, 200, { ok: true });
        return fail(req, route, r.reason, "detail" in r ? String(r.detail) : undefined);
      }
      case "POST /email/verify": {
        const email = str(b.email);
        const code = str(b.code);
        if (!email || !code) return fail(req, route, "bad_request");
        return session(req, route, await auth.verifyEmail({ email, code }, c));
      }
      case "POST /sms/verify": {
        const phone = str(b.phone);
        const code = str(b.code);
        if (!phone || !code) return fail(req, route, "bad_request");
        return session(req, route, await auth.verifySms({ phone, code }, c));
      }
      case "POST /refresh": {
        const fromCookie = cookieMode(req);
        const token = fromCookie ? readCookie(req) : str(b.refreshToken);
        if (!token) return fail(req, route, fromCookie ? "invalid_token" : "bad_request");
        const r = await auth.refresh(token, c);
        if (!r.ok) {
          const res = fail(req, route, r.reason);
          if (fromCookie) res.headers.append("set-cookie", cookie("", 0));
          return res;
        }
        const user = await auth.getUser(decodeSub(r.tokens.accessToken));
        if (!user) return fail(req, route, "session_ended");
        return session(req, route, { ok: true, user, tokens: r.tokens, created: false });
      }
      case "POST /passkey/signin/start": {
        if (c.ip && !(await hit(auth.sql, `passkey-ip:${c.ip}`, { max: 60, window: 3_600_000 }))) return fail(req, route, "rate_limited");
        const r = await auth.passkeys.signInOptions(c);
        return r.ok ? json(req, 200, { challengeId: r.challengeId, options: r.options }) : fail(req, route, r.reason);
      }
      case "POST /passkey/signin/finish":
        return session(req, route, await auth.passkeys.signIn({ challengeId: b.challengeId, credential: b.credential }, c));
      case "POST /guest": {
        if (o.humanCheck && !(await o.humanCheck(req, b, "guest"))) return fail(req, route, "human_check_failed");
        return session(req, route, await auth.signInAsGuest({ name: str(b.name) }, c));
      }
      case "POST /guest/claim":
        return session(req, route, await auth.claimGuest({ supabaseRefreshToken: str(b.supabaseRefreshToken) ?? "" }, c));
      case "POST /password/signin": {
        const email = str(b.email);
        const password = str(b.password);
        if (!email || password === undefined) return fail(req, route, "bad_request");
        return session(req, route, await auth.signInWithPassword({ email, password }, c));
      }
      case "POST /password/signup":
      case "POST /password/reset": {
        const email = str(b.email);
        const code = str(b.code);
        const password = str(b.password);
        if (!email || !code || password === undefined) return fail(req, route, "bad_request");
        return session(req, route, await auth.setPasswordWithCode({ email, code, password }, c));
      }
    }

    // A web app in cookie mode signs out with its cookie: no access token needed (it may have none left).
    if (route === "POST /signout" && cookieMode(req) && !req.headers.get("authorization")) {
      const token = readCookie(req);
      if (token) await auth.signOutWithRefresh(token, b.everywhere === true, c);
      return json(req, 200, { ok: true }, { "set-cookie": cookie("", 0) });
    }

    // Signed in from here.
    const who = await signedIn(req);
    const known = [
      "GET /user",
      "POST /signout",
      "DELETE /user",
      "POST /passkey/register/start",
      "POST /passkey/register/finish",
      "POST /password",
      "DELETE /password",
      "POST /link/apple",
      "POST /link/google",
      "POST /link/github",
      "POST /link/email",
      "POST /email/change",
    ];
    let passkeyDelete: string | null = null;
    let identityDelete: string | null = null;
    try {
      if (req.method === "DELETE" && path.startsWith("/passkey/")) passkeyDelete = decodeURIComponent(path.slice("/passkey/".length));
      if (req.method === "DELETE" && path.startsWith("/identity/")) identityDelete = decodeURIComponent(path.slice("/identity/".length));
    } catch {
      return fail(req, route, "bad_request");
    }
    if (!known.includes(route) && !passkeyDelete && !identityDelete) return json(req, 404, { error: "not_found" });
    if (!who) return fail(req, route, "unauthorized");
    const me = await auth.getUser(who.userId);
    if (!me) return fail(req, route, "unauthorized");
    // Changing how the account is reached asks for a recent sign-in, so a token taken from a device can't leave a
    // way back in behind it (or lock the owner out). A guest has nothing to sign in again with, and isn't asked.
    // Deleting the account asks for one too: a token taken from a device can't end it (or start Apple's revocation).
    const changesAccess = route !== "GET /user" && route !== "POST /signout" && route !== "POST /passkey/register/finish";
    if (changesAccess && !me.isGuest && Date.now() - who.sessionCreatedAt > fresh) return fail(req, route, "reauth_needed");

    switch (route) {
      case "GET /user": {
        const [identities, passkeys] = await Promise.all([auth.identities(who.userId), auth.passkeys.list(who.userId)]);
        return json(req, 200, {
          user: userJson(me),
          identities: identities.map((i) => ({ id: i.id, provider: i.provider, email: i.email, createdAt: i.createdAt, lastUsedAt: i.lastUsedAt })),
          passkeys,
        });
      }
      case "POST /signout": {
        if (b.everywhere === true) await auth.signOutEverywhere(who.userId);
        else if (who.sessionId) await auth.signOut(who.sessionId);
        return json(req, 200, { ok: true }, cookieMode(req) ? { "set-cookie": cookie("", 0) } : {});
      }
      case "DELETE /user": {
        const r = await auth.deleteUser(who.userId, { appleAuthorizationCode: str(b.appleAuthorizationCode), redirectUri: str(b.redirectUri) });
        if (!r.ok) return fail(req, route, r.reason);
        if (r.appleRevoked === false) o.observe?.({ route, reason: "apple_revoke_failed" });
        return json(req, 200, { ok: true }, cookieMode(req) ? { "set-cookie": cookie("", 0) } : {});
      }
      case "POST /passkey/register/start": {
        const r = await auth.passkeys.registrationOptions(who.userId, c);
        return r.ok ? json(req, 200, { challengeId: r.challengeId, options: r.options }) : fail(req, route, r.reason);
      }
      case "POST /passkey/register/finish": {
        const r = await auth.passkeys.register(who.userId, { challengeId: b.challengeId, credential: b.credential, name: b.name }, c);
        return r.ok ? json(req, 200, { passkey: r.passkey }) : fail(req, route, r.reason);
      }
      case "POST /password": {
        const password = str(b.password);
        if (password === undefined) return fail(req, route, "bad_request");
        return account(req, route, await auth.setPassword(who.userId, who.sessionId, password, c));
      }
      case "DELETE /password":
        return account(req, route, await auth.removePassword(who.userId, who.sessionId, c));
      case "POST /link/apple": {
        const idToken = str(b.idToken);
        if (!idToken) return fail(req, route, "bad_request");
        return account(req, route, await auth.linkApple(who.userId, who.sessionId, {
          idToken,
          nonce: str(b.nonce),
          name: str(b.name),
          authorizationCode: str(b.authorizationCode),
          redirectUri: str(b.redirectUri),
        }, c));
      }
      case "POST /link/google": {
        const idToken = str(b.idToken);
        if (!idToken) return fail(req, route, "bad_request");
        return account(req, route, await auth.linkGoogle(who.userId, who.sessionId, { idToken, nonce: str(b.nonce) }, c));
      }
      case "POST /link/github": {
        const code = str(b.code);
        if (!code) return fail(req, route, "bad_request");
        return account(req, route, await auth.linkGitHub(who.userId, who.sessionId, { code, redirectUri: str(b.redirectUri), codeVerifier: str(b.codeVerifier) }, c));
      }
      case "POST /link/email":
      case "POST /email/change": {
        const email = str(b.email);
        const code = str(b.code);
        if (!email || !code) return fail(req, route, "bad_request");
        const r = route === "POST /link/email"
          ? await auth.linkEmail(who.userId, who.sessionId, { email, code }, c)
          : await auth.changeEmail(who.userId, who.sessionId, { email, code }, c);
        return account(req, route, r);
      }
    }
    if (passkeyDelete) {
      const r = await auth.passkeys.remove(who.userId, passkeyDelete);
      return r.ok ? json(req, 200, { ok: true }) : fail(req, route, r.reason);
    }
    if (identityDelete) return account(req, route, await auth.unlink(who.userId, who.sessionId, identityDelete, c));
    return json(req, 404, { error: "not_found" });
  }

  return {
    auth,
    async fetch(req: Request, info?: unknown) {
      try {
        return await handle(req, info);
      } catch (e) {
        o.observe?.({ route: `${req.method} ${new URL(req.url).pathname}`, reason: "internal", detail: (e as Error)?.message });
        return json(req, 500, { error: "internal" });
      }
    },
  };
}

/** The `sub` of an access token this server just signed (read, not checked: it was made a line before). */
function decodeSub(token: string): string {
  const part = token.split(".")[1] ?? "";
  const claims = JSON.parse(atob(part.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(part.length / 4) * 4, "=")));
  return String(claims.sub);
}
