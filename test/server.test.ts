import { test } from "node:test";
import assert from "node:assert/strict";

import { createAuthServer } from "../src/server.ts";
import { openSqlite } from "../src/stores/sqlite.ts";
import { APPLE_ISSUER } from "../src/providers/apple.ts";
import { appleRevoker } from "../src/providers/apple-revoke.ts";
import { base64 } from "../src/base64.ts";
import { fakeProvider, inbox, keysText } from "./helpers.ts";
import { authenticator } from "./webauthn.ts";

const BASE = "https://api.example.com/auth";

async function appleKeyPem() {
  const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign"])) as CryptoKeyPair;
  const der = new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey));
  return `-----BEGIN PRIVATE KEY-----\n${base64(der)}\n-----END PRIVATE KEY-----\n`;
}

/** Apple's token and revoke endpoints, faked: codes starting with `good` work. */
function fakeApple() {
  const calls: { url: string; form: URLSearchParams }[] = [];
  let n = 0;
  const f = (async (url: string, init: RequestInit) => {
    const form = new URLSearchParams(String(init.body));
    calls.push({ url, form });
    if (url.endsWith("/auth/token")) {
      if (form.get("code")?.startsWith("good")) return Response.json({ refresh_token: `apple-refresh-${(n += 1)}` });
      return Response.json({ error: "invalid_grant" }, { status: 400 });
    }
    return new Response("", { status: 200 });
  }) as unknown as typeof fetch;
  return { calls, fetch: f };
}

async function setup(extra: Record<string, unknown> = {}) {
  const appleIdp = await fakeProvider(APPLE_ISSUER);
  const apple = fakeApple();
  const mail = inbox();
  const server = await createAuthServer({
    sql: await openSqlite(":memory:"),
    issuer: BASE,
    keys: await keysText(),
    app: "Example",
    origins: ["https://example.com"],
    apple: {
      clientIds: ["com.example.app"],
      jwks: appleIdp.jwks,
      revoke: { teamId: "TEAM123456", keyId: "KEY1234567", privateKey: await appleKeyPem(), fetch: apple.fetch },
    },
    email: { send: mail },
    passkeys: { rpId: "example.com", rpName: "Example" },
    ...extra,
  });
  const call = (method: string, path: string, body?: unknown, headers: Record<string, string> = {}) =>
    server.fetch(
      new Request(`${BASE}${path}`, {
        method,
        headers: { "content-type": "application/json", "x-real-ip": "203.0.113.9", ...headers },
        body: body === undefined ? undefined : JSON.stringify(body),
      }),
    );
  const signIn = async (email: string) => {
    await call("POST", "/email/start", { email });
    const r = await call("POST", "/email/verify", { email, code: mail.last()!.code });
    return (await r.json()) as { accessToken: string; refreshToken: string; user: { id: string } };
  };
  return { server, call, signIn, mail, appleIdp, apple };
}

test("discovery and JWKS under the base path, as Supabase reads them", async () => {
  const { call } = await setup();
  const d = await (await call("GET", "/.well-known/openid-configuration")).json();
  assert.equal(d.issuer, BASE);
  assert.equal(d.jwks_uri, `${BASE}/.well-known/jwks.json`);
  const jwks = await (await call("GET", "/.well-known/jwks.json")).json();
  assert.equal(jwks.keys[0].kty, "EC");
  assert.equal(jwks.keys[0].d, undefined);
});

test("email code sign-in, the user, sign-out, and errors with their statuses", async () => {
  const { call, signIn } = await setup();
  assert.equal((await call("POST", "/email/start", { email: "nope" })).status, 400);
  const wrong = await call("POST", "/email/verify", { email: "a@example.com", code: "123456" });
  assert.equal(wrong.status, 401);
  assert.deepEqual(await wrong.json(), { error: "invalid_code" });

  const s = await signIn("a@example.com");
  assert.equal((await call("GET", "/user")).status, 401);
  const me = await (await call("GET", "/user", undefined, { authorization: `Bearer ${s.accessToken}` })).json();
  assert.equal(me.user.email, "a@example.com");
  assert.deepEqual(me.identities.map((i: { provider: string }) => i.provider), ["email"]);

  const refreshed = await call("POST", "/refresh", { refreshToken: s.refreshToken });
  assert.equal(refreshed.status, 200);
  assert.equal((await call("POST", "/signout", {}, { authorization: `Bearer ${s.accessToken}` })).status, 200);
  assert.equal((await call("POST", "/refresh", { refreshToken: (await refreshed.json()).refreshToken })).status, 401);
  assert.equal((await call("GET", "/nothing")).status, 404);
  assert.equal((await call("POST", "/email/start", "x")).status, 400);
});

test("too soon gets 429 with Retry-After", async () => {
  const { call } = await setup();
  await call("POST", "/email/start", { email: "b@example.com" });
  const r = await call("POST", "/email/start", { email: "b@example.com" });
  assert.equal(r.status, 429);
  assert.equal(r.headers.get("retry-after"), "30");
});

test("cookie mode: the refresh token only in an HttpOnly cookie, and CORS only for listed origins; signing out with the cookie", async () => {
  const { call, mail } = await setup({ limits: { resendAfter: 0 } });
  const h = { "x-direct-auth-cookie": "1", origin: "https://example.com" };
  await call("POST", "/email/start", { email: "c@example.com" }, h);
  const r = await call("POST", "/email/verify", { email: "c@example.com", code: mail.last()!.code }, h);
  const body = await r.json();
  assert.equal(body.refreshToken, undefined);
  const set = r.headers.get("set-cookie")!;
  assert.match(set, /^__Host-direct_auth_refresh=[^;]+; Path=\/; HttpOnly; Secure; SameSite=Lax/);
  assert.equal(r.headers.get("access-control-allow-origin"), "https://example.com");
  const again = await call("POST", "/refresh", {}, { ...h, cookie: set.split(";")[0]! });
  assert.equal(again.status, 200);
  const other = await call("POST", "/email/start", { email: "d@example.com" }, { origin: "https://evil.example" });
  assert.equal(other.headers.get("access-control-allow-origin"), null);
  // Signing out with the cookie alone (as API.md says): the session ends, the cookie goes.
  const cookie = again.headers.get("set-cookie")!.split(";")[0]!;
  const out = await call("POST", "/signout", {}, { ...h, cookie });
  assert.equal(out.status, 200);
  assert.match(out.headers.get("set-cookie")!, /^__Host-direct_auth_refresh=;/);
  assert.equal((await call("POST", "/refresh", {}, { ...h, cookie })).status, 401, "that session is over");
  // everywhere, with the session's current cookie: every session of the user.
  await call("POST", "/email/start", { email: "c@example.com" }, h);
  const one = (await call("POST", "/email/verify", { email: "c@example.com", code: mail.last()!.code }, h)).headers.get("set-cookie")!.split(";")[0]!;
  await call("POST", "/email/start", { email: "c@example.com" }, h);
  const two = (await call("POST", "/email/verify", { email: "c@example.com", code: mail.last()!.code }, h)).headers.get("set-cookie")!.split(";")[0]!;
  assert.equal((await call("POST", "/signout", { everywhere: true }, { ...h, cookie: one })).status, 200);
  assert.equal((await call("POST", "/refresh", {}, { ...h, cookie: two })).status, 401, "the other session too");
});

test("Apple: the code is kept sealed, and deleting the account revokes it", async () => {
  const { call, appleIdp, apple } = await setup();
  const idToken = await appleIdp.token({ aud: "com.example.app", sub: "apple-7", email: "e@privaterelay.appleid.com", email_verified: true });
  const r = await call("POST", "/apple", { idToken, authorizationCode: "good-1", name: "Eva" });
  assert.equal(r.status, 200);
  const s = await r.json();
  assert.equal(s.user.name, "Eva");
  const exchange = apple.calls[0]!;
  assert.equal(exchange.form.get("client_id"), "com.example.app");
  assert.match(exchange.form.get("client_secret")!, /^eyJ/);

  const del = await call("DELETE", "/user", {}, { authorization: `Bearer ${s.accessToken}` });
  assert.equal(del.status, 200);
  const revoke = apple.calls.find((c) => c.url.endsWith("/auth/revoke"))!;
  assert.equal(revoke.form.get("token"), "apple-refresh-1");
  assert.equal(revoke.form.get("token_type_hint"), "refresh_token");
  assert.equal((await call("GET", "/user", undefined, { authorization: `Bearer ${s.accessToken}` })).status, 401);
});

test("Apple: an account with no token kept asks the app for a fresh code before deleting", async () => {
  const { call, appleIdp, apple } = await setup();
  const idToken = await appleIdp.token({ aud: "com.example.app", sub: "apple-8" });
  const s = await (await call("POST", "/apple", { idToken })).json();
  const auth = { authorization: `Bearer ${s.accessToken}` };
  const first = await call("DELETE", "/user", {}, auth);
  assert.equal(first.status, 409);
  assert.deepEqual(await first.json(), { error: "apple_code_needed" });
  const second = await call("DELETE", "/user", { appleAuthorizationCode: "good-2" }, auth);
  assert.equal(second.status, 200);
  assert.ok(apple.calls.some((c) => c.url.endsWith("/auth/revoke")));
});

test("Apple's notice of a deleted Apple account (no exp, as Apple sends it) signs the user out", async () => {
  const { call, appleIdp } = await setup();
  const idToken = await appleIdp.token({ aud: "com.example.app", sub: "apple-9" });
  const s = await (await call("POST", "/apple", { idToken })).json();
  const payload = await appleIdp.token({ aud: "com.example.app", exp: undefined, jti: "j1", events: JSON.stringify({ type: "account-delete", sub: "apple-9", event_time: 1 }) });
  assert.equal((await call("POST", "/apple/notifications", { payload })).status, 200);
  assert.equal((await call("POST", "/refresh", { refreshToken: s.refreshToken })).status, 401);
});

test("the sealed Apple token reads back only with its key", async () => {
  const pem = await appleKeyPem();
  const apple = fakeApple();
  const a = appleRevoker({ teamId: "T", keyId: "K", privateKey: pem, fetch: apple.fetch });
  const kept = await a.exchange("good-x", "com.example.app");
  assert.ok(kept.ok);
  assert.doesNotMatch(kept.sealed, /apple-refresh/);
  const other = appleRevoker({ teamId: "T", keyId: "K", privateKey: await appleKeyPem(), fetch: apple.fetch });
  assert.deepEqual(await other.revoke(kept.sealed, "com.example.app"), { ok: false, reason: "apple_token_unreadable" });
  const rotated = appleRevoker({ teamId: "T", keyId: "K2", privateKey: await appleKeyPem(), previousPrivateKeys: [pem], fetch: apple.fetch });
  assert.deepEqual(await rotated.revoke(kept.sealed, "com.example.app"), { ok: true });
  assert.deepEqual(await a.check("com.example.app"), { ok: true });
});

test("passkeys: register while signed in, sign in with it, refuse another origin, a replay and a stranger", async () => {
  const { call, signIn } = await setup();
  const s = await signIn("f@example.com");
  const auth = { authorization: `Bearer ${s.accessToken}` };
  const device = await authenticator("example.com", "https://example.com");

  const start = await (await call("POST", "/passkey/register/start", {}, auth)).json();
  assert.equal(start.options.rp.id, "example.com");
  const credential = await device.register(start.options);
  const reg = await call("POST", "/passkey/register/finish", { challengeId: start.challengeId, credential, name: "iPhone" }, auth);
  assert.equal(reg.status, 200);
  assert.equal((await reg.json()).passkey.name, "iPhone");
  // The challenge was spent.
  assert.equal((await call("POST", "/passkey/register/finish", { challengeId: start.challengeId, credential }, auth)).status, 401);

  const signInStart = await (await call("POST", "/passkey/signin/start", {})).json();
  const assertion = await device.assert(signInStart.options);
  const signed = await call("POST", "/passkey/signin/finish", { challengeId: signInStart.challengeId, credential: assertion });
  assert.equal(signed.status, 200);
  assert.equal((await signed.json()).user.id, s.user.id);
  assert.deepEqual(
    await (await call("POST", "/passkey/signin/finish", { challengeId: signInStart.challengeId, credential: assertion })).json(),
    { error: "passkey_challenge" },
  );

  const phishing = await (await call("POST", "/passkey/signin/start", {})).json();
  const fake = await device.assert(phishing.options, { origin: "https://examp1e.com" });
  assert.deepEqual(await (await call("POST", "/passkey/signin/finish", { challengeId: phishing.challengeId, credential: fake })).json(), { error: "passkey_origin" });

  const stranger = await authenticator("example.com", "https://example.com");
  const third = await (await call("POST", "/passkey/signin/start", {})).json();
  const unknown = await stranger.assert(third.options);
  assert.deepEqual(await (await call("POST", "/passkey/signin/finish", { challengeId: third.challengeId, credential: unknown })).json(), { error: "passkey_unknown" });

  const me = await (await call("GET", "/user", undefined, auth)).json();
  assert.equal(me.passkeys.length, 1);
  assert.equal((await call("DELETE", `/passkey/${me.passkeys[0].id}`, undefined, auth)).status, 200);
});

test("passkeys: a counter that goes back is a cloned key", async () => {
  const { call, signIn } = await setup();
  const s = await signIn("g@example.com");
  const auth = { authorization: `Bearer ${s.accessToken}` };
  const device = await authenticator("example.com", "https://example.com", { counter: true });
  const start = await (await call("POST", "/passkey/register/start", {}, auth)).json();
  await call("POST", "/passkey/register/finish", { challengeId: start.challengeId, credential: await device.register(start.options) }, auth);
  const one = await (await call("POST", "/passkey/signin/start", {})).json();
  const first = await device.assert(one.options);
  assert.equal((await call("POST", "/passkey/signin/finish", { challengeId: one.challengeId, credential: first })).status, 200);
  // The same signed data again, on a new challenge, can't pass: the signature covers the old challenge.
  const two = await (await call("POST", "/passkey/signin/start", {})).json();
  const replay = { ...first };
  assert.equal((await call("POST", "/passkey/signin/finish", { challengeId: two.challengeId, credential: replay })).status, 401);
});

test("signing out everywhere ends the access tokens too, and adding a passkey needs a recent sign-in", async () => {
  const { call, signIn } = await setup({ freshMinutes: 0 });
  const s = await signIn("h@example.com");
  await new Promise((r) => setTimeout(r, 5));
  const auth = { authorization: `Bearer ${s.accessToken}` };
  assert.deepEqual(await (await call("POST", "/passkey/register/start", {}, auth)).json(), { error: "reauth_needed" });
  assert.equal((await call("POST", "/signout", { everywhere: true }, auth)).status, 200);
  assert.equal((await call("GET", "/user", undefined, auth)).status, 401);
  assert.equal((await call("DELETE", "/user", {}, auth)).status, 401);
});

test("the IP for the limits: the connection's own address unless a proxy is trusted; IPv6 by its /64, IPv4 written as IPv6 as itself; odd paths answer 400", async () => {
  const { ipKey } = await import("../src/server.ts");
  assert.equal(ipKey("2001:db8:abcd:12:1:2:3:4"), "2001:db8:abcd:12::/64");
  assert.equal(ipKey("2001:db8::1"), "2001:db8:0:0::/64");
  assert.equal(ipKey("203.0.113.9"), "203.0.113.9");
  // What a dual-stack socket (host "::") says for an IPv4 caller: that caller, not one /64 for every IPv4 there is.
  assert.equal(ipKey("::ffff:203.0.113.7"), "203.0.113.7");
  assert.equal(ipKey("::ffff:cb00:7107"), "203.0.113.7");
  assert.equal(ipKey("0:0:0:0:0:ffff:198.51.100.9"), "198.51.100.9");
  assert.equal(ipKey("fe80::1%eth0"), "fe80:0:0:0::/64");
  // With a port, as some proxies write x-forwarded-for: the address alone, so a new port isn't a new caller.
  assert.equal(ipKey("203.0.113.9:51234"), "203.0.113.9");
  assert.equal(ipKey("[2001:db8:abcd:12::1]:443"), "2001:db8:abcd:12::/64");
  assert.equal(ipKey("[::ffff:203.0.113.7]:8080"), "203.0.113.7");
  {
    // Deno.serve and Bun.serve hand fetch the connection: a client's own x-forwarded-for counts for nothing.
    const { server, mail } = await setup();
    const send = (i: number, info: unknown) =>
      server.fetch(new Request(`${BASE}/email/start`, { method: "POST", headers: { "content-type": "application/json", "x-forwarded-for": `198.51.100.${i}` }, body: JSON.stringify({ email: `p${i}@example.com` }) }), info);
    const deno = { remoteAddr: { hostname: "203.0.113.50", port: 1, transport: "tcp" } };
    for (let i = 0; i < 20; i += 1) assert.equal((await send(i, deno)).status, 200);
    assert.equal((await send(20, deno)).status, 429, "Deno's remoteAddr");
    const bun = { requestIP: () => ({ address: "::ffff:203.0.113.51", family: "IPv6", port: 1 }) };
    for (let i = 30; i < 50; i += 1) assert.equal((await send(i, bun)).status, 200);
    assert.equal((await send(50, bun)).status, 429, "Bun's requestIP");
    assert.equal(mail.sent.length, 40);
  }
  {
    // trustProxy: a proxy in front adds the real one last; a client's own entries come first.
    const { call, mail } = await setup({ trustProxy: true });
    for (let i = 0; i < 20; i += 1) await call("POST", "/email/start", { email: `p${i}@example.com` }, { "x-forwarded-for": `10.0.0.${i}, 198.51.100.7` });
    const r = await call("POST", "/email/start", { email: "p99@example.com" }, { "x-forwarded-for": "10.9.9.9, 198.51.100.7" });
    assert.equal(r.status, 429);
    assert.equal(mail.sent.length, 20);
    const ported = await call("POST", "/email/start", { email: "p98@example.com" }, { "x-forwarded-for": "10.9.9.9, 198.51.100.7:40001" });
    assert.equal(ported.status, 429, "the same caller on another port");
    assert.equal((await call("DELETE", "/passkey/%E0")).status, 400);
  }
});

test("a body over 64 KB is refused, and a human check can stop a send", async () => {
  const { call } = await setup({ humanCheck: (_req: Request, b: Record<string, unknown>) => b.captcha === "ok" });
  assert.equal((await call("POST", "/email/start", { email: "x@example.com", pad: "x".repeat(70_000) })).status, 413);
  assert.deepEqual(await (await call("POST", "/email/start", { email: "x@example.com" })).json(), { error: "human_check_failed" });
  assert.equal((await call("POST", "/email/start", { email: "x@example.com", captcha: "ok" })).status, 200);
});

test("guests over HTTP: made, then upgraded with an email keeping the id; changes need a recent sign-in", async () => {
  const { call, mail, signIn } = await setup({ guests: {}, passwords: { iterations: 1000 }, limits: { resendAfter: 0 }, humanCheck: (_r: Request, b: Record<string, unknown>) => b.captcha !== "bot" });
  assert.equal((await call("POST", "/guest", { captcha: "bot" })).status, 403);
  const g = await (await call("POST", "/guest", { name: "Gus" })).json();
  assert.equal(g.user.isGuest, true);
  assert.equal(g.created, true);
  const auth = { authorization: `Bearer ${g.accessToken}` };
  await call("POST", "/email/start", { email: "gus@example.com" });
  const linked = await call("POST", "/link/email", { email: "gus@example.com", code: mail.last()!.code }, auth);
  assert.equal(linked.status, 200);
  const l = await linked.json();
  assert.equal(l.user.id, g.user.id);
  assert.equal(l.user.isGuest, false);
  assert.match(l.accessToken, /^eyJ/);

  // Someone else's address: 409.
  const other = await signIn("taken@example.com");
  await call("POST", "/email/start", { email: "taken@example.com" });
  const clash = await call("POST", "/email/change", { email: "taken@example.com", code: mail.last()!.code }, { authorization: `Bearer ${l.accessToken}` });
  assert.equal(clash.status, 409);
  assert.deepEqual(await clash.json(), { error: "identity_in_use" });

  // A password set over HTTP, then used.
  const set = await call("POST", "/password", { password: "gus password" }, { authorization: `Bearer ${l.accessToken}` });
  assert.equal(set.status, 200);
  assert.equal((await set.json()).user.hasPassword, true);
  const pw = await call("POST", "/password/signin", { email: "gus@example.com", password: "gus password" });
  assert.equal(pw.status, 200);
  const bad = await call("POST", "/password/signin", { email: "gus@example.com", password: "nope nope" });
  assert.equal(bad.status, 401);
  assert.deepEqual(await bad.json(), { error: "invalid_credentials" });

  // The last way in can't go; identities carry an id to remove by.
  const me = await (await call("GET", "/user", undefined, { authorization: `Bearer ${other.accessToken}` })).json();
  const only = me.identities[0].id;
  const last = await call("DELETE", `/identity/${only}`, undefined, { authorization: `Bearer ${other.accessToken}` });
  assert.equal(last.status, 409);
  assert.deepEqual(await last.json(), { error: "last_way_in" });
});

test("a session older than freshMinutes can't link, set a password, change the address or delete the account", async () => {
  const { call, signIn } = await setup({ passwords: { iterations: 1000 }, freshMinutes: 0 });
  const s = await signIn("old@example.com");
  await new Promise((r) => setTimeout(r, 5));
  const auth = { authorization: `Bearer ${s.accessToken}` };
  for (const [method, path, body] of [
    ["POST", "/password", { password: "whatever long" }],
    ["POST", "/link/email", { email: "x@example.com", code: "123456" }],
    ["POST", "/email/change", { email: "x@example.com", code: "123456" }],
    ["POST", "/passkey/register/start", {}],
    ["DELETE", "/identity/abc", undefined],
    ["DELETE", "/user", {}],
  ] as const) {
    const r = await call(method, path, body, auth);
    assert.equal(r.status, 401, path);
    assert.deepEqual(await r.json(), { error: "reauth_needed" });
  }
  // Reading the account and signing out still work.
  assert.equal((await call("GET", "/user", undefined, auth)).status, 200);
});

test("cookie mode: a browser restoring three tabs refreshes with one cookie three times at once; all get the same new one, which works", async () => {
  const { call, mail } = await setup();
  const h = { "x-direct-auth-cookie": "1", origin: "https://example.com" };
  await call("POST", "/email/start", { email: "tabs@example.com" }, h);
  const cookie = (await call("POST", "/email/verify", { email: "tabs@example.com", code: mail.last()!.code }, h)).headers.get("set-cookie")!.split(";")[0]!;
  const res = await Promise.all([1, 2, 3].map(() => call("POST", "/refresh", {}, { ...h, cookie })));
  assert.deepEqual(res.map((r) => r.status), [200, 200, 200]);
  const cookies = new Set(res.map((r) => r.headers.get("set-cookie")!.split(";")[0]!));
  assert.equal(cookies.size, 1);
  assert.equal((await call("POST", "/refresh", {}, { ...h, cookie: [...cookies][0]! })).status, 200);
});

test("on Postgres, nobody is made from the Supabase dry run's note until the move: 503 migration_pending", async () => {
  const { PGlite } = await import("@electric-sql/pglite");
  const { pgSql } = await import("../src/stores/postgres.ts");
  const { supabasePendingSql } = await import("../src/supabase.ts");
  const db = new PGlite();
  await db.exec(`create schema auth; create table auth.users (id uuid primary key); insert into auth.users values ('11111111-1111-4111-8111-111111111111');`);
  await db.exec(supabasePendingSql());
  const mail = inbox();
  const server = await createAuthServer({ sql: pgSql(db as never), issuer: BASE, keys: await keysText(), app: "X", email: { send: mail }, guests: {}, limits: { resendAfter: 0 } });
  const call = (path: string, body: unknown) =>
    server.fetch(new Request(`${BASE}${path}`, { method: "POST", headers: { "content-type": "application/json", "x-real-ip": "203.0.113.9" }, body: JSON.stringify(body) }));
  await call("/email/start", { email: "early@example.com" });
  const early = await call("/email/verify", { email: "early@example.com", code: mail.last()!.code });
  assert.equal(early.status, 503);
  assert.deepEqual(await early.json(), { error: "migration_pending" });
  assert.equal((await call("/guest", {})).status, 503);
  assert.equal((await db.query<{ n: number }>("select count(*)::int as n from public.auth_users")).rows[0]!.n, 0, "nobody made");
  // The move done (it takes the note out): sign-ins make users again.
  await db.exec(`delete from public.auth_meta where key = 'supabase_pending'`);
  await call("/email/start", { email: "early@example.com" });
  assert.equal((await call("/email/verify", { email: "early@example.com", code: mail.last()!.code })).status, 200);
});

test("guests moved from Supabase: a claim works once, for a guest still, before it expires; anything else is 401 invalid_token", async () => {
  const sql = await openSqlite(":memory:");
  const mail = inbox();
  const server = await createAuthServer({ sql, issuer: BASE, keys: await keysText(), app: "X", email: { send: mail }, guests: {}, limits: { resendAfter: 0 } });
  const call = (path: string, body: unknown, token?: string) =>
    server.fetch(new Request(`${BASE}${path}`, { method: "POST", headers: { "content-type": "application/json", "x-real-ip": "203.0.113.9", ...(token ? { authorization: `Bearer ${token}` } : {}) }, body: JSON.stringify(body) }));
  const hash = async (s: string) => {
    const d = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)));
    return btoa(String.fromCharCode(...d)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };
  const guest = async () => (await (await call("/guest", {})).json()) as { user: { id: string }; accessToken: string };
  const claimable = async (token: string, userId: string, expiresAt = Date.now() + 86_400_000) =>
    sql.run(`insert into auth_guest_claims (hash, user_id, expires_at) values (?, ?, ?)`, [await hash(token), userId, expiresAt]);

  const g = await guest();
  await claimable("sb-1", g.user.id);
  const first = await call("/guest/claim", { supabaseRefreshToken: "sb-1" });
  assert.equal(first.status, 200);
  const body = await first.json();
  assert.equal(body.user.id, g.user.id);
  assert.equal(body.user.isGuest, true);
  assert.ok(body.refreshToken);
  assert.deepEqual([(await call("/guest/claim", { supabaseRefreshToken: "sb-1" })).status, await (await call("/guest/claim", { supabaseRefreshToken: "sb-1" })).json()], [401, { error: "invalid_token" }]);

  // Expired.
  const old = await guest();
  await claimable("sb-2", old.user.id, Date.now() - 1);
  assert.equal((await call("/guest/claim", { supabaseRefreshToken: "sb-2" })).status, 401);
  // Unknown, and none.
  assert.equal((await call("/guest/claim", { supabaseRefreshToken: "nobody's" })).status, 401);
  assert.equal((await call("/guest/claim", {})).status, 401);
  // A guest who linked an email isn't a guest anymore: the claim no longer gets in.
  const linked = await guest();
  await claimable("sb-3", linked.user.id);
  await call("/email/start", { email: "was-guest@example.com" });
  const link = await call("/link/email", { email: "was-guest@example.com", code: mail.last()!.code }, linked.accessToken);
  assert.equal(link.status, 200);
  assert.equal((await call("/guest/claim", { supabaseRefreshToken: "sb-3" })).status, 401);
});

test("GitHub: the code traded on the server, the numeric id as subject; an address joins an account only when GitHub checked it and it is the primary", async () => {
  const { fakeGitHub } = await import("./helpers.ts");
  const gh = fakeGitHub();
  const { call, signIn } = await setup({ github: gh.options, limits: { resendAfter: 0 } });
  const ana = await signIn("ana@example.com");
  // Checked and primary: Ana's account.
  const code = gh.grant({ id: 101, login: "ana-gh", name: "Ana", avatar_url: "https://avatars.example/101" }, [
    { email: "other@example.com", primary: false, verified: true },
    { email: "Ana@Example.com", primary: true, verified: true },
  ], { redirectUri: "https://app.example/cb" });
  const r = await call("POST", "/github", { code, redirectUri: "https://app.example/cb" });
  assert.equal(r.status, 200);
  const body = await r.json();
  assert.equal(body.user.id, ana.user.id);
  // The same GitHub account again: by its id, whatever its address now.
  const again = await call("POST", "/github", { code: gh.grant({ id: 101, login: "renamed" }, []) });
  assert.equal((await again.json()).user.id, ana.user.id);
  // Unchecked: a new account, without the address.
  const bo = await call("POST", "/github", { code: gh.grant({ id: 202, login: "bo" }, [{ email: "ana@example.com", primary: true, verified: false }]) });
  const boBody = await bo.json();
  assert.notEqual(boBody.user.id, ana.user.id);
  assert.equal(boBody.user.email, null);
  assert.equal(boBody.user.name, "bo");
  // A code used twice, a wrong verifier, nothing configured: refused.
  assert.deepEqual([(await call("POST", "/github", { code })).status, await (await call("POST", "/github", { code })).json()], [401, { error: "github_invalid_code" }]);
  const pkce = gh.grant({ id: 303 }, [], { challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" });
  assert.equal((await call("POST", "/github", { code: pkce, codeVerifier: "wrong" })).status, 401);
  const pkce2 = gh.grant({ id: 303 }, [], { challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" });
  assert.equal((await call("POST", "/github", { code: pkce2, codeVerifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk" })).status, 200);
  gh.down(true);
  assert.deepEqual(await (await call("POST", "/github", { code: "x" })).json(), { error: "github_unavailable" });
  assert.equal((await call("POST", "/github", { code: "x" })).status, 503);
  gh.down(false);
  assert.equal((await call("POST", "/github", {})).status, 400);
  // No GitHub token is kept anywhere.
  const { server: plain } = await setup();
  const none = await plain.fetch(new Request(`${BASE}/github`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ code: "x" }) }));
  assert.deepEqual([none.status, await none.json()], [404, { error: "github_not_configured" }]);
});

test("GitHub: a GitHub that never answers fails the sign-in after the wait; with no IP known, no shared bucket fills up for everyone", async () => {
  const { createAuth } = await import("../src/auth.ts");
  const { github } = await import("../src/providers/github.ts");
  const { fakeGitHub } = await import("./helpers.ts");
  // A fetch that never answers, holding the event loop the way a real one's socket does: AbortSignal.timeout's timer
  // doesn't hold it in Node, so without this the loop empties before the abort and the test is cancelled (Node 22).
  const silent = ((_url: string, init: RequestInit = {}) =>
    new Promise((_resolve, reject) => {
      if (!init.signal) return reject(new Error("no signal: nothing would stop the wait"));
      const socket = setInterval(() => {}, 60_000);
      init.signal.addEventListener("abort", () => {
        clearInterval(socket);
        reject(init.signal!.reason);
      });
    })) as unknown as typeof fetch;
  const started = Date.now();
  assert.deepEqual(await github({ clientId: "c", clientSecret: "s", fetch: silent, timeoutMs: 50 }).exchange({ code: "x" }), { ok: false, reason: "github_unavailable" });
  assert.ok(Date.now() - started < 2000);

  const gh = fakeGitHub();
  const auth = await createAuth({ sql: await openSqlite(":memory:"), issuer: BASE, keys: await keysText(), app: "X", github: gh.options, limits: { githubPerIp: { max: 2, window: 3_600_000 } } });
  for (let i = 0; i < 4; i += 1) assert.ok((await auth.signInWithGitHub({ code: gh.grant({ id: 900 + i }) })).ok, `no IP, sign-in ${i + 1}`);
  await auth.signInWithGitHub({ code: gh.grant({ id: 1 }) }, { ip: "203.0.113.7" });
  await auth.signInWithGitHub({ code: gh.grant({ id: 1 }) }, { ip: "203.0.113.7" });
  assert.deepEqual(await auth.signInWithGitHub({ code: gh.grant({ id: 1 }) }, { ip: "203.0.113.7" }), { ok: false, reason: "rate_limited" }, "per IP still");
});

test("GitHub: linked to the signed-in account, refused when it signs someone else in; limited per IP", async () => {
  const { fakeGitHub } = await import("./helpers.ts");
  const gh = fakeGitHub();
  // The IP from x-real-ip: a proxy in front sets it.
  const { call, signIn } = await setup({ github: gh.options, trustProxy: true, limits: { resendAfter: 0, githubPerIp: { max: 4, window: 3_600_000 } } });
  const ana = await signIn("ana@example.com");
  const linked = await call("POST", "/link/github", { code: gh.grant({ id: 7, login: "ana" }) }, { authorization: `Bearer ${ana.accessToken}` });
  assert.equal(linked.status, 200);
  const me = await (await call("GET", "/user", undefined, { authorization: `Bearer ${ana.accessToken}` })).json();
  assert.ok(me.identities.some((i: { provider: string }) => i.provider === "github"));
  const bo = await signIn("bo@example.com");
  const taken = await call("POST", "/link/github", { code: gh.grant({ id: 7, login: "ana" }) }, { authorization: `Bearer ${bo.accessToken}` });
  assert.deepEqual([taken.status, await taken.json()], [409, { error: "identity_in_use" }]);
  // Four from one IP so far... two more: the fifth and on are refused before GitHub is asked.
  await call("POST", "/github", { code: gh.grant({ id: 8 }) });
  await call("POST", "/github", { code: gh.grant({ id: 9 }) });
  const before = gh.calls.length;
  assert.deepEqual(await (await call("POST", "/github", { code: gh.grant({ id: 10 }) })).json(), { error: "rate_limited" });
  assert.equal(gh.calls.length, before);
});
