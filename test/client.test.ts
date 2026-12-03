import { test } from "node:test";
import assert from "node:assert/strict";

import { createAuthClient, type KeyValueStorage } from "../src/client.ts";
import { createAuthServer } from "../src/server.ts";
import { openSqlite } from "../src/stores/sqlite.ts";
import { inbox, keysText } from "./helpers.ts";

function memory(): KeyValueStorage & { data: Map<string, string> } {
  const data = new Map<string, string>();
  return { data, getItem: (k) => data.get(k) ?? null, setItem: (k, v) => void data.set(k, v), removeItem: (k) => void data.delete(k) };
}

async function setup() {
  const mail = inbox();
  const server = await createAuthServer({ sql: await openSqlite(":memory:"), issuer: "https://api.example.com/auth", keys: await keysText(), app: "X", email: { send: mail } });
  let calls = 0;
  const f = (async (url: string, init: RequestInit) => {
    calls += 1;
    return server.fetch(new Request(url, init));
  }) as unknown as typeof fetch;
  return { mail, fetch: f, calls: () => calls };
}

test("the browser client signs in, keeps the session, refreshes once for many callers, and signs out", async () => {
  const { mail, fetch, calls } = await setup();
  const storage = memory();
  const auth = createAuthClient({ url: "https://api.example.com/auth", storage, fetch });
  const changes: (string | null)[] = [];
  auth.onChange((s) => changes.push(s?.user.email ?? null));

  await auth.startEmail("ana@example.com", "es");
  const s = await auth.verifyEmail("ana@example.com", mail.last()!.code);
  assert.equal(s.user.email, "ana@example.com");
  assert.ok(storage.data.get("direct-auth"));
  assert.equal(await auth.accessToken(), s.accessToken);

  // Expired: five callers, one refresh.
  const kept = JSON.parse(storage.data.get("direct-auth")!);
  storage.setItem("direct-auth", JSON.stringify({ ...kept, expiresAt: Date.now() }));
  const fresh = createAuthClient({ url: "https://api.example.com/auth", storage, fetch });
  const before = calls();
  const tokens = await Promise.all(Array.from({ length: 5 }, () => fresh.accessToken()));
  assert.equal(calls() - before, 1);
  assert.equal(new Set(tokens).size, 1);
  // Rotated: a new refresh token kept (the access token can match the old one byte for byte within the same second
  // where ECDSA signs deterministically, as Deno's does).
  assert.notEqual(JSON.parse(storage.data.get("direct-auth")!).refreshToken, s.refreshToken);

  const me = await fresh.fetchUser();
  assert.equal((me.user as { email: string }).email, "ana@example.com");
  await fresh.signOut();
  assert.equal(fresh.user, null);
  assert.equal(storage.data.size, 0);
  assert.deepEqual(changes, ["ana@example.com"]);
});

test("a refresh token used again within seconds still works, and a spent code doesn't", async () => {
  const { mail, fetch } = await setup();
  const storage = memory();
  const auth = createAuthClient({ url: "https://api.example.com/auth", storage, fetch });
  await auth.startEmail("bo@example.com");
  const s = await auth.verifyEmail("bo@example.com", mail.last()!.code);
  await auth.refresh();
  // The first refresh token again, a moment later: two racing requests of one app, not a theft.
  const res = await fetch("https://api.example.com/auth/refresh", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ refreshToken: s.refreshToken }) });
  assert.equal(res.status, 200);
  await assert.rejects(auth.verifyEmail("bo@example.com", "000000"));
});

test("errors carry the server's reason and status", async () => {
  const { fetch } = await setup();
  const auth = createAuthClient({ url: "https://api.example.com/auth", storage: memory(), fetch });
  await assert.rejects(auth.startEmail("nope"), (e: Error & { reason?: string; status?: number }) => e.reason === "invalid_email" && e.status === 400);
  await assert.rejects(auth.fetchUser(), (e: Error & { reason?: string }) => e.reason === "signed_out");
  assert.equal(await auth.accessToken(), null);
});

test("the browser client: a guest, its email linked keeping the id, a password, and the same session throughout", async () => {
  const mail = inbox();
  const server = await createAuthServer({
    sql: await openSqlite(":memory:"),
    issuer: "https://api.example.com/auth",
    keys: await keysText(),
    app: "X",
    email: { send: mail },
    guests: {},
    passwords: { iterations: 1000 },
    limits: { resendAfter: 0 },
  });
  const f = (async (url: string, init: RequestInit) => server.fetch(new Request(url, init))) as unknown as typeof globalThis.fetch;
  const auth = createAuthClient({ url: "https://api.example.com/auth", storage: memory(), fetch: f });
  const guest = await auth.signInAsGuest("Gia");
  assert.equal(guest.user.isGuest, true);
  await auth.startEmail("gia@example.com");
  const linked = await auth.linkEmail("gia@example.com", mail.last()!.code);
  assert.equal(linked.user.id, guest.user.id);
  assert.equal(linked.user.isGuest, false);
  assert.equal(linked.sessionId, guest.sessionId);
  assert.equal(linked.refreshToken, guest.refreshToken);
  assert.notEqual(linked.accessToken, guest.accessToken);
  const withPassword = await auth.setPassword("gia's password");
  assert.equal(withPassword.user.hasPassword, true);
  await auth.signOut();
  const back = await auth.signInWithPassword("gia@example.com", "gia's password");
  assert.equal(back.user.id, guest.user.id);
  await assert.rejects(auth.signInWithPassword("gia@example.com", "wrong one!"), (e: Error & { reason?: string }) => e.reason === "invalid_credentials");
});

test("a refresh asked for while signed out doesn't stay the answer: after signing in, an expired token refreshes", async () => {
  let refreshes = 0;
  const f = (async (url: string) => {
    if (url.endsWith("/refresh")) {
      refreshes += 1;
      return new Response(JSON.stringify({ user: { id: "u" }, accessToken: "a2", refreshToken: "r2", expiresIn: 3600, sessionId: "s" }), { status: 200 });
    }
    return new Response(JSON.stringify({ user: { id: "u" }, accessToken: "a1", refreshToken: "r1", expiresIn: 0, sessionId: "s" }), { status: 200 });
  }) as unknown as typeof fetch;
  const auth = createAuthClient({ url: "https://x.example/auth", fetch: f, storage: memory() });
  assert.equal(await auth.refresh(), null, "signed out: nothing to refresh");
  await auth.verifyEmail("ana@example.com", "123456");
  assert.equal(await auth.accessToken(), "a2");
  assert.equal(refreshes, 1);
});

test("a change answered after signing out and in as someone else is dropped: the other session stays as it is", async () => {
  const mail = inbox();
  const server = await createAuthServer({ sql: await openSqlite(":memory:"), issuer: "https://api.example.com/auth", keys: await keysText(), app: "X", email: { send: mail }, passwords: { iterations: 1000 } });
  let hold: (() => void) | undefined;
  const f = (async (url: string, init: RequestInit) => {
    const answer = server.fetch(new Request(url, init));
    if (url.endsWith("/password") && init.method === "POST") await new Promise<void>((r) => (hold = r));
    return answer;
  }) as unknown as typeof fetch;
  const storage = memory();
  const auth = createAuthClient({ url: "https://api.example.com/auth", storage, fetch: f });
  await auth.startEmail("ana@example.com");
  await auth.verifyEmail("ana@example.com", mail.last()!.code);
  const pending = auth.setPassword("a long password");
  while (!hold) await new Promise((r) => setTimeout(r, 5));
  // Meanwhile, in another tab: signed out, and in as Bo.
  await auth.signOut();
  await auth.startEmail("bo@example.com");
  const bo = await auth.verifyEmail("bo@example.com", mail.last()!.code);
  hold();
  await assert.rejects(pending, (e: Error & { reason?: string }) => e.reason === "signed_out");
  assert.equal(auth.user?.email, "bo@example.com");
  assert.equal(JSON.parse(storage.data.get("direct-auth")!).sessionId, bo.sessionId);
  assert.equal(JSON.parse(storage.data.get("direct-auth")!).user.email, "bo@example.com", "Ana's answer didn't land on Bo's session");
});

/** Date.now moved forward by `offset()` for the length of `f`. */
async function later<T>(f: (move: (ms: number) => void) => Promise<T>): Promise<T> {
  const real = Date.now;
  let offset = 0;
  Date.now = () => real() + offset;
  try {
    return await f((ms) => void (offset += ms));
  } finally {
    Date.now = real;
  }
}

test("two tabs on one storage: the second takes the token the first refreshed, and the session lives on", async () => {
  await later(async (move) => {
    const { mail, fetch } = await setup();
    const storage = memory();
    const a = createAuthClient({ url: "https://api.example.com/auth", storage, fetch });
    await a.startEmail("ana@example.com");
    await a.verifyEmail("ana@example.com", mail.last()!.code);
    const b = createAuthClient({ url: "https://api.example.com/auth", storage, fetch });
    assert.ok(b.session);
    move(3_600_000 - 30_000);
    assert.ok(await a.accessToken());
    move(20_000);
    const tokenB = await b.accessToken();
    assert.ok(tokenB, "tab B still signed in");
    assert.equal(tokenB, a.session!.accessToken);
    move(3_600_000);
    assert.ok(await a.accessToken(), "tab A after its next expiry");
    assert.ok(await b.accessToken());
    assert.ok(storage.data.get("direct-auth"));
  });
});

test("tabs refreshing at once: with Web Locks one asks the server and the other takes its answer; without them both get the same", async () => {
  const nav = globalThis.navigator as unknown as Record<string, unknown>;
  const had = Object.getOwnPropertyDescriptor(nav, "locks");
  for (const withLocks of [true, false]) {
    await later(async (move) => {
      const { mail, fetch } = await setup();
      let refreshes = 0;
      const counted = (async (url: string, init: RequestInit) => {
        if (url.endsWith("/refresh")) refreshes += 1;
        return fetch(url, init);
      }) as unknown as typeof fetch;
      const storage = memory();
      const a = createAuthClient({ url: "https://api.example.com/auth", storage, fetch: counted });
      await a.startEmail("bo@example.com");
      await a.verifyEmail("bo@example.com", mail.last()!.code);
      const b = createAuthClient({ url: "https://api.example.com/auth", storage, fetch: counted });
      assert.ok(b.session);
      let chain = Promise.resolve() as Promise<unknown>;
      const locks = { request: <T>(_name: string, f: () => Promise<T>) => (chain = chain.then(f, f)) as Promise<T> };
      Object.defineProperty(nav, "locks", { value: withLocks ? locks : undefined, configurable: true });
      try {
        move(3_600_000);
        const [ta, tb] = await Promise.all([a.accessToken(), b.accessToken()]);
        assert.ok(ta && tb);
        assert.equal(refreshes, withLocks ? 1 : 2);
        move(3_600_000);
        assert.ok(await a.accessToken(), "still signed in after the next expiry");
        assert.ok(await b.accessToken());
      } finally {
        if (had) Object.defineProperty(nav, "locks", had);
        else delete nav.locks;
      }
    });
  }
});

test("another tab's sign-out reaches this one through the storage event", async () => {
  const g = globalThis as unknown as { addEventListener?: unknown };
  const had = g.addEventListener;
  const handlers: ((e: unknown) => void)[] = [];
  g.addEventListener = (type: string, h: (e: unknown) => void) => void (type === "storage" && handlers.push(h));
  try {
    const { mail, fetch } = await setup();
    const storage = memory();
    const a = createAuthClient({ url: "https://api.example.com/auth", storage, fetch });
    const seen: (string | null)[] = [];
    a.onChange((s) => seen.push(s?.user.email ?? null));
    await a.startEmail("cy@example.com");
    await a.verifyEmail("cy@example.com", mail.last()!.code);
    storage.removeItem("direct-auth");
    for (const h of handlers) h({ key: "direct-auth" });
    assert.deepEqual(seen, ["cy@example.com", null]);
  } finally {
    g.addEventListener = had;
  }
});

test("a guest moved from Supabase claims its account once with its old Supabase refresh token", async () => {
  const mail = inbox();
  const sql = await openSqlite(":memory:");
  const server = await createAuthServer({ sql, issuer: "https://api.example.com/auth", keys: await keysText(), app: "X", email: { send: mail }, guests: {} });
  const f = (async (url: string, init: RequestInit) => server.fetch(new Request(url, init))) as unknown as typeof fetch;
  const auth = createAuthClient({ url: "https://api.example.com/auth", storage: memory(), fetch: f });
  const guest = await auth.signInAsGuest();
  await auth.signOut();
  const hash = await sha256b64("supabase-refresh-1");
  await sql.run(`insert into auth_guest_claims (hash, user_id, expires_at) values (?, ?, ?)`, [hash, guest.user.id, Date.now() + 86_400_000]);
  const back = await auth.claimGuest("supabase-refresh-1");
  assert.equal(back.user.id, guest.user.id);
  assert.ok(back.user.isGuest);
  await assert.rejects(auth.claimGuest("supabase-refresh-1"), (e: { reason: string; status: number }) => e.reason === "invalid_token" && e.status === 401);
});

async function sha256b64(s: string) {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)));
  return btoa(String.fromCharCode(...d)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

test("GitHub on the web: the authorize URL with PKCE and a state; the way back signs in only with that state", async () => {
  const { fakeGitHub } = await import("./helpers.ts");
  const gh = fakeGitHub();
  const mail = inbox();
  const server = await createAuthServer({ sql: await openSqlite(":memory:"), issuer: "https://api.example.com/auth", keys: await keysText(), app: "X", email: { send: mail }, github: gh.options });
  const f = (async (url: string, init: RequestInit) => server.fetch(new Request(url, init))) as unknown as typeof fetch;
  const tab = memory();
  const auth = createAuthClient({ url: "https://api.example.com/auth", storage: tab, fetch: f });
  const go = new URL(await auth.startGitHub({ clientId: "gh-client", redirectUri: "https://app.example/cb" }));
  assert.equal(go.origin + go.pathname, "https://github.com/login/oauth/authorize");
  assert.equal(go.searchParams.get("client_id"), "gh-client");
  assert.equal(go.searchParams.get("code_challenge_method"), "S256");
  assert.equal(go.searchParams.get("scope"), "read:user user:email");
  const state = go.searchParams.get("state")!;
  // GitHub sends the browser back with a code made for that challenge.
  const code = gh.grant({ id: 42, login: "octo" }, [{ email: "octo@example.com", primary: true, verified: true }], { challenge: go.searchParams.get("code_challenge")!, redirectUri: "https://app.example/cb" });
  // Someone else's link (another state) is refused, and spends this tab's attempt.
  await assert.rejects(auth.finishGitHub(`https://app.example/cb?code=${code}&state=forged`), (e: { reason: string }) => e.reason === "github_state");
  await auth.startGitHub({ clientId: "gh-client", redirectUri: "https://app.example/cb" });
  // The tab's sessionStorage where there is one (Deno has it), else the storage given.
  const held = (globalThis as { sessionStorage?: { getItem(k: string): string | null } }).sessionStorage;
  const kept = JSON.parse((held ? held.getItem("direct-auth:github") : tab.data.get("direct-auth:github"))!);
  const code2 = gh.grant({ id: 42, login: "octo" }, [{ email: "octo@example.com", primary: true, verified: true }], {
    challenge: btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(kept.verifier))))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""),
    redirectUri: "https://app.example/cb",
  });
  const s = await auth.finishGitHub(`https://app.example/cb?code=${code2}&state=${kept.state}`);
  assert.equal(s.user.email, "octo@example.com");
  assert.equal(held ? held.getItem("direct-auth:github") : tab.data.get("direct-auth:github") ?? null, null);
  assert.ok(state);
  // What the tab kept, spoilt (another script, an old version): no request to answer, the same refusal.
  for (const spoilt of ["{not json", "null", '"text"', "{}"]) {
    if (held) (held as unknown as { setItem(k: string, v: string): void }).setItem("direct-auth:github", spoilt);
    else tab.data.set("direct-auth:github", spoilt);
    await assert.rejects(auth.finishGitHub(`https://app.example/cb?code=x&state=${kept.state}`), (e: { reason: string }) => e.reason === "github_state", spoilt);
  }
});
