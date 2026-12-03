import { test } from "node:test";
import assert from "node:assert/strict";
import { PGlite } from "@electric-sql/pglite";

import { createAuth, type AuthOptions } from "../src/auth.ts";
import { decodeJwt } from "../src/jwt.ts";
import { openSqlite } from "../src/stores/sqlite.ts";
import { pgSql } from "../src/stores/postgres.ts";
import type { Sql } from "../src/db/sql.ts";
import { APPLE_ISSUER } from "../src/providers/apple.ts";
import { fakeProvider, inbox, keysText } from "./helpers.ts";

const ISSUER = "https://auth.example.com";

const hex = async (s: string) =>
  Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s))), (b) => b.toString(16).padStart(2, "0")).join("");

async function setup(sql: Sql, extra: Partial<AuthOptions> = {}) {
  const appleIdp = await fakeProvider(APPLE_ISSUER);
  const googleIdp = await fakeProvider("https://accounts.google.com");
  const mail = inbox();
  const sms = inbox();
  const auth = await createAuth({
    sql,
    issuer: ISSUER,
    keys: await keysText(),
    app: "Example",
    apple: { clientIds: ["com.example.app"], jwks: appleIdp.jwks },
    google: { clientIds: ["web-client"], jwks: googleIdp.jwks },
    email: { send: mail },
    sms: { send: sms, countries: ["+598"], domain: "example.com" },
    ...extra,
  });
  return { auth, appleIdp, googleIdp, mail, sms };
}

const databases: [string, () => Promise<Sql>][] = [
  ["sqlite", () => openSqlite(":memory:")],
  ["postgres", async () => pgSql(new PGlite() as never)],
];

for (const [name, open] of databases) {
  test(`${name}: Sign in with Apple makes a user, and the same Apple account signs in as it again`, async () => {
    const { auth, appleIdp } = await setup(await open());
    const idToken = await appleIdp.token({ aud: "com.example.app", sub: "apple-1", email: "Ana@Example.com", email_verified: "true", nonce: await hex("n1") });
    const first = await auth.signInWithApple({ idToken, nonce: "n1", name: "Ana" });
    assert.ok(first.ok);
    assert.equal(first.created, true);
    assert.equal(first.user.email, "ana@example.com");
    assert.equal(first.user.name, "Ana");
    // The same token again: its nonce was spent.
    assert.deepEqual(await auth.signInWithApple({ idToken, nonce: "n1" }), { ok: false, reason: "apple_nonce_reused" });
    const second = await appleIdp.token({ aud: "com.example.app", sub: "apple-1", nonce: await hex("n2") });
    const again = await auth.signInWithApple({ idToken: second, nonce: "n2" });
    assert.ok(again.ok);
    assert.equal(again.created, false);
    assert.equal(again.user.id, first.user.id);

    const claims = decodeJwt(first.tokens.accessToken)!.claims;
    assert.equal(claims.sub, first.user.id);
    assert.equal(claims.role, "authenticated");
    assert.equal(claims.aud, "authenticated");
    assert.equal(claims.iss, ISSUER);
    const checked = await auth.verifyAccessToken(first.tokens.accessToken);
    assert.ok(checked.ok);
  });

  test(`${name}: a token for another app, or with the wrong nonce, is refused`, async () => {
    const { auth, appleIdp } = await setup(await open());
    const other = await appleIdp.token({ aud: "com.other.app", sub: "apple-1" });
    assert.deepEqual(await auth.signInWithApple({ idToken: other }), { ok: false, reason: "apple_audience" });
    const withNonce = await appleIdp.token({ aud: "com.example.app", sub: "apple-1", nonce: await hex("right") });
    assert.deepEqual(await auth.signInWithApple({ idToken: withNonce, nonce: "wrong" }), { ok: false, reason: "apple_nonce" });
    // Without the raw nonce, or with the hash itself as if it were the raw one: refused.
    assert.deepEqual(await auth.signInWithApple({ idToken: withNonce }), { ok: false, reason: "apple_nonce" });
    assert.deepEqual(await auth.signInWithApple({ idToken: withNonce, nonce: await hex("right") }), { ok: false, reason: "apple_nonce" });
    assert.deepEqual(await auth.signInWithApple({ idToken: "nope" }), { ok: false, reason: "apple_malformed" });
  });

  test(`${name}: Google and an email code with the same checked address are one person`, async () => {
    const { auth, googleIdp, mail } = await setup(await open());
    const idToken = await googleIdp.token({ aud: "web-client", sub: "g-1", email: "bo@example.com", email_verified: true, name: "Bo", picture: "https://x/p.png" });
    const g = await auth.signInWithGoogle({ idToken });
    assert.ok(g.ok);
    assert.equal(g.user.picture, "https://x/p.png");

    assert.deepEqual(await auth.startEmail({ email: " BO@example.com ", locale: "es-UY" }), { ok: true });
    const sent = mail.last()!;
    assert.equal(sent.to, "bo@example.com");
    assert.match(sent.subject, /Tu código de Example/);
    assert.match(sent.text, new RegExp(sent.code));
    const e = await auth.verifyEmail({ email: "bo@example.com", code: sent.code });
    assert.ok(e.ok);
    assert.equal(e.user.id, g.user.id);
    assert.deepEqual((await auth.identities(g.user.id)).map((i) => i.provider).sort(), ["email", "google"]);
  });

  test(`${name}: an address Google didn't check never joins an account`, async () => {
    const { auth, googleIdp, mail } = await setup(await open());
    await auth.startEmail({ email: "cy@example.com" });
    const byCode = await auth.verifyEmail({ email: "cy@example.com", code: mail.last()!.code });
    assert.ok(byCode.ok);
    const idToken = await googleIdp.token({ aud: "web-client", sub: "g-2", email: "cy@example.com", email_verified: false });
    const g = await auth.signInWithGoogle({ idToken });
    assert.ok(g.ok);
    assert.notEqual(g.user.id, byCode.user.id);
    assert.equal(g.user.email, null);
  });

  test(`${name}: codes: a wrong one counts, five wrong ends it, a used one doesn't work twice, a new one voids the old`, async () => {
    const { auth, mail } = await setup(await open());
    let now = Date.UTC(2026, 11, 3, 12);
    await auth.startEmail({ email: "di@example.com" }, { now });
    const code = mail.last()!.code;
    const wrong = code === "000000" ? "111111" : "000000";
    assert.deepEqual(await auth.verifyEmail({ email: "di@example.com", code: wrong }, { now }), { ok: false, reason: "invalid_code" });
    const ok = await auth.verifyEmail({ email: "di@example.com", code }, { now });
    assert.ok(ok.ok);
    assert.deepEqual(await auth.verifyEmail({ email: "di@example.com", code }, { now }), { ok: false, reason: "invalid_code" });

    now += 60_000;
    await auth.startEmail({ email: "di@example.com" }, { now });
    const second = mail.last()!.code;
    for (let i = 0; i < 4; i += 1) await auth.verifyEmail({ email: "di@example.com", code: second === "000000" ? "111111" : "000000" }, { now });
    assert.deepEqual(await auth.verifyEmail({ email: "di@example.com", code: second === "000000" ? "111111" : "000000" }, { now }), { ok: false, reason: "too_many_attempts" });
    assert.deepEqual(await auth.verifyEmail({ email: "di@example.com", code: second }, { now }), { ok: false, reason: "too_many_attempts" });

    now += 60_000;
    await auth.startEmail({ email: "di@example.com" }, { now });
    const third = mail.last()!.code;
    now += 60_000;
    await auth.startEmail({ email: "di@example.com" }, { now });
    const fourth = mail.last()!.code;
    if (third !== fourth) assert.deepEqual(await auth.verifyEmail({ email: "di@example.com", code: third }, { now }), { ok: false, reason: "invalid_code" });
    assert.ok((await auth.verifyEmail({ email: "di@example.com", code: fourth }, { now })).ok);

    now += 11 * 60_000;
    await auth.startEmail({ email: "di@example.com" }, { now });
    const late = mail.last()!.code;
    assert.deepEqual(await auth.verifyEmail({ email: "di@example.com", code: late }, { now: now + 11 * 60_000 }), { ok: false, reason: "expired" });
  });

  test(`${name}: codes: too soon after the last one, and five an hour to one address`, async () => {
    const { auth, mail } = await setup(await open());
    let now = Date.UTC(2026, 11, 3, 12);
    assert.deepEqual(await auth.startEmail({ email: "ed@example.com" }, { now }), { ok: true });
    assert.deepEqual(await auth.startEmail({ email: "ed@example.com" }, { now: now + 5_000 }), { ok: false, reason: "too_soon" });
    for (let i = 0; i < 4; i += 1) {
      now += 31_000;
      assert.deepEqual(await auth.startEmail({ email: "ed@example.com" }, { now }), { ok: true });
    }
    now += 31_000;
    assert.deepEqual(await auth.startEmail({ email: "ed@example.com" }, { now }), { ok: false, reason: "rate_limited" });
    assert.equal(mail.sent.length, 5);
  });

  test(`${name}: many guesses at once still get five tries in all`, async () => {
    const { auth, mail } = await setup(await open());
    await auth.startEmail({ email: "hu@example.com" });
    const code = mail.last()!.code;
    const wrong = code === "000000" ? "111111" : "000000";
    const results = await Promise.all(Array.from({ length: 40 }, () => auth.verifyEmail({ email: "hu@example.com", code: wrong })));
    assert.equal(results.filter((r) => !r.ok).length, 40);
    assert.deepEqual(await auth.verifyEmail({ email: "hu@example.com", code }), { ok: false, reason: "too_many_attempts" });
  });

  test(`${name}: requests racing with one refresh token within seconds all get the same new one; later it ends the session`, async () => {
    const { auth, mail } = await setup(await open());
    const now = Date.UTC(2026, 11, 3, 12);
    await auth.startEmail({ email: "iv@example.com" }, { now });
    const s = await auth.verifyEmail({ email: "iv@example.com", code: mail.last()!.code }, { now });
    assert.ok(s.ok);
    const racing = await Promise.all([1000, 1000, 2000, 3000].map((t) => auth.refresh(s.tokens.refreshToken, { now: now + t })));
    const next = racing.map((r) => (r.ok ? r.tokens.refreshToken : r.reason));
    assert.equal(new Set(next).size, 1, "one successor for all of them");
    assert.notEqual(next[0], s.tokens.refreshToken);
    // That one successor works, once the race is over.
    const on = await auth.refresh(next[0]!, { now: now + 60_000 });
    assert.ok(on.ok);
    // The first token, past the grace: a copy. The session ends.
    assert.deepEqual(await auth.refresh(s.tokens.refreshToken, { now: now + 61_000 }), { ok: false, reason: "token_reused" });
    assert.equal((await auth.refresh(on.tokens.refreshToken, { now: now + 62_000 })).ok, false);
  });

  test(`${name}: a phone's retried refresh (each try waits 4 s: the second on its way within 8) gets the same successor; past 10 s it ends the session`, async () => {
    const { auth, mail } = await setup(await open());
    const now = Date.UTC(2026, 11, 3, 12);
    await auth.startEmail({ email: "rt@example.com" }, { now });
    const s = await auth.verifyEmail({ email: "rt@example.com", code: mail.last()!.code }, { now });
    assert.ok(s.ok);
    const first = await auth.refresh(s.tokens.refreshToken, { now: now + 1000 });
    const retry = await auth.refresh(s.tokens.refreshToken, { now: now + 1000 + 8000 + 1500 });
    assert.ok(first.ok && retry.ok && retry.tokens.refreshToken === first.tokens.refreshToken, "inside the 10 s, with 1.5 s for the way there");
    await auth.startEmail({ email: "rt2@example.com" }, { now });
    const s2 = await auth.verifyEmail({ email: "rt2@example.com", code: mail.last()!.code }, { now });
    assert.ok(s2.ok);
    assert.ok((await auth.refresh(s2.tokens.refreshToken, { now: now + 1000 })).ok);
    // The old 10 s timeout: the retry lands past the grace.
    assert.deepEqual(await auth.refresh(s2.tokens.refreshToken, { now: now + 1000 + 10_050 }), { ok: false, reason: "token_reused" });
  });

  test(`${name}: SMS only to the calling codes allowed, with the autofill line`, async () => {
    const { auth, sms } = await setup(await open());
    assert.deepEqual(await auth.startSms({ phone: "+1 415 555 0100" }), { ok: false, reason: "country_not_allowed" });
    assert.deepEqual(await auth.startSms({ phone: "12" }), { ok: false, reason: "invalid_phone" });
    assert.deepEqual(await auth.startSms({ phone: "00598 99 123 456", locale: "es" }), { ok: true });
    const sent = sms.last()!;
    assert.equal(sent.to, "+59899123456");
    assert.equal(sent.text, `${sent.code} es tu código de Example.\n\n@example.com #${sent.code}`);
    const r = await auth.verifySms({ phone: "+598 99 123 456", code: sent.code });
    assert.ok(r.ok);
    assert.equal(r.user.phone, "+59899123456");
  });

  test(`${name}: refresh tokens rotate, and an old one used again ends the session`, async () => {
    const { auth, mail } = await setup(await open());
    let now = Date.UTC(2026, 11, 3, 12);
    await auth.startEmail({ email: "fi@example.com" }, { now });
    const s = await auth.verifyEmail({ email: "fi@example.com", code: mail.last()!.code }, { now });
    assert.ok(s.ok);
    now += 3_600_000;
    const r1 = await auth.refresh(s.tokens.refreshToken, { now });
    assert.ok(r1.ok);
    assert.notEqual(r1.tokens.refreshToken, s.tokens.refreshToken);
    // A racing request a few seconds later with the same old token still works.
    const race = await auth.refresh(s.tokens.refreshToken, { now: now + 3_000 });
    assert.ok(race.ok);
    // Later, the old token again: a theft. The session ends, the new tokens too.
    now += 60_000;
    assert.deepEqual(await auth.refresh(s.tokens.refreshToken, { now }), { ok: false, reason: "token_reused" });
    assert.deepEqual(await auth.refresh(r1.tokens.refreshToken, { now }), { ok: false, reason: "invalid_token" });
    assert.deepEqual(await auth.sessions(s.user.id, { now }), []);
  });

  test(`${name}: sign out, sessions unused for 60 days, and deleting a user`, async () => {
    let deleted = "";
    const { auth, mail } = await setup(await open(), { onDelete: (u) => void (deleted = u.id) });
    const now = Date.UTC(2026, 11, 3, 12);
    await auth.startEmail({ email: "gu@example.com" }, { now });
    const s = await auth.verifyEmail({ email: "gu@example.com", code: mail.last()!.code }, { now });
    assert.ok(s.ok);
    assert.deepEqual(await auth.refresh(s.tokens.refreshToken, { now: now + 61 * 86_400_000 }), { ok: false, reason: "session_ended" });

    await auth.startEmail({ email: "gu@example.com" }, { now: now + 60_000 });
    const t = await auth.verifyEmail({ email: "gu@example.com", code: mail.last()!.code }, { now: now + 60_000 });
    assert.ok(t.ok);
    await auth.signOut(t.tokens.sessionId);
    assert.deepEqual(await auth.refresh(t.tokens.refreshToken), { ok: false, reason: "invalid_token" });

    assert.deepEqual(await auth.deleteUser(s.user.id), { ok: true, appleRevoked: null });
    assert.equal(deleted, s.user.id);
    assert.equal(await auth.getUser(s.user.id), null);
    assert.deepEqual(await auth.identities(s.user.id), []);
  });
}

test("discovery and the JWKS publish the key that signs, and nothing private", async () => {
  const { auth } = await setup(await openSqlite(":memory:"));
  const d = auth.discovery();
  assert.equal(d.issuer, ISSUER);
  assert.equal(d.jwks_uri, `${ISSUER}/.well-known/jwks.json`);
  const { keys } = auth.jwks();
  assert.equal(keys.length, 1);
  assert.equal(keys[0]!.kid, auth.keys.signer.kid);
  assert.equal("d" in keys[0]!, false);
});

test("SMS can't be configured to go anywhere", async () => {
  await assert.rejects(setup(await openSqlite(":memory:"), { sms: { send: inbox(), countries: [] } }), /countries/);
});

test("a token signed by someone else's key is refused", async () => {
  const { auth, appleIdp } = await setup(await openSqlite(":memory:"));
  const stranger = await fakeProvider(APPLE_ISSUER);
  const forged = await stranger.token({ aud: "com.example.app", sub: "apple-9" });
  assert.deepEqual(await auth.signInWithApple({ idToken: forged }), { ok: false, reason: "apple_signature" });
  const expired = await appleIdp.token({ aud: "com.example.app", sub: "apple-9", exp: Math.floor(Date.now() / 1000) - 3600 });
  assert.deepEqual(await auth.signInWithApple({ idToken: expired }), { ok: false, reason: "apple_expired" });
});
