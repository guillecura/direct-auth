import { test } from "node:test";
import assert from "node:assert/strict";
import process from "node:process";
import { PGlite } from "@electric-sql/pglite";

import { createAuth, type AuthOptions } from "../src/auth.ts";
import { decodeJwt } from "../src/jwt.ts";
import { openSqlite } from "../src/stores/sqlite.ts";
import { pgSql } from "../src/stores/postgres.ts";
import { withTables, type Sql } from "../src/db/sql.ts";
import { APPLE_ISSUER } from "../src/providers/apple.ts";
import { bcryptHash, hashPassword, verifyPassword } from "../src/passwords.ts";
import { sameUser } from "../src/passkeys.ts";
import { fakeProvider, inbox, keysText } from "./helpers.ts";
import { authenticator } from "./webauthn.ts";
import { b64url, utf8 } from "../src/base64.ts";

const ISSUER = "https://auth.example.com";
const hex = async (s: string) =>
  Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s))), (b) => b.toString(16).padStart(2, "0")).join("");

/**
 * The work `run` does, as this process's CPU time (all its threads), the least of `n` runs: not the wall clock, which
 * other processes on a busy machine stretch, and not a collection or a pause, which the least of several leaves out.
 */
async function work(run: () => Promise<unknown>, n = 3): Promise<number> {
  let least = Infinity;
  for (let i = 0; i < n; i += 1) {
    const start = process.cpuUsage();
    await run();
    const used = process.cpuUsage(start);
    least = Math.min(least, (used.user + used.system) / 1000);
  }
  return least;
}

async function setup(sql: Sql, extra: Partial<AuthOptions> = {}) {
  const appleIdp = await fakeProvider(APPLE_ISSUER);
  const googleIdp = await fakeProvider("https://accounts.google.com");
  const mail = inbox();
  const deleted: string[] = [];
  const auth = await createAuth({
    sql,
    issuer: ISSUER,
    keys: await keysText(),
    app: "Example",
    apple: { clientIds: ["com.example.app"], jwks: appleIdp.jwks },
    google: { clientIds: ["web-client"], jwks: googleIdp.jwks },
    email: { send: mail },
    guests: { days: 30 },
    // Fewer iterations keep the tests quick; the format and the checks are the same.
    passwords: { iterations: 1000 },
    onDelete: (u) => void deleted.push(u.id),
    ...extra,
    limits: { resendAfter: 0, perTarget: { max: 100, window: 3_600_000 }, ...extra.limits },
  });
  const code = async (email: string) => {
    assert.ok((await auth.startEmail({ email })).ok);
    return /\d{6}/.exec(mail.last()!.text)![0];
  };
  return { auth, appleIdp, googleIdp, mail, code, deleted };
}

const databases: [string, () => Promise<Sql>][] = [
  ["sqlite", () => openSqlite(":memory:")],
  ["postgres", async () => pgSql(new PGlite() as never)],
];

test("bcrypt hashes (Supabase's) check, and PBKDF2 ones carry their iteration count", async () => {
  const b = bcryptHash("correct horse", 4);
  assert.match(b, /^\$2b\$04\$[./A-Za-z0-9]{53}$/);
  assert.deepEqual(await verifyPassword("correct horse", b), { ok: true, rehash: true });
  assert.deepEqual(await verifyPassword("correct horsf", b), { ok: false, rehash: false });
  // A known vector from OpenBSD's bcrypt tests.
  assert.equal((await verifyPassword("U*U", "$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW")).ok, true);
  const p = await hashPassword("pässwörd", 2000);
  assert.match(p, /^\$pbkdf2-sha256\$i=2000\$/);
  assert.deepEqual(await verifyPassword("pässwörd", p, 2000), { ok: true, rehash: false });
  assert.deepEqual(await verifyPassword("pässwörd", p, 5000), { ok: true, rehash: true });
  assert.deepEqual(await verifyPassword("pässwörd", p, 1000), { ok: true, rehash: true }, "more than today's count: remade too");
  assert.equal((await verifyPassword("x", "garbage")).ok, false);
});

for (const [name, open] of databases) {
  test(`${name}: a guest gets an account and a token that says so, then links an email and keeps its id`, async () => {
    const { auth, code } = await setup(await open());
    const g = await auth.signInAsGuest({ name: "Ana" }, { ip: "203.0.113.1" });
    assert.ok(g.ok);
    assert.equal(g.user.isGuest, true);
    assert.equal(g.user.name, "Ana");
    assert.equal(decodeJwt(g.tokens.accessToken)!.claims.is_anonymous, true);

    const linked = await auth.linkEmail(g.user.id, g.tokens.sessionId, { email: "ana@example.com", code: await code("ana@example.com") });
    assert.ok(linked.ok);
    assert.equal(linked.user.id, g.user.id);
    assert.equal(linked.user.isGuest, false);
    assert.equal(linked.user.email, "ana@example.com");
    const claims = decodeJwt(linked.accessToken)!.claims;
    assert.equal(claims.is_anonymous, false);
    assert.equal(claims.email, "ana@example.com");
    assert.equal(claims.sid, g.tokens.sessionId);

    // The address now signs in to the same account.
    const back = await auth.verifyEmail({ email: "ana@example.com", code: await code("ana@example.com") });
    assert.ok(back.ok);
    assert.equal(back.user.id, g.user.id);
  });

  test(`${name}: linking an identity someone else has answers identity_in_use, and changes nothing`, async () => {
    const { auth, appleIdp, code } = await setup(await open());
    const owner = await auth.verifyEmail({ email: "bo@example.com", code: await code("bo@example.com") });
    assert.ok(owner.ok);
    const g = await auth.signInAsGuest();
    assert.ok(g.ok);
    const r = await auth.linkEmail(g.user.id, g.tokens.sessionId, { email: "bo@example.com", code: await code("bo@example.com") });
    assert.deepEqual(r, { ok: false, reason: "identity_in_use" });
    assert.equal((await auth.getUser(g.user.id))!.isGuest, true);

    const appleToken = async (n: string) => appleIdp.token({ aud: "com.example.app", sub: "apple-9", nonce: await hex(n) });
    const viaApple = await auth.signInWithApple({ idToken: await appleToken("a1"), nonce: "a1" });
    assert.ok(viaApple.ok);
    assert.deepEqual(await auth.linkApple(owner.user.id, owner.tokens.sessionId, { idToken: await appleToken("a2"), nonce: "a2" }), { ok: false, reason: "identity_in_use" });
    // Linking one that is already this user's own is fine.
    const own = await auth.linkApple(viaApple.user.id, viaApple.tokens.sessionId, { idToken: await appleToken("a3"), nonce: "a3" });
    assert.ok(own.ok);
  });

  test(`${name}: Google linked to an account, then unlinked, but never its last way in`, async () => {
    const { auth, googleIdp, code } = await setup(await open());
    const a = await auth.verifyEmail({ email: "cy@example.com", code: await code("cy@example.com") });
    assert.ok(a.ok);
    // Linking needs the nonce the token was asked with: a token from elsewhere, nonce or not, adds nothing.
    const bare = await googleIdp.token({ aud: "web-client", sub: "g-1", email: "cy@gmail.com", email_verified: true });
    assert.deepEqual(await auth.linkGoogle(a.user.id, a.tokens.sessionId, { idToken: bare }), { ok: false, reason: "nonce_needed" });
    assert.equal((await auth.linkGoogle(a.user.id, a.tokens.sessionId, { idToken: bare, nonce: "n-1" })).ok, false);
    assert.deepEqual(
      await auth.linkApple(a.user.id, a.tokens.sessionId, { idToken: "whatever" }),
      { ok: false, reason: "nonce_needed" },
    );
    const idToken = await googleIdp.token({ aud: "web-client", sub: "g-1", email: "cy@gmail.com", email_verified: true, nonce: "n-1" });
    const linked = await auth.linkGoogle(a.user.id, a.tokens.sessionId, { idToken, nonce: "n-1" });
    assert.ok(linked.ok);
    const ids = await auth.identities(a.user.id);
    assert.deepEqual(ids.map((i) => i.provider).sort(), ["email", "google"]);
    const email = ids.find((i) => i.provider === "email")!;
    const google = ids.find((i) => i.provider === "google")!;
    assert.ok((await auth.unlink(a.user.id, a.tokens.sessionId, email.id)).ok);
    // The address the account went by goes with it.
    assert.equal((await auth.getUser(a.user.id))!.email, null);
    assert.deepEqual(await auth.unlink(a.user.id, a.tokens.sessionId, google.id), { ok: false, reason: "last_way_in" });
    assert.deepEqual(await auth.unlink(a.user.id, a.tokens.sessionId, "nope"), { ok: false, reason: "not_found" });
  });

  test(`${name}: changing the address moves the email sign-in and the password with it`, async () => {
    const { auth, code } = await setup(await open());
    const up = await auth.setPasswordWithCode({ email: "di@example.com", code: await code("di@example.com"), password: "first password" });
    assert.ok(up.ok);
    assert.equal(up.created, true);
    assert.equal(up.user.hasPassword, true);
    const changed = await auth.changeEmail(up.user.id, up.tokens.sessionId, { email: "di@new.example", code: await code("di@new.example") });
    assert.ok(changed.ok);
    assert.equal(changed.user.email, "di@new.example");
    assert.deepEqual((await auth.identities(up.user.id)).map((i) => i.subject), ["di@new.example"]);
    assert.deepEqual(await auth.signInWithPassword({ email: "di@example.com", password: "first password" }), { ok: false, reason: "invalid_credentials" });
    const again = await auth.signInWithPassword({ email: "di@new.example", password: "first password" });
    assert.ok(again.ok);
    assert.equal(again.user.id, up.user.id);
    // The old address now makes a new account.
    const old = await auth.verifyEmail({ email: "di@example.com", code: await code("di@example.com") });
    assert.ok(old.ok);
    assert.notEqual(old.user.id, up.user.id);
    // And can't be taken back while it is someone's.
    assert.deepEqual(await auth.changeEmail(up.user.id, up.tokens.sessionId, { email: "di@example.com", code: await code("di@example.com") }), { ok: false, reason: "identity_in_use" });
  });

  test(`${name}: passwords: sign-up by code, wrong ones look the same as missing accounts, a reset signs others out`, async () => {
    const { auth, code } = await setup(await open());
    assert.deepEqual(await auth.setPasswordWithCode({ email: "ed@example.com", code: "000000", password: "short" }), { ok: false, reason: "password_too_short" });
    // Without the right code, no password is set.
    assert.deepEqual(await auth.setPasswordWithCode({ email: "ed@example.com", code: "000000", password: "long enough" }), { ok: false, reason: "invalid_code" });
    const up = await auth.setPasswordWithCode({ email: "ed@example.com", code: await code("ed@example.com"), password: "long enough" });
    assert.ok(up.ok);
    assert.deepEqual(await auth.signInWithPassword({ email: "ed@example.com", password: "wrong one" }), { ok: false, reason: "invalid_credentials" });
    assert.deepEqual(await auth.signInWithPassword({ email: "nobody@example.com", password: "long enough" }), { ok: false, reason: "invalid_credentials" });
    const inAgain = await auth.signInWithPassword({ email: "ED@example.com", password: "long enough" });
    assert.ok(inAgain.ok);

    const reset = await auth.setPasswordWithCode({ email: "ed@example.com", code: await code("ed@example.com"), password: "a new one!" });
    assert.ok(reset.ok);
    assert.equal(reset.created, false);
    assert.equal((await auth.refresh(inAgain.tokens.refreshToken)).ok, false);
    assert.deepEqual(await auth.signInWithPassword({ email: "ed@example.com", password: "long enough" }), { ok: false, reason: "invalid_credentials" });

    // Setting it signed in keeps this session and ends the others.
    const other = await auth.signInWithPassword({ email: "ed@example.com", password: "a new one!" });
    assert.ok(other.ok);
    const set = await auth.setPassword(reset.user.id, reset.tokens.sessionId, "third password");
    assert.ok(set.ok);
    assert.equal((await auth.refresh(reset.tokens.refreshToken)).ok, true);
    assert.equal((await auth.refresh(other.tokens.refreshToken)).ok, false);
  });

  test(`${name}: a moved bcrypt hash signs in and is replaced with PBKDF2`, async () => {
    const sql = await open();
    const { auth, code } = await setup(sql);
    const up = await auth.verifyEmail({ email: "fa@example.com", code: await code("fa@example.com") });
    assert.ok(up.ok);
    const t = withTables(sql, "auth_");
    await t.run(`update {users} set password_hash = ? where id = ?`, [bcryptHash("from supabase", 4), up.user.id]);
    assert.equal((await auth.getUser(up.user.id))?.hasPassword, true, "a password: it signs in");
    assert.equal((await auth.unlink(up.user.id, up.tokens.sessionId as string, (await auth.identities(up.user.id))[0]!.id)).ok, false, "not counted as a way in until it has worked");
    const r = await auth.signInWithPassword({ email: "fa@example.com", password: "from supabase" });
    assert.ok(r.ok);
    assert.equal(r.user.hasPassword, true);
    const [row] = await t.all<{ password_hash: string }>(`select password_hash from {users} where id = ?`, [up.user.id]);
    assert.match(row!.password_hash, /^\$pbkdf2-sha256\$i=1000\$/);
    assert.ok((await auth.signInWithPassword({ email: "fa@example.com", password: "from supabase" })).ok);
  });

  test(`${name}: with bcrypt hashes moved in, a missing address takes as long as a wrong password`, async () => {
    const sql = await open();
    const { auth, code } = await setup(sql);
    const up = await auth.verifyEmail({ email: "tm@example.com", code: await code("tm@example.com") });
    assert.ok(up.ok);
    await withTables(sql, "auth_").run(`update {users} set password_hash = ? where id = ?`, [bcryptHash("from supabase", 8), up.user.id]);
    const time = (email: string) =>
      work(async () => assert.deepEqual(await auth.signInWithPassword({ email, password: "a wrong guess" }), { ok: false, reason: "invalid_credentials" }), 5);
    const wrong = await time("tm@example.com");
    const missing = await time("nobody@example.com");
    assert.ok(missing > wrong * 0.4 && missing < wrong * 2.5, `missing ${missing.toFixed(1)} ms of work, wrong ${wrong.toFixed(1)}`);
    assert.ok((await auth.signInWithPassword({ email: "tm@example.com", password: "from supabase" })).ok);
  });

  test(`${name}: removals at the same moment can't take away every way in`, async () => {
    const { auth, googleIdp, code } = await setup(await open(), { passkeys: { rpId: "example.com", rpName: "Example" } });
    // Two identities, unlinked at once: one goes, the other is the last way in.
    const s = await auth.verifyEmail({ email: "ra@example.com", code: await code("ra@example.com") });
    assert.ok(s.ok);
    const idToken = await googleIdp.token({ aud: "web-client", sub: "g-race", email: "ra@gmail.com", email_verified: true, nonce: "n" });
    assert.ok((await auth.linkGoogle(s.user.id, s.tokens.sessionId, { idToken, nonce: "n" })).ok);
    const ids = await auth.identities(s.user.id);
    const both = await Promise.all(ids.map((i) => auth.unlink(s.user.id, s.tokens.sessionId, i.id)));
    assert.equal(both.filter((r) => r.ok).length, 1, JSON.stringify(both));
    assert.equal((await auth.identities(s.user.id)).length, 1);

    // A password and the address it needs, removed at once: one of them stays.
    const p = await auth.setPasswordWithCode({ email: "rb@example.com", code: await code("rb@example.com"), password: "long enough" });
    assert.ok(p.ok);
    const email = (await auth.identities(p.user.id))[0]!;
    const [a, b] = await Promise.all([auth.removePassword(p.user.id, p.tokens.sessionId), auth.unlink(p.user.id, p.tokens.sessionId, email.id)]);
    assert.ok(a.ok !== b.ok, JSON.stringify([a, b]));
    const ways = (await auth.identities(p.user.id)).length + ((await auth.getUser(p.user.id))!.hasPassword ? 1 : 0);
    assert.equal(ways, 1);
  });

  test(`${name}: a password reset from a second address signs in from that address too`, async () => {
    const { auth, code } = await setup(await open());
    const s = await auth.verifyEmail({ email: "main@example.com", code: await code("main@example.com") });
    assert.ok(s.ok);
    assert.ok((await auth.linkEmail(s.user.id, s.tokens.sessionId, { email: "second@example.com", code: await code("second@example.com") })).ok);
    const r = await auth.setPasswordWithCode({ email: "second@example.com", code: await code("second@example.com"), password: "long enough pw" });
    assert.ok(r.ok && r.user.id === s.user.id);
    assert.ok((await auth.signInWithPassword({ email: "second@example.com", password: "long enough pw" })).ok);
    assert.ok((await auth.signInWithPassword({ email: "main@example.com", password: "long enough pw" })).ok);
  });

  test(`${name}: limits: tries on one address from one IP, a looser one per address, setting passwords, guests without an IP, refreshes per IP`, async () => {
    const { auth, code } = await setup(await open(), {
      limits: {
        passwordPerIpAccount: { max: 3, window: 3_600_000 },
        passwordPerAccount: { max: 6, window: 86_400_000 },
        passwordSetPerUser: { max: 2, window: 3_600_000 },
        guestWithoutIp: { max: 2, window: 3_600_000 },
        refreshPerIp: { max: 3, window: 3_600_000 },
      },
    });
    const up = await auth.setPasswordWithCode({ email: "li@example.com", code: await code("li@example.com"), password: "long enough" });
    assert.ok(up.ok);
    for (let i = 0; i < 3; i += 1) await auth.signInWithPassword({ email: "li@example.com", password: "nope nope" }, { ip: "198.51.100.1" });
    assert.deepEqual(await auth.signInWithPassword({ email: "li@example.com", password: "long enough" }, { ip: "198.51.100.1" }), { ok: false, reason: "rate_limited" });
    // Someone else's tries from their IP don't lock the owner out on theirs.
    assert.ok((await auth.signInWithPassword({ email: "li@example.com", password: "long enough" }, { ip: "203.0.113.9" })).ok);
    for (let i = 0; i < 3; i += 1) await auth.signInWithPassword({ email: "li@example.com", password: "nope nope" }, { ip: `192.0.2.${i}` });
    assert.deepEqual(await auth.signInWithPassword({ email: "li@example.com", password: "long enough" }, { ip: "203.0.113.10" }), { ok: false, reason: "rate_limited" }, "past the per-address day");

    assert.ok((await auth.setPassword(up.user.id, up.tokens.sessionId, "another one")).ok);
    assert.ok((await auth.setPassword(up.user.id, up.tokens.sessionId, "and another")).ok);
    assert.deepEqual(await auth.setPassword(up.user.id, up.tokens.sessionId, "one more time"), { ok: false, reason: "rate_limited" });

    assert.ok((await auth.signInAsGuest()).ok);
    assert.ok((await auth.signInAsGuest()).ok);
    assert.deepEqual(await auth.signInAsGuest(), { ok: false, reason: "rate_limited" });

    let token = up.tokens.refreshToken;
    for (let i = 0; i < 3; i += 1) {
      const r = await auth.refresh(token, { ip: "198.51.100.77" });
      assert.ok(r.ok);
      token = r.tokens.refreshToken;
    }
    assert.deepEqual(await auth.refresh(token, { ip: "198.51.100.77" }), { ok: false, reason: "rate_limited" });
    assert.ok((await auth.refresh(token, { ip: "198.51.100.78" })).ok);
  });

  test(`${name}: an address with no account takes bcrypt's time or PBKDF2's, as often as stored hashes do, the same each time`, async () => {
    const sql = await open();
    const { auth, code } = await setup(sql);
    const t = withTables(sql, "auth_");
    // bcrypt at cost 10 (Supabase's) against PBKDF2 at 1,000: tens of milliseconds of work against about one.
    for (const [email, hash] of [["bc@example.com", bcryptHash("x", 10)], ["pb@example.com", await hashPassword("x", 1000)]] as const) {
      const u = await auth.verifyEmail({ email, code: await code(email) });
      assert.ok(u.ok);
      await t.run(`update {users} set password_hash = ? where id = ?`, [hash, u.user.id]);
    }
    const time = (email: string) => work(() => auth.signInWithPassword({ email, password: "a wrong guess" }));
    // bcrypt at cost 10 against PBKDF2 at 1,000: what each costs here, measured, and the line between them halfway
    // on a log scale. They must be far apart for the rest to mean anything.
    const bcrypt = await time("bc@example.com");
    const pbkdf2 = await time("pb@example.com");
    assert.ok(bcrypt > 4 * pbkdf2, `bcrypt ${bcrypt.toFixed(1)} ms of work, PBKDF2 ${pbkdf2.toFixed(1)}`);
    const line = Math.sqrt(bcrypt * pbkdf2);
    const kinds: boolean[] = [];
    for (let i = 0; i < 16; i += 1) {
      const email = `nobody${i}@example.com`;
      const a = await time(email);
      const b = await time(email);
      assert.equal(a > line, b > line, `${email}: the same kind of work each time (${a.toFixed(1)}, ${b.toFixed(1)}; bcrypt ${bcrypt.toFixed(1)}, PBKDF2 ${pbkdf2.toFixed(1)})`);
      kinds.push(a > line);
    }
    assert.ok(kinds.some((k) => k) && kinds.some((k) => !k), `half bcrypt, half PBKDF2: ${kinds.filter(Boolean).length} of 16`);
  });

  test(`${name}: a PBKDF2 hash with fewer iterations takes as long as today's, and is remade with today's count`, async () => {
    const sql = await open();
    const { auth, code } = await setup(sql, { passwords: { iterations: 40_000 } });
    const t = withTables(sql, "auth_");
    const u = await auth.verifyEmail({ email: "lo@example.com", code: await code("lo@example.com") });
    assert.ok(u.ok);
    await t.run(`update {users} set password_hash = ? where id = ?`, [await hashPassword("right one", 1000), u.user.id]);
    const time = (email: string) => work(() => auth.signInWithPassword({ email, password: "a wrong guess" }), 5);
    const old = await time("lo@example.com");
    const missing = await time("nobody@example.com");
    assert.ok(old > missing * 0.4 && old < missing * 2.5, `old hash ${old.toFixed(1)} ms of work, missing ${missing.toFixed(1)}`);
    assert.ok((await auth.signInWithPassword({ email: "lo@example.com", password: "right one" })).ok);
    const [row] = await t.all<{ password_hash: string }>(`select password_hash from {users} where id = ?`, [u.user.id]);
    assert.match(row!.password_hash, /^\$pbkdf2-sha256\$i=40000\$/);
  });

  test(`${name}: password tries are limited per address and per IP`, async () => {
    const { auth, code } = await setup(await open(), { limits: { passwordPerAccount: { max: 3, window: 3_600_000 }, passwordPerIp: { max: 5, window: 3_600_000 } } });
    assert.ok((await auth.setPasswordWithCode({ email: "gi@example.com", code: await code("gi@example.com"), password: "long enough" })).ok);
    for (let i = 0; i < 3; i += 1) assert.equal((await auth.signInWithPassword({ email: "gi@example.com", password: "nope nope" })).ok, false);
    assert.deepEqual(await auth.signInWithPassword({ email: "gi@example.com", password: "long enough" }), { ok: false, reason: "rate_limited" });
    for (let i = 0; i < 5; i += 1) await auth.signInWithPassword({ email: `x${i}@example.com`, password: "nope nope" }, { ip: "198.51.100.7" });
    assert.deepEqual(await auth.signInWithPassword({ email: "y@example.com", password: "nope nope" }, { ip: "198.51.100.7" }), { ok: false, reason: "rate_limited" });
  });

  test(`${name}: guests are limited per IP, and pruned when nobody used them`, async () => {
    const { auth, deleted } = await setup(await open(), { limits: { guestPerIp: { max: 2, window: 3_600_000 } } });
    const t0 = Date.now() - 40 * 86_400_000;
    const old = await auth.signInAsGuest({}, { ip: "192.0.2.1", now: t0 });
    assert.ok(old.ok);
    assert.ok((await auth.signInAsGuest({}, { ip: "192.0.2.1" })).ok);
    assert.ok((await auth.signInAsGuest({}, { ip: "192.0.2.1" })).ok);
    assert.deepEqual(await auth.signInAsGuest({}, { ip: "192.0.2.1" }), { ok: false, reason: "rate_limited" });
    await auth.prune();
    assert.deepEqual(deleted, [old.user.id]);
    assert.equal(await auth.getUser(old.user.id), null);
  });

  test(`${name}: a guest moved from Supabase whose claim still waits isn't pruned; once the claim expires, it is`, async () => {
    const sql = await open();
    const { auth, deleted } = await setup(sql);
    const t0 = Date.now() - 40 * 86_400_000;
    const moved = await auth.signInAsGuest({}, { now: t0 });
    assert.ok(moved.ok);
    await withTables(sql, "auth_").run(`insert into {guest_claims} (hash, user_id, expires_at) values ('h', ?, ?)`, [moved.user.id, Date.now() + 140 * 86_400_000]);
    await auth.prune();
    assert.deepEqual(deleted, []);
    await auth.prune({ now: Date.now() + 141 * 86_400_000 });
    assert.deepEqual(deleted, [moved.user.id]);
  });
}

test("a passkey moved from Supabase Auth (its COSE key) signs in, and is kept as a JWK from then on", async () => {
  const sql = await openSqlite(":memory:");
  const { auth, code } = await setup(sql, { passkeys: { rpId: "example.com", rpName: "Example" } });
  const up = await auth.verifyEmail({ email: "pk@example.com", code: await code("pk@example.com") });
  assert.ok(up.ok);
  const device = await authenticator("example.com", "https://example.com");
  device.owner(b64url(utf8(up.user.id)));
  const t = withTables(sql, "auth_");
  await t.run(`insert into {passkeys} (id, user_id, public_key, alg, sign_count, created_at) values (?, ?, ?, 0, 0, ?)`, [
    device.credentialId,
    up.user.id,
    `cose:${b64url(device.cose())}`,
    Date.now(),
  ]);
  const start = await auth.passkeys.signInOptions();
  assert.ok(start.ok);
  const r = await auth.passkeys.signIn({ challengeId: start.challengeId, credential: await device.assert(start.options) });
  assert.ok(r.ok);
  assert.equal(r.user.id, up.user.id);
  const [row] = await t.all<{ public_key: string; alg: number }>(`select public_key, alg from {passkeys} where id = ?`, [device.credentialId]);
  assert.equal(row!.alg, -7);
  assert.equal(JSON.parse(row!.public_key).kty, "EC");
});

test("a passkey's user handle: the id as text (here and in Supabase Auth), its 16 bytes, or the text another way", () => {
  const id = "8b3e1c2a-0f4d-4e5a-9b6c-7d8e9fa0a477";
  const bytes = new Uint8Array(id.replace(/-/g, "").match(/../g)!.map((h) => parseInt(h, 16)));
  assert.ok(sameUser(utf8(id), id));
  assert.ok(sameUser(bytes, id));
  assert.ok(sameUser(utf8(id.toUpperCase()), id));
  assert.ok(sameUser(utf8(`{${id}}`), id));
  assert.ok(sameUser(utf8(id.replace(/-/g, "")), id));
  assert.equal(sameUser(utf8("8b3e1c2a-0f4d-4e5a-9b6c-7d8e9fa0a478"), id), false);
  assert.equal(sameUser(new Uint8Array(16), id), false);
});
