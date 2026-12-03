// Passwords, second addresses, linking and guests: cases that once went wrong, each held here.
import { test } from "node:test";
import assert from "node:assert/strict";
import { PGlite } from "@electric-sql/pglite";

import { createAuth, type AuthOptions } from "../src/auth.ts";
import { openSqlite } from "../src/stores/sqlite.ts";
import { pgSql } from "../src/stores/postgres.ts";
import type { Sql } from "../src/db/sql.ts";
import { bcryptHash, hashPassword, WORKERS_MAX_ITERATIONS } from "../src/passwords.ts";
import { supabaseMoveSql } from "../src/supabase.ts";
import { fakeProvider, inbox, keysText } from "./helpers.ts";
import { SUPABASE } from "./supabase-fixture.ts";

const DAY = 86_400_000;

async function setup(sql: Sql, extra: Partial<AuthOptions> = {}) {
  const mail = inbox();
  const google = await fakeProvider("https://accounts.google.com");
  const auth = await createAuth({
    sql,
    issuer: "https://a.example",
    keys: await keysText(),
    app: "X",
    email: { send: mail },
    google: { clientIds: ["w"], jwks: google.jwks },
    passwords: { iterations: 1000 },
    guests: { days: 30 },
    limits: { resendAfter: 0, perTarget: { max: 100, window: 3_600_000 } },
    ...extra,
  });
  const code = async (e: string) => (await auth.startEmail({ email: e }), /\d{6}/.exec(mail.last()!.text)![0]!);
  const googleToken = (sub: string, email: string, nonce?: string) => google.token({ aud: "w", sub, email, email_verified: true, ...(nonce ? { nonce } : {}) });
  return { auth, code, googleToken };
}

const databases: [string, () => Promise<Sql>][] = [
  ["sqlite", () => openSqlite(":memory:")],
  ["postgres", async () => pgSql(new PGlite() as never)],
];

test("hash stats: one row however many users, no spread: a sign-in with 130,000 PBKDF2 users answers", async () => {
  const sql = await openSqlite(":memory:");
  const { auth } = await setup(sql);
  const hash = await hashPassword("x", 1000);
  const prefix = hash.slice(0, hash.indexOf("$", 18) + 1);
  // Each with its own salt (the old query's 28 characters reached into it: one row per user).
  await auth.sql.run(
    `with recursive n(i) as (select 1 union all select i + 1 from n where i < 130000)
     insert into {users} (id, email, created_at, updated_at, password_hash)
     select 'u' || i, 'u' || i || '@x.example', 0, 0, ? || substr('000000' || i, -6) || 'AAAAAAAAAAAAAAAA$' || ? from n`,
    [prefix, "A".repeat(43)],
  );
  await auth.sql.run(`update {users} set password_hash = ? where id = 'u7'`, [await hashPassword("x", 2000)]);
  const r = await auth.signInWithPassword({ email: "nobody@x.example", password: "whatever1" });
  assert.deepEqual(r, { ok: false, reason: "invalid_credentials" });
});

test("on Workers, PBKDF2 work stops at 100,000: a stored hash with more, and a missing address, cost the same and never throw", async (t) => {
  const sql = await openSqlite(":memory:");
  const { auth, code } = await setup(sql);
  const s = await auth.verifyEmail({ email: "big@x.example", code: await code("big@x.example") });
  assert.ok(s.ok);
  await auth.sql.run(`update {users} set password_hash = ? where id = ?`, [await hashPassword("pw-made-elsewhere", 600_000), s.user.id]);
  // As Workers: its user agent, and PBKDF2 refusing more than its cap.
  const nav = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  const derive = crypto.subtle.deriveBits.bind(crypto.subtle);
  const asked: number[] = [];
  Object.defineProperty(globalThis, "navigator", { value: { userAgent: "Cloudflare-Workers" }, configurable: true });
  (crypto.subtle as { deriveBits: unknown }).deriveBits = (alg: Pbkdf2Params, key: CryptoKey, len: number) => {
    asked.push(alg.iterations);
    if (alg.iterations > WORKERS_MAX_ITERATIONS) throw new Error("NotSupportedError: iterations above 100000");
    return derive(alg, key, len);
  };
  t.after(() => {
    if (nav) Object.defineProperty(globalThis, "navigator", nav);
    (crypto.subtle as { deriveBits: unknown }).deriveBits = derive;
  });
  const fresh = await createAuth({ sql, issuer: "https://a.example", keys: await keysText(), app: "X", email: { send: inbox() }, passwords: { iterations: 100_000 } });
  for (const email of ["big@x.example", "missing@x.example"]) {
    asked.length = 0;
    assert.deepEqual(await fresh.signInWithPassword({ email, password: "a wrong guess" }), { ok: false, reason: "invalid_credentials" }, email);
    assert.equal(asked.reduce((a, b) => a + b, 0), WORKERS_MAX_ITERATIONS, `${email}: the same work`);
  }
});

for (const [name, open] of databases) {
  test(`${name}: an address linked as a second one is the account's: Google with it, a code, a reset and the password all land there`, async () => {
    const { auth, code, googleToken } = await setup(await open());
    const b = await auth.verifyEmail({ email: "work@example.com", code: await code("work@example.com") });
    assert.ok(b.ok);
    assert.ok((await auth.linkEmail(b.user.id, b.tokens.sessionId, { email: "me@example.com", code: await code("me@example.com") })).ok);
    const g = await auth.signInWithGoogle({ idToken: await googleToken("g-1", "me@example.com") });
    assert.ok(g.ok);
    assert.equal(g.user.id, b.user.id, "Google with the second address joins the account, no second one made");
    const reset = await auth.setPasswordWithCode({ email: "me@example.com", code: await code("me@example.com"), password: "correct horse battery" });
    assert.ok(reset.ok && reset.user.id === b.user.id);
    const s = await auth.signInWithPassword({ email: "me@example.com", password: "correct horse battery" });
    assert.ok(s.ok && s.user.id === b.user.id);
  });

  test(`${name}: a moved bcrypt hash is a password: hasPassword says so, and removing it works and stops it`, async () => {
    const { auth, code } = await setup(await open());
    const s = await auth.verifyEmail({ email: "old@example.com", code: await code("old@example.com") });
    assert.ok(s.ok);
    await auth.sql.run("update {users} set password_hash = ? where id = ?", [bcryptHash("leaked-old-pw", 4), s.user.id]);
    assert.equal((await auth.getUser(s.user.id))!.hasPassword, true);
    assert.ok((await auth.removePassword(s.user.id, s.tokens.sessionId)).ok);
    assert.equal((await auth.getUser(s.user.id))!.hasPassword, false);
    assert.deepEqual(await auth.signInWithPassword({ email: "old@example.com", password: "leaked-old-pw" }), { ok: false, reason: "invalid_credentials" });
    assert.deepEqual(await auth.removePassword(s.user.id, s.tokens.sessionId), { ok: false, reason: "not_found" }, "none left to remove");
  });

  test(`${name}: linking Google whose checked address is another account's answers identity_in_use, as the docs say`, async () => {
    const { auth, code, googleToken } = await setup(await open());
    const a = await auth.verifyEmail({ email: "ana@example.com", code: await code("ana@example.com") });
    const b = await auth.verifyEmail({ email: "bo@example.com", code: await code("bo@example.com") });
    assert.ok(a.ok && b.ok);
    assert.ok((await auth.linkEmail(a.user.id, a.tokens.sessionId, { email: "ana.second@example.com", code: await code("ana.second@example.com") })).ok);
    for (const email of ["ana@example.com", "ana.second@example.com"]) {
      const r = await auth.linkGoogle(b.user.id, b.tokens.sessionId, { idToken: await googleToken(`g-${email}`, email, `n-${email}`), nonce: `n-${email}` });
      assert.deepEqual(r, { ok: false, reason: "identity_in_use" }, email);
    }
    assert.deepEqual((await auth.identities(b.user.id)).map((i) => i.provider), ["email"], "nothing added to Bo");
    // Bo's own address, or one nobody has: linked.
    assert.ok((await auth.linkGoogle(b.user.id, b.tokens.sessionId, { idToken: await googleToken("g-bo", "bo@example.com", "n-2"), nonce: "n-2" })).ok);
  });
}

