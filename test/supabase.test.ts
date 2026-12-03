import { test } from "node:test";
import assert from "node:assert/strict";
import { PGlite } from "@electric-sql/pglite";

import { supabaseMoveSql, supabasePendingSql } from "../src/supabase.ts";
import { supabaseSource, type Query } from "../src/migrate.ts";
import { createAuth } from "../src/auth.ts";
import { pgSql } from "../src/stores/postgres.ts";
import { inbox, keysText } from "./helpers.ts";
import { SUPABASE } from "./supabase-fixture.ts";


const ANA = "11111111-1111-4111-8111-111111111111";

function query(db: PGlite): Query {
  const text = (v: unknown) => (v === null || v === undefined ? null : typeof v === "boolean" ? (v ? "t" : "f") : v instanceof Date ? v.toISOString() : typeof v === "object" ? JSON.stringify(v) : String(v));
  return async (sql) => {
    const notices: string[] = [];
    const results = await db.exec(sql, { onNotice: (n: { message: string }) => notices.push(n.message) } as never);
    const last = results.at(-1);
    return { rows: (last?.rows ?? []).map((r) => Object.fromEntries(Object.entries(r).map(([k, v]) => [k, text(v)]))), notices };
  };
}

test("the move script copies users with their ids and ways in, repoints foreign keys, carries no session, and runs once", async () => {
  const db = new PGlite();
  await db.exec(SUPABASE);
  const script = supabaseMoveSql();
  await db.exec(script);
  await assert.rejects(db.exec(script), /moved here already/);
  await db.exec("rollback");

  const users = (
    await db.query<{ id: string; email: string | null; phone: string | null; name: string | null; is_guest: number; pw: boolean }>(
      "select id, email, phone, name, is_guest, password_hash is not null as pw from public.auth_users order by id",
    )
  ).rows;
  assert.deepEqual(users, [
    { id: ANA, email: "ana@example.com", phone: null, name: "Ana", is_guest: 0, pw: true },
    { id: "22222222-2222-4222-8222-222222222222", email: null, phone: "+59899123456", name: null, is_guest: 0, pw: false },
    // The anonymous one, as a guest; the banned one, not at all; the unconfirmed one's password, not copied.
    { id: "33333333-3333-4333-8333-333333333333", email: null, phone: null, name: null, is_guest: 1, pw: false },
    { id: "55555555-5555-4555-8555-555555555555", email: null, phone: null, name: null, is_guest: 0, pw: false },
  ]);
  const keys = (await db.query<{ id: string; public_key: string; sign_count: number; transports: string; name: string }>("select id, public_key, sign_count, transports, name from public.auth_passkeys")).rows;
  assert.deepEqual(keys, [{ id: "-_8A", public_key: "cose:pQECAyYgASFY", sign_count: 3, transports: '["internal", "hybrid"]', name: "iPhone" }]);
  const ids = (await db.query<{ provider: string; subject: string }>("select provider, subject from public.auth_identities order by provider")).rows;
  assert.deepEqual(ids, [
    { provider: "apple", subject: "000123.abc" },
    { provider: "email", subject: "ana@example.com" },
    { provider: "phone", subject: "+59899123456" },
  ]);
  const fk = await db.query<{ ref: string }>(
    "select confrelid::regclass::text as ref from pg_constraint where conrelid = 'public.profiles'::regclass and contype = 'f'",
  );
  assert.equal(fk.rows[0]!.ref, "auth_users");
  assert.equal((await db.query("select 1 from public.auth_sessions")).rows.length, 0, "no session comes over");
  assert.equal((await db.query("select 1 from pg_trigger where tgname like 'auth\\_%'")).rows.length, 0, "and nothing is left on Supabase's tables");

  // The server takes the tables as they are, and the moved users sign in as themselves.
  const auth = await createAuth({ sql: pgSql(db as never), issuer: "https://x.example/auth", keys: await keysText(), app: "X", apple: { clientIds: ["a"] }, passwords: { iterations: 1000 } });
  const user = await auth.getUser(ANA);
  assert.equal(user?.name, "Ana");
  assert.equal(user?.hasPassword, true, "a moved bcrypt hash signs in, so it is a password (and can be removed)");
  assert.equal((await auth.getUser("33333333-3333-4333-8333-333333333333"))?.isGuest, true);
  assert.equal((await auth.refresh("guest-live-tok")).ok, false, "a Supabase refresh token is nothing here");
  assert.deepEqual((await auth.deleteUser(ANA)).ok, true);
  assert.equal((await db.query("select * from public.profiles")).rows.length, 0);
});

test("two Supabase users with one address: the older keeps it, the other moves without it, and the dry run says so", async () => {
  const db = new PGlite();
  await db.exec(SUPABASE + `insert into auth.users (id, email, email_confirmed_at, created_at, encrypted_password) values ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'ANA@example.com', now(), now() + interval '1 day', null);`);
  const report = await supabaseSource.inspect(query(db), { prefix: "auth_" });
  assert.equal(report.counts.find((c) => c.label === "Shared")?.count, 1);
  const r = await query(db)(supabaseMoveSql());
  assert.ok(r.notices.some((x) => /shared: 1 addresses, 0 numbers, 0 Apple, Google or GitHub accounts/.test(x)));
  const rows = (await db.query<{ id: string; email: string | null }>("select id, email from public.auth_users where id in ($1, 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa') order by id", [ANA])).rows;
  assert.deepEqual(rows, [
    { id: ANA, email: "ana@example.com" },
    { id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", email: null },
  ]);
  // Two accounts of one person: the check says so, and fails.
  const checks = await supabaseSource.verify(query(db), { prefix: "auth_" });
  for (const c of checks) assert.equal(c.ok, c.label !== "Shared", `${c.label}: ${c.detail}`);
  assert.match(checks.find((c) => c.label === "Shared")!.detail, /^1 moved without an address/);
});

test("foreign keys keep everything they said (on update, deferrable); one on another column of auth.users is named, not moved", async () => {
  const db = new PGlite();
  await db.exec(SUPABASE + `
    create table public.notes (id serial primary key, owner uuid references auth.users (id) on delete set null on update cascade deferrable initially deferred);
    create unique index users_email on auth.users (email);
    create table public.mail (address text references auth.users (email));`);
  const report = await supabaseSource.inspect(query(db), { prefix: "auth_" });
  assert.ok(report.attention.some((a) => a.name === "public.mail.address" && /stays; point it at public\.auth_users by hand/.test(a.todo)));
  const back = supabaseSource.rollbackSql(report, { prefix: "auth_" });
  await db.exec(supabaseMoveSql());
  const def = (await db.query<{ d: string }>("select pg_get_constraintdef(oid) as d from pg_constraint where conrelid = 'public.notes'::regclass and contype = 'f'")).rows[0]!.d;
  assert.equal(def, "FOREIGN KEY (owner) REFERENCES auth_users(id) ON UPDATE CASCADE ON DELETE SET NULL DEFERRABLE INITIALLY DEFERRED");
  const mail = (await db.query<{ r: string }>("select confrelid::regclass::text as r from pg_constraint where conrelid = 'public.mail'::regclass and contype = 'f'")).rows[0]!.r;
  assert.equal(mail, "auth.users");
  await db.exec(back);
  const restored = (await db.query<{ d: string }>("select pg_get_constraintdef(oid) as d from pg_constraint where conrelid = 'public.notes'::regclass and contype = 'f'")).rows[0]!.d;
  // Valid before the move, valid again after the way back.
  assert.equal(restored, "FOREIGN KEY (owner) REFERENCES auth.users(id) ON UPDATE CASCADE ON DELETE SET NULL DEFERRABLE INITIALLY DEFERRED");
});

test("a role whose search_path has auth in it: the keys are read with their schema, and the way back puts them on auth.users", async () => {
  const db = new PGlite();
  await db.exec(SUPABASE);
  await db.exec("set search_path = auth, public");
  const report = await supabaseSource.inspect(query(db), { prefix: "auth_" });
  assert.match(report.fks.find((f) => f.constraint === "profiles_id_fkey")!.definition, /REFERENCES auth\.users\(id\)/);
  assert.match(supabaseSource.rollbackSql(report, { prefix: "auth_" }), /add constraint profiles_id_fkey FOREIGN KEY \(id\) REFERENCES auth\.users\(id\) ON DELETE CASCADE not valid/);
  await db.exec(supabaseMoveSql());
  assert.equal((await db.query<{ r: string }>("select confrelid::regclass::text as r from pg_constraint where conrelid = 'public.profiles'::regclass and contype = 'f'")).rows[0]!.r.replace(/^public\./, ""), "auth_users");
});

test("second factors stop the move unless it's asked for knowing they won't be checked", async () => {
  const db = new PGlite();
  await db.exec(SUPABASE + `
    create table auth.mfa_factors (id uuid primary key default gen_random_uuid(), user_id uuid references auth.users (id), status text);
    insert into auth.mfa_factors (user_id, status) values ('${ANA}', 'verified'), ('22222222-2222-4222-8222-222222222222', 'unverified');`);
  const report = await supabaseSource.inspect(query(db), { prefix: "auth_" });
  assert.equal(report.mfa, 1);
  assert.ok(report.counts.find((c) => c.label === "Second factors")?.warn);
  await assert.rejects(db.exec(supabaseMoveSql()), /1 users have a second factor/);
  await db.exec("rollback");
  assert.equal((await db.query<{ t: string | null }>("select to_regclass('public.auth_users')::text as t")).rows[0]!.t, null, "nothing moved");
  await db.exec(supabaseMoveSql({ allowMfaLoss: true }));
  assert.equal((await db.query<{ n: number }>("select count(*)::int as n from public.auth_users")).rows[0]!.n, 4);
});

test("a sign-in between the dry run and the move makes nobody (503 migration_pending), and an account made here anyway fails the check", async () => {
  const db = new PGlite();
  await db.exec(SUPABASE + supabasePendingSql());
  const sql = pgSql(db as never);
  const mail = inbox();
  const auth = await createAuth({ sql, issuer: "https://x.example/auth", keys: await keysText(), app: "X", email: { send: mail } });
  await auth.startEmail({ email: "ana@example.com" });
  assert.deepEqual(await auth.verifyEmail({ email: "ana@example.com", code: mail.last()!.code }), { ok: false, reason: "migration_pending" });
  // One made some other way (an older server, by hand) with Ana's address: the move keeps it there, and says so.
  await db.exec(`insert into public.auth_users (id, email, created_at, updated_at) values ('99999999-9999-4999-8999-999999999999', 'ana@example.com', 0, 0)`);
  const report = await supabaseSource.inspect(query(db), { prefix: "auth_" });
  assert.equal(report.counts.find((c) => c.label === "Shared")?.count, 1);
  await query(db)(supabaseMoveSql());
  const checks = await supabaseSource.verify(query(db), { prefix: "auth_" });
  assert.equal(checks.find((c) => c.label === "Shared")?.ok, false);
  assert.equal((await db.query<{ n: number }>("select count(*)::int as n from public.auth_meta where key = 'supabase_pending'")).rows[0]!.n, 0, "the move takes the note out");
});

test("without the dry run's note, auth.users' rows alone never hold sign-ins", async () => {
  const db = new PGlite();
  await db.exec(SUPABASE);
  const mail = inbox();
  const auth = await createAuth({ sql: pgSql(db as never), issuer: "https://x.example/auth", keys: await keysText(), app: "X", email: { send: mail } });
  await auth.startEmail({ email: "someone@example.com" });
  assert.equal((await auth.verifyEmail({ email: "someone@example.com", code: mail.last()!.code })).ok, true);
});

test("guests: an old app that refreshed with Supabase after the move holds a token the move never saw; it claims once, while the claim waits, if still a guest", async () => {
  const GUEST = "33333333-3333-4333-8333-333333333333";
  const moved = async () => {
    const db = new PGlite();
    await db.exec(SUPABASE);
    await db.exec(supabaseMoveSql());
    // What Supabase Auth does on POST /token?grant_type=refresh_token, its sign-ins off or not: the old one revoked, a new one.
    await db.exec(`update auth.refresh_tokens set revoked = true where token = 'guest-live-tok';
      insert into auth.refresh_tokens (token, user_id, revoked, created_at, parent, session_id)
      values ('guest-rotated-tok', '${GUEST}', false, now(), 'guest-live-tok', '66666666-6666-4666-8666-666666666666')`);
    const auth = await createAuth({ sql: pgSql(db as never), issuer: "https://x.example/auth", keys: await keysText(), app: "X" });
    return { db, auth };
  };
  const invalid = { ok: false, reason: "invalid_token" };

  const { db, auth } = await moved();
  assert.deepEqual(await auth.claimGuest({ supabaseRefreshToken: "banned-tok" }), invalid, "a token of a user with no claim");
  await db.exec("update public.auth_guest_claims set expires_at = 0");
  assert.deepEqual(await auth.claimGuest({ supabaseRefreshToken: "guest-rotated-tok" }), invalid, "the claim window over");
  await db.exec("update public.auth_guest_claims set expires_at = 9e15");
  const back = await auth.claimGuest({ supabaseRefreshToken: "guest-rotated-tok" });
  assert.ok(back.ok && back.user.id === GUEST && back.user.isGuest);
  assert.deepEqual(await auth.claimGuest({ supabaseRefreshToken: "guest-rotated-tok" }), invalid, "once");
  assert.deepEqual(await auth.claimGuest({ supabaseRefreshToken: "guest-live-tok" }), invalid, "and the kept one is spent with it");

  const other = await moved();
  await other.db.exec(`update public.auth_users set is_guest = 0 where id = '${GUEST}'`);
  assert.deepEqual(await other.auth.claimGuest({ supabaseRefreshToken: "guest-rotated-tok" }), invalid, "no longer a guest");
});

test("after a move from another service into this database, Supabase's move is refused too: it runs once, whichever went first", async () => {
  const db = new PGlite();
  await db.exec(SUPABASE);
  await db.exec("create table public.auth_meta (key text primary key, value text not null); insert into public.auth_meta values ('source_moved', 'Firebase Auth 1');");
  assert.match((await supabaseSource.inspect(query(db), { prefix: "auth_" })).blocked ?? "", /moved here already/);
  await assert.rejects(db.exec(supabaseMoveSql({ allowMfaLoss: true })), /moved here already/);
});

test("a partitioned table's key moves on the table (its partitions follow); with rows of users left out, the move stops and the dry run says so", async () => {
  const parts = `
    create table public.events (id bigint, owner uuid references auth.users (id) on delete cascade, at date not null) partition by range (at);
    create table public.events_2026 partition of public.events for values from ('2026-01-01') to ('2027-01-01');
    insert into public.events values (1, '${ANA}', '2026-05-01');`;
  const db = new PGlite();
  await db.exec(SUPABASE + parts);
  const report = await supabaseSource.inspect(query(db), { prefix: "auth_" });
  assert.deepEqual(report.fks.map((f) => `${f.table}.${f.column}${f.partitioned ? " (partitioned)" : ""}`), ["public.events.owner (partitioned)", "public.profiles.id"]);
  const back = supabaseSource.rollbackSql(report, { prefix: "auth_" });
  await db.exec(supabaseMoveSql());
  const on = await db.query<{ t: string; r: string; v: boolean }>(
    "select conrelid::regclass::text as t, confrelid::regclass::text as r, convalidated as v from pg_constraint where conrelid in ('public.events'::regclass, 'public.events_2026'::regclass) and contype = 'f' order by 1",
  );
  assert.deepEqual(on.rows, [{ t: "events", r: "auth_users", v: true }, { t: "events_2026", r: "auth_users", v: true }]);
  for (const c of await supabaseSource.verify(query(db), { prefix: "auth_" })) assert.ok(c.ok, `${c.label}: ${c.detail}`);
  await db.exec(back);
  assert.equal((await db.query<{ r: string }>("select confrelid::regclass::text as r from pg_constraint where conrelid = 'public.events'::regclass and contype = 'f'")).rows[0]!.r, "auth.users");

  const banned = new PGlite();
  await banned.exec(SUPABASE + parts + `insert into public.events values (2, '44444444-4444-4444-8444-444444444444', '2026-06-01');`);
  const said = (await supabaseSource.inspect(query(banned), { prefix: "auth_" })).attention.find((a) => a.name === "public.events.owner");
  assert.match(said?.todo ?? "", /partitioned, and 1 row belongs to users left out .* the move stops at it/);
  await assert.rejects(banned.exec(supabaseMoveSql()), /public\.events\.owner is partitioned and 1 rows belong to users left out/);
});

test("an address confirmed the moment it signed up moves without its password, unless asked; the dry run says which", async () => {
  const quick = "88888888-8888-4888-8888-888888888888";
  const seed = SUPABASE + `
    insert into auth.users (id, email, email_confirmed_at, created_at, encrypted_password, is_anonymous) values
      ('${quick}', 'quick@example.com', now(), now(), '$2a$04$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW', false);
    insert into auth.identities (user_id, provider, provider_id, identity_data, created_at) values ('${quick}', 'email', '${quick}', '{}', now());`;
  for (const keep of [false, true]) {
    const db = new PGlite();
    await db.exec(seed);
    const o = { prefix: "auth_", keepUnprovenPasswords: keep };
    const report = await supabaseSource.inspect(query(db), o);
    assert.match(report.counts.find((c) => c.label === "Confirmed at once")!.note!, keep ? /Their passwords move too/ : /Their passwords stay behind .* --keep-unproven-passwords/);
    assert.equal(report.counts.find((c) => c.label === "Password hashes")!.count, keep ? 2 : 1);
    await query(db)(supabaseSource.applySql(o));
    const row = (await db.query<{ email: string; p: boolean }>(`select email, password_hash is not null as p from public.auth_users where id = '${quick}'`)).rows[0];
    assert.deepEqual(row, { email: "quick@example.com", p: keep });
    assert.equal((await db.query<{ p: boolean }>(`select password_hash is not null as p from public.auth_users where id = '${ANA}'`)).rows[0]!.p, true, "a proven one keeps it");
    for (const c of await supabaseSource.verify(query(db), o)) assert.ok(c.ok, `${c.label}: ${c.detail}`);
  }
});

test("the dry run's second factors are the move's: a user here already isn't counted by either", async () => {
  const db = new PGlite();
  await db.exec(SUPABASE + `
    create table auth.mfa_factors (id uuid primary key default gen_random_uuid(), user_id uuid references auth.users (id), status text);
    insert into auth.mfa_factors (user_id, status) values ('${ANA}', 'verified');`);
  await createAuth({ sql: pgSql(db as never), issuer: "https://x.example/auth", keys: await keysText(), app: "X" });
  await db.exec(`insert into public.auth_users (id, created_at, updated_at) values ('${ANA}', 0, 0)`);
  const report = await supabaseSource.inspect(query(db), { prefix: "auth_" });
  assert.equal(report.mfa, 0);
  await db.exec(supabaseMoveSql());
});

test("guests: each unrevoked Supabase refresh token's hash is kept for a claim, once, within 180 days; the dry run counts them, the check too, the way back drops them", async () => {
  const db = new PGlite();
  await db.exec(SUPABASE);
  const report = await supabaseSource.inspect(query(db), { prefix: "auth_" });
  assert.equal(report.claimable, 1);
  assert.match(report.counts.find((c) => c.label === "Guests (anonymous)")!.note!, /1 of them get back in once with the Supabase refresh token/);
  const back = supabaseSource.rollbackSql(report, { prefix: "auth_" });
  await query(db)(supabaseMoveSql());
  const claims = (await db.query<{ user_id: string; days: number }>("select user_id::text, round((expires_at - extract(epoch from now()) * 1000) / 86400000)::int as days from public.auth_guest_claims")).rows;
  assert.deepEqual(claims, [{ user_id: "33333333-3333-4333-8333-333333333333", days: 180 }], "the live token only: not the revoked one, not the banned user's");
  const checks = await supabaseSource.verify(query(db), { prefix: "auth_" });
  assert.match(checks.find((c) => c.label === "Guest claims")!.detail, /^1 guests can get back in/);
  for (const c of checks) assert.ok(c.ok, `${c.label}: ${c.detail}`);

  const auth = await createAuth({ sql: pgSql(db as never), issuer: "https://x.example/auth", keys: await keysText(), app: "X" });
  assert.deepEqual(await auth.claimGuest({ supabaseRefreshToken: "guest-old-tok" }), { ok: false, reason: "invalid_token" });
  const back1 = await auth.claimGuest({ supabaseRefreshToken: "guest-live-tok" });
  assert.ok(back1.ok);
  assert.equal(back1.user.id, "33333333-3333-4333-8333-333333333333");
  assert.ok(back1.user.isGuest);
  assert.deepEqual(await auth.claimGuest({ supabaseRefreshToken: "guest-live-tok" }), { ok: false, reason: "invalid_token" }, "once");
  assert.ok((await auth.refresh(back1.tokens.refreshToken)).ok);
  await db.exec(back);
  assert.equal((await db.query<{ t: string | null }>("select to_regclass('public.auth_guest_claims')::text as t")).rows[0]!.t, null);
});
