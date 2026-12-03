import { test } from "node:test";
import assert from "node:assert/strict";
import { scryptSync } from "node:crypto";
import { PGlite } from "@electric-sql/pglite";

import { betterAuthScrypt, firebaseScrypt, scrypt, scryptRunning } from "../src/scrypt.ts";
import { firebaseParams, verifyPassword } from "../src/passwords.ts";
import { SOURCES, type MigrationSource, type Query } from "../src/migrate.ts";
import { checkExport, moveParts, parseCsv, parseFirebaseHash, readAuth0, readClerk, readFirebase } from "../src/sources.ts";
import { createAuth } from "../src/auth.ts";
import { pgSql } from "../src/stores/postgres.ts";
import { supabasePendingSql } from "../src/supabase.ts";
import { inbox, keysText } from "./helpers.ts";

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const utf8 = (s: string) => new TextEncoder().encode(s);
const b64 = (s: string) => new Uint8Array(Buffer.from(s, "base64"));

/** Firebase's own example (github.com/firebase/scrypt, README): its project parameters and one user's hash. */
const FIREBASE = {
  signerKey: "jxspr8Ki0RYycVU8zykbdLGjFQ3McFUH0uiiTvC8pVMXAn210wjLNmdZJzxUECKbm0QsEmYUSDzZvpjeJ9WmXA==",
  saltSeparator: "Bw==",
  rounds: 8,
  memCost: 14,
  password: "user1password",
  salt: "42xEC+ixf3L2lw==",
  hash: "lSrfV15cpx95/sZS2W9c9Kp6i/LVgQNDNC/qzrCnh1SAyZvqmZqAjTdn3aoItz+VHjoZilo78198JAdRuid5lQ==",
};

/** Better Auth's default hash, made as its code does (@better-auth/utils password.ts), by node's own scrypt. */
function betterAuthHash(password: string, salt = "5f4dcc3b5aa765d61d8327deb882cf99") {
  return `${salt}:${scryptSync(password.normalize("NFKC"), salt, 64, { N: 16384, r: 16, p: 1, maxmem: 128 * 16384 * 16 * 2 }).toString("hex")}`;
}

function query(db: PGlite): Query {
  const text = (v: unknown) => (v === null || v === undefined ? null : typeof v === "boolean" ? (v ? "t" : "f") : v instanceof Date ? v.toISOString() : typeof v === "object" ? JSON.stringify(v) : String(v));
  return async (sql) => {
    const notices: string[] = [];
    const results = await db.exec(sql, { onNotice: (n: { message: string }) => notices.push(n.message) } as never);
    return { rows: (results.at(-1)?.rows ?? []).map((r) => Object.fromEntries(Object.entries(r).map(([k, v]) => [k, text(v)]))), notices };
  };
}

const source = (id: string) => SOURCES.find((s) => s.id === id)!;

/** The four steps as migrate runs them, the way back written first; the checks must all pass. */
async function move(s: MigrationSource, q: Query, o: Parameters<MigrationSource["inspect"]>[1]) {
  const report = await s.inspect(q, o);
  assert.equal(report.blocked, undefined, report.blocked);
  const back = s.rollbackSql(report, o);
  const applied = await q(s.applySql(o));
  for (const c of await s.verify(q, o)) assert.ok(c.ok, `${c.label}: ${c.detail}`);
  return { report, back, notices: applied.notices };
}

test("scrypt: RFC 7914's vectors; Firebase's example hash; Better Auth's as node's scrypt makes it", async () => {
  assert.match(hex(await scrypt(utf8(""), utf8(""), 16, 1, 1, 64)), /^77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906$/);
  assert.match(hex(await scrypt(utf8("password"), utf8("NaCl"), 1024, 8, 16, 64)), /^fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b3731622eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640$/);
  const fb = await firebaseScrypt(FIREBASE.password, { ...FIREBASE, signerKey: b64(FIREBASE.signerKey), saltSeparator: b64(FIREBASE.saltSeparator), salt: b64(FIREBASE.salt) });
  assert.equal(Buffer.from(fb).toString("base64"), FIREBASE.hash);
  const [salt, key] = betterAuthHash("pässwörd").split(":");
  assert.equal(hex(await betterAuthScrypt("pässwörd", salt!)), key);
});

test("scrypt: at most two at once in one isolate (16 or 32 MB each), the others wait their turn and get the same answers", async () => {
  const salt = utf8("salt");
  const one = await scrypt(utf8("pw"), salt, 1024, 8, 1, 32);
  let peak = 0;
  let done = false;
  const watch = (async () => {
    while (!done) {
      peak = Math.max(peak, scryptRunning());
      await new Promise((r) => setTimeout(r, 0));
    }
  })();
  const all = await Promise.all(Array.from({ length: 6 }, () => scrypt(utf8("pw"), salt, 1024, 8, 1, 32)));
  done = true;
  await watch;
  assert.ok(all.every((x) => hex(x) === hex(one)));
  assert.equal(peak, 2);
  assert.equal(scryptRunning(), 0);
});

test("Firebase's parameters only in Firebase's own range (rounds 1 to 8, mem_cost 1 to 14): no more memory or time per check", async () => {
  const conf = (rounds: number, mem: number) => `base64_signer_key: ${FIREBASE.signerKey}\nbase64_salt_separator: Bw==\nrounds: ${rounds}\nmem_cost: ${mem}`;
  assert.ok(parseFirebaseHash(conf(8, 14)));
  assert.equal(parseFirebaseHash(conf(9, 14)), null);
  assert.equal(parseFirebaseHash(conf(8, 15)), null);
  const big = ["", "fbscrypt", "r=32,m=17", FIREBASE.signerKey, "Bw==", FIREBASE.salt, FIREBASE.hash].join("$");
  const started = Date.now();
  assert.deepEqual(await verifyPassword(FIREBASE.password, big), { ok: false, rehash: false });
  assert.ok(Date.now() - started < 500, "refused before any work");
  assert.equal(firebaseParams(big), null, "and the checks of missing accounts don't take it up");
  assert.deepEqual(firebaseParams(big.replace("r=32,m=17", "r=8,m=14")), { rounds: 8, memCost: 14 });
});

test("passwords: a moved hash whose base64 doesn't decode is a failed check, not an error", async () => {
  const bad = ["", "fbscrypt", "r=8,m=14", "abcde", "Bw==", FIREBASE.salt, FIREBASE.hash].join("$");
  assert.deepEqual(await verifyPassword(FIREBASE.password, bad), { ok: false, rehash: false });
});

test("passwords: a moved Firebase or Better Auth hash signs in, wants a rehash, and a wrong password doesn't", async () => {
  const fb = `$fbscrypt$r=8,m=14$${FIREBASE.signerKey}$${FIREBASE.saltSeparator}$${FIREBASE.salt}$${FIREBASE.hash}`;
  assert.deepEqual(await verifyPassword(FIREBASE.password, fb), { ok: true, rehash: true });
  assert.deepEqual(await verifyPassword("user2password", fb), { ok: false, rehash: false });
  const [salt, key] = betterAuthHash("correct horse").split(":");
  const ba = `$bascrypt$${salt}$${key}`;
  assert.deepEqual(await verifyPassword("correct horse", ba), { ok: true, rehash: true });
  assert.deepEqual(await verifyPassword("wrong horse", ba), { ok: false, rehash: false });
  assert.deepEqual(await verifyPassword("x", "$fbscrypt$r=99,m=14$AA==$Bw==$AA==$AA=="), { ok: false, rehash: false }, "out of range: no match, no work");
});

/** auth:export's JSON, as Firebase documents it: one of each kind. */
const firebaseExport = JSON.stringify({
  users: [
    { localId: "Uid1PasswordVerified0000000a", email: "Ana@Example.com", emailVerified: true, passwordHash: FIREBASE.hash, salt: FIREBASE.salt, displayName: "Ana", createdAt: "1600000000000", lastSignedInAt: "1700000000000", providerUserInfo: [{ providerId: "password", rawId: "ana@example.com", email: "ana@example.com" }] },
    { localId: "Uid2Unverified00000000000000", email: "bo@example.com", emailVerified: false, passwordHash: FIREBASE.hash, salt: FIREBASE.salt, createdAt: "1600000001000", providerUserInfo: [{ providerId: "password", rawId: "bo@example.com" }] },
    { localId: "Uid3Google0000000000000000aa", email: "cy@gmail.com", emailVerified: true, createdAt: "1600000002000", providerUserInfo: [{ providerId: "google.com", rawId: "1098765", email: "cy@gmail.com" }, { providerId: "github.com", rawId: "583231" }] },
    { localId: "Uid4Apple00000000000000000aa", createdAt: "1600000003000", providerUserInfo: [{ providerId: "apple.com", rawId: "001234.abcd.0001" }, { providerId: "facebook.com", rawId: "77" }] },
    { localId: "Uid5Phone00000000000000000aa", phoneNumber: "+59899123456", createdAt: "1600000004000", providerUserInfo: [{ providerId: "phone", rawId: "+59899123456" }] },
    { localId: "Uid6Anonymous000000000000aaa", createdAt: "1600000005000", providerUserInfo: [] },
    { localId: "Uid7Disabled0000000000000aaa", email: "dee@example.com", emailVerified: true, disabled: true, createdAt: "1600000006000", providerUserInfo: [] },
  ],
});

test("Firebase: what moves from auth:export, ids that aren't UUIDs mapped, the hash parameters needed for the passwords", () => {
  const r = readFirebase(firebaseExport, FIREBASE);
  assert.equal(r.total, 7);
  assert.equal(r.accounts.length, 6, "the disabled one stays");
  const [ana, bo, cy, apple, phone, guest] = r.accounts;
  assert.deepEqual(ana!.emails, ["ana@example.com"]);
  assert.match(ana!.password!, /^\$fbscrypt\$r=8,m=14\$/);
  assert.match(ana!.id, /^[0-9a-f-]{36}$/);
  assert.equal(ana!.sourceId, "Uid1PasswordVerified0000000a");
  assert.deepEqual([bo!.emails, bo!.password], [[], undefined], "never verified: no address, no password");
  assert.deepEqual(cy!.identities.map((i) => `${i.provider}:${i.subject}`), ["google:1098765", "github:583231"]);
  assert.deepEqual(apple!.identities.map((i) => i.provider), ["apple"]);
  assert.deepEqual(phone!.phones, ["+59899123456"]);
  assert.equal(guest!.guest, true);
  const said = r.counts.map((c) => `${c.label}: ${c.note}`).join("\n");
  assert.match(said, /Disabled: left out/);
  assert.match(said, /Unverified: password users/);
  assert.match(said, /Other providers: ways in .*facebook\.com/);
  // Without the parameters, the passwords stay behind; with --keep-unproven-passwords, Bo's address and password move.
  assert.equal(readFirebase(firebaseExport, undefined).accounts[0]!.password, undefined);
  assert.match(readFirebase(firebaseExport, undefined).counts.map((c) => c.label).join(), /No hash parameters/);
  assert.ok(readFirebase(firebaseExport, FIREBASE, { keepUnprovenPasswords: true }).accounts[1]!.password);
  assert.deepEqual(parseFirebaseHash(`hash_config {\n  algorithm: SCRYPT,\n  base64_signer_key: ${FIREBASE.signerKey},\n  base64_salt_separator: Bw==,\n  rounds: 8,\n  mem_cost: 14,\n}`), {
    signerKey: FIREBASE.signerKey, saltSeparator: "Bw==", rounds: 8, memCost: 14,
  });
  assert.equal(parseFirebaseHash("rounds: 8"), null);
  assert.equal(checkExport("firebase", "{}"), "not a Firebase export: no users list (firebase auth:export users.json --format=json)");
});

test("Firebase, moved into Postgres: the old password signs in (made PBKDF2 then), Google and GitHub by their ids, a guest stays a guest, and the way back", async () => {
  const db = new PGlite();
  const q = query(db);
  const o = { prefix: "auth_", input: { users: firebaseExport, firebase: FIREBASE } };
  const { back, report } = await move(source("firebase"), q, o);
  assert.equal(report.renamed, 6);
  assert.equal((await q("select count(*) as n from public.auth_users where source_id like 'Uid%'")).rows[0]!.n, "6");
  const mail = inbox();
  const auth = await createAuth({ sql: pgSql(db as never), issuer: "https://x.example/auth", keys: await keysText(), app: "X", passwords: {}, guests: {}, email: { send: mail } });
  const ana = await auth.signInWithPassword({ email: "ana@example.com", password: FIREBASE.password });
  assert.ok(ana.ok);
  const mapped = (await q("select id from public.auth_users where source_id = 'Uid1PasswordVerified0000000a'")).rows[0]!.id;
  assert.equal(ana.ok && ana.user.id, mapped);
  assert.match((await q(`select password_hash from public.auth_users where id = '${mapped}'`)).rows[0]!.password_hash!, /^\$pbkdf2-sha256\$/);
  assert.deepEqual(await auth.signInWithPassword({ email: "ana@example.com", password: "nope" }), { ok: false, reason: "invalid_credentials" });
  assert.equal((await q("select count(*) as n from public.auth_identities where provider in ('google', 'github', 'apple')")).rows[0]!.n, "3");
  assert.equal((await q("select is_guest from public.auth_users where source_id = 'Uid6Anonymous000000000000aaa'")).rows[0]!.is_guest, "1");
  // Bo's address was never verified: an email code to it is a new account, not Bo's.
  await auth.startEmail({ email: "bo@example.com" });
  const bo = await auth.verifyEmail({ email: "bo@example.com", code: mail.last()!.code });
  assert.ok(bo.ok && bo.created);
  // It runs once.
  assert.match((await source("firebase").inspect(q, o)).blocked ?? "", /moved here already/);
  await assert.rejects(q(source("firebase").applySql(o)), /it runs once/);
  await q("rollback");
  await q(back);
  assert.equal((await q("select to_regclass('public.auth_users')::text as t")).rows[0]!.t, null, "the tables the move made, gone");
  await move(source("firebase"), q, o);
});

test("a move from a file into a Supabase-hosted database (auth.users with rows, a Supabase dry run's note left): sign-ins work after it", async () => {
  const db = new PGlite();
  await db.exec("create schema auth; create table auth.users (id uuid primary key, email text); insert into auth.users values (gen_random_uuid(), 'dev@example.com');");
  await db.exec(supabasePendingSql());
  const q = query(db);
  const users = JSON.stringify({ users: [{ localId: "abcdefghijklmnopqrstuvwxyz12", email: "ana@example.com", emailVerified: true, createdAt: "1700000000000" }] });
  await move(source("firebase"), q, { prefix: "auth_", input: { users } });
  const mail = inbox();
  const auth = await createAuth({ sql: pgSql(db as never), issuer: "https://x.example/auth", keys: await keysText(), app: "X", email: { send: mail } });
  await auth.startEmail({ email: "ana@example.com" });
  const r = await auth.verifyEmail({ email: "ana@example.com", code: mail.last()!.code });
  assert.ok(r.ok && !r.created, JSON.stringify(r));
});

test("second factors: Better Auth, Firebase, Auth0 and Clerk users with one are counted, and the move stops without --without-mfa", async () => {
  const db = new PGlite();
  await db.exec(`
    create table public."user" (id text primary key, name text, email text, "emailVerified" boolean, image text, "createdAt" timestamptz, "twoFactorEnabled" boolean);
    create table public.account (id text primary key, "userId" text, "providerId" text, "accountId" text, password text);
    create table public."twoFactor" (id text primary key, secret text, "backupCodes" text, "userId" text);
    insert into public."user" values ('Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z', 'Ana', 'ana@example.com', true, null, now(), true),
      ('Bb3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z', 'Bo', 'bo@example.com', true, null, now(), null),
      ('Cb3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z', 'Cy', 'cy@example.com', true, null, now(), false);
    insert into public."twoFactor" values ('t1', 'secret', '[]', 'Bb3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z');
    insert into public.account values ('a1', 'Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z', 'credential', 'Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z', '${betterAuthHash("pw")}');
  `);
  const q = query(db);
  const o = { prefix: "auth_" };
  const ba = await source("better-auth").inspect(q, o);
  assert.equal(ba.mfa, 2, "twoFactorEnabled, or a secret in twoFactor");
  assert.equal(ba.counts.find((c) => c.label === "Second factors")?.count, 2);
  assert.throws(() => source("better-auth").applySql(o), /2 users have a second factor.*--without-mfa/);
  await q(source("better-auth").applySql({ ...o, allowMfaLoss: true }));
  assert.equal((await q("select count(*) as n from public.auth_users")).rows[0]!.n, "3");

  const files: [string, string][] = [
    ["firebase", JSON.stringify({ users: [{ localId: "x".repeat(28), email: "b@example.com", emailVerified: true, mfaInfo: [{ mfaEnrollmentId: "e1", phoneInfo: "+15555550100" }] }, { localId: "y".repeat(28), email: "c@example.com", emailVerified: true, mfaInfo: [] }] })],
    ["auth0", JSON.stringify({ user_id: "auth0|1", email: "c@example.com", email_verified: true, multifactor: ["guardian"], identities: [{ provider: "auth0", user_id: "1" }] })],
    ["clerk", "id,primary_email_address,verified_email_addresses,totp_secret\nuser_1,d@example.com,d@example.com,JBSWY3DPEHPK3PXP\nuser_2,e@example.com,e@example.com,\n"],
  ];
  for (const [id, users] of files) {
    const fresh = query(new PGlite());
    const fo = { prefix: "auth_", input: { users } };
    const r = await source(id).inspect(fresh, fo);
    assert.equal(r.mfa, 1, id);
    assert.throws(() => source(id).applySql(fo), /a second factor/, id);
    assert.doesNotThrow(() => source(id).applySql({ ...fo, allowMfaLoss: true }), id);
  }
});

test("Better Auth's admin plugin: a user banned for good or until later is left out and counted; a ban that ended isn't", async () => {
  const db = new PGlite();
  await db.exec(`
    create table public."user" (id text primary key, name text, email text, "emailVerified" boolean, image text, "createdAt" timestamptz, banned boolean, "banReason" text, "banExpires" timestamptz);
    create table public.account (id text primary key, "userId" text references public."user"(id), "providerId" text, "accountId" text, password text);
    insert into public."user" values ('Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z', 'Spammer', 'spam@example.com', true, null, now(), true, 'abuse', null),
      ('Bb3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z', 'Later', 'later@example.com', true, null, now(), true, 'cool off', now() + interval '1 day'),
      ('Cb3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z', 'Over', 'over@example.com', true, null, now(), true, 'cool off', now() - interval '1 day'),
      ('Db3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z', 'Fine', 'fine@example.com', true, null, now(), null, null, null);
    insert into public.account values ('a1', 'Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z', 'credential', 'Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z', '${betterAuthHash("pw-of-banned")}');
  `);
  const q = query(db);
  const { report } = await move(source("better-auth"), q, { prefix: "auth_" });
  assert.equal(report.counts.find((c) => c.label === "Banned")?.count, 2);
  assert.equal(report.counts.find((c) => c.label === "Users")?.count, 2);
  assert.deepEqual((await q("select email from public.auth_users order by email")).rows.map((r) => r.email), ["fine@example.com", "over@example.com"]);
  const auth = await createAuth({ sql: pgSql(db as never), issuer: "https://x.example/auth", keys: await keysText(), app: "X", passwords: {} });
  assert.deepEqual(await auth.signInWithPassword({ email: "spam@example.com", password: "pw-of-banned" }), { ok: false, reason: "invalid_credentials" });
});

test("a name with backslashes and quotes moves as it is, standard_conforming_strings on or off, and runs nothing", async () => {
  for (const scs of ["on", "off"]) {
    const db = new PGlite();
    await db.exec(`set standard_conforming_strings = ${scs};`);
    const name = "\\', null, 0, null, false, null); create table public.pwned (x int); --";
    const users = JSON.stringify({ users: [
      { localId: "a".repeat(28), email: "a@example.com", emailVerified: true, createdAt: "1" },
      { localId: "b".repeat(28), displayName: name, phoneNumber: "+59899111222", createdAt: "2" },
      { localId: "c".repeat(28), displayName: "C:\\path\\n O'Brien", phoneNumber: "+59899111223", createdAt: "3" },
    ] });
    const q = query(db);
    await move(source("firebase"), q, { prefix: "auth_", input: { users } });
    assert.equal((await q("select to_regclass('public.pwned')::text as t")).rows[0]!.t, null, scs);
    assert.deepEqual((await q("select name from public.auth_users where name is not null order by created_at")).rows.map((r) => r.name), [name, "C:\\path\\n O'Brien"], scs);
  }
});

test("a big export moves in parts (5,000 rows each at most), one transaction: no one huge query", async () => {
  const users = JSON.stringify({ users: Array.from({ length: 5_500 }, (_, i) => ({ localId: `u${String(i).padStart(27, "0")}`, email: `u${i}@example.com`, emailVerified: true, createdAt: String(1_700_000_000_000 + i), providerUserInfo: [{ providerId: "google.com", rawId: `g${i}` }] })) });
  const db = new PGlite();
  const q = query(db);
  const o = { prefix: "auth_", input: { users } };
  const s = source("firebase");
  assert.equal((await s.inspect(q, o)).blocked, undefined);
  const parts = moveParts(s.applySql(o));
  assert.ok(parts.length >= 6, `${parts.length} parts`);
  assert.match(parts[0]!, /^-- direct-auth: moving users[\s\S]*begin;/);
  assert.match(parts.at(-1)!, /commit;\s*$/);
  for (const part of parts) assert.ok((part.match(/^  \(/gm) ?? []).length <= 5000, "rows in one part");
  for (const part of parts) await q(part);
  for (const c of await s.verify(q, o)) assert.ok(c.ok, `${c.label}: ${c.detail}`);
  assert.equal((await q("select count(*) as n from public.auth_identities where provider = 'google'")).rows[0]!.n, "5500");
});

test("exports: a byte order mark is read past; a file that doesn't parse says the line, never its text", async () => {
  const json = JSON.stringify({ users: [{ localId: "a".repeat(28), email: "a@example.com", emailVerified: true }] });
  assert.equal(readFirebase("\uFEFF" + json, undefined).accounts.length, 1);
  assert.equal(checkExport("firebase", "\uFEFF" + json), undefined);
  const broken = '{"users": [\n{"email": "secret@example.com", "passwordHash": "c2VjcmV0aGFzaA==" oops}]}';
  const said = checkExport("firebase", broken)!;
  assert.match(said, /isn't valid JSON \(line 2\)/);
  assert.ok(!/secret|c2Vj|oops/.test(said), said);
  const blocked = (await source("firebase").inspect(query(new PGlite()), { prefix: "auth_", input: { users: broken } })).blocked!;
  assert.ok(!/secret|c2Vj|oops/.test(blocked), blocked);
  assert.throws(() => readAuth0('{"user_id": "auth0|1"}\n{"user_id": "auth0|2", "email": "secret@example.com" x}', undefined), (e: Error) => /line 2/.test(e.message) && !/secret/.test(e.message));
  assert.ok(!/secret/.test(checkExport("clerk", "\u0000secret@example.com") ?? ""));
});

test("Auth0's hashes by address only in the user's own connection, and only for an address both call verified", () => {
  const user = (id: string, email: string, verified = true, connection = "Username-Password-Authentication") =>
    JSON.stringify({ user_id: `auth0|${id}`, email, email_verified: verified, identities: [{ provider: "auth0", user_id: id, connection }] });
  const users = [user("1", "ana@example.com"), user("2", "bo@example.com", true, "Other-DB"), user("3", "cy@example.com", false)].join("\n");
  const hash = "$2b$10$U4C0ZY8OG8y41F9LusfKyu3HRMBL0rCZcKBVsXhgr.n8Ou6FPhzO2";
  const hashes = [
    { email: "ana@example.com", email_verified: true, connection: "Username-Password-Authentication", passwordHash: hash },
    { email: "bo@example.com", email_verified: true, connection: "Username-Password-Authentication", passwordHash: hash },
    { email: "cy@example.com", connection: "Username-Password-Authentication", passwordHash: hash },
  ].map((h) => JSON.stringify(h)).join("\n");
  const r = readAuth0(users, hashes, { keepUnprovenPasswords: true });
  assert.deepEqual(r.accounts.map((a) => [a.sourceId, !!a.password]), [["auth0|1", true], ["auth0|2", false], ["auth0|3", false]]);
});

/** Clerk's dashboard export, as Clerk's migration tool's sample has it (an older header, without created_at). */
const clerkCsv = `# Password for users with passwords: not a real one
id,first_name,last_name,username,primary_email_address,primary_phone_number,verified_email_addresses,unverified_email_addresses,verified_phone_numbers,unverified_phone_numbers,totp_secret,password_digest,password_hasher
user_2YDryYFVMM1W1plDDKz7Gzf4we6,Jane,Doe,,jane.doe@test.com,,jane.doe@test.com,,,,,$2b$10$U4C0ZY8OG8y41F9LusfKyu3HRMBL0rCZcKBVsXhgr.n8Ou6FPhzO2,bcrypt
user_2ZZCgLE7kJG2CRBxTZ6YUIvzS10,John,Doe,,johndoe@test.com,,johndoe@test.com,,,,,,
user_pipe_email_test,Pipe,Email,pipeemail,primary@test.com,+12125550200,primary@test.com|secondary@test.com,,+12125550200|+12125550201,,,,
user_unverified,"Una, the",Verified,,una@test.com,,,una@test.com,,,,$argon2id$v=19$m=65536$x,argon2id
`;

test("Clerk, its migration tool's sample: the dashboard's CSV, several addresses in a cell, bcrypt digests kept, other hashers not", () => {
  assert.deepEqual(parseCsv('a,b\n"x, ""y""",z\n'), [{ a: 'x, "y"', b: "z" }]);
  const r = readClerk(clerkCsv);
  assert.equal(r.accounts.length, 4);
  const [jane, john, pipe, una] = r.accounts;
  assert.equal(jane!.name, "Jane Doe");
  assert.match(jane!.password!, /^\$2b\$10\$/);
  assert.equal(john!.password, undefined);
  assert.deepEqual(pipe!.emails, ["primary@test.com", "secondary@test.com"]);
  assert.deepEqual(pipe!.phones, ["+12125550200", "+12125550201"]);
  assert.deepEqual([una!.emails, una!.name], [[], "Una, the Verified"]);
  const said = r.counts.map((c) => `${c.label}: ${c.note}`).join("\n");
  assert.match(said, /Other hashes: passwords hashed with argon2id/);
  assert.equal(r.counts.find((c) => c.label === "Unverified only")?.count, 1);
  assert.equal(checkExport("clerk", "a,b\n1,2"), "not Clerk's CSV export: no id and primary_email_address columns");
  assert.equal(checkExport("clerk", clerkCsv), undefined);
});

/**
 * The header of a real export (a Clerk development instance, Settings › User exports, December 2026), with made-up
 * rows: Clerk's own $2a$ digest and an imported $2b$ one, created_at, an unverified second address.
 */
const clerkRealHeader = "id,first_name,last_name,username,primary_email_address,primary_phone_number,verified_email_addresses,unverified_email_addresses,verified_phone_numbers,unverified_phone_numbers,totp_secret,password_digest,password_hasher,created_at";

test("Clerk, its export as it really comes: $2a$ and $2b$ digests sign in and turn PBKDF2, created_at kept, an unverified address left, the bans gap said", async () => {
  const { bcryptHash } = await import("../src/passwords.ts");
  const csv = [
    clerkRealHeader,
    `user_3MxpAAAAAAAAAAAAAAAAAAAAAAA,Ana,,,ana@example.test,,ana@example.test,,,,,${bcryptHash("ana's password", 4)},bcrypt,2026-12-03T12:47:18Z`,
    `user_3MxpBBBBBBBBBBBBBBBBBBBBBBB,Eve,,,eve@example.test,,eve@example.test,eve2@example.test,,,,${bcryptHash("eve's password", 4)},bcrypt,2026-12-03T12:47:28Z`,
    `user_3MxpCCCCCCCCCCCCCCCCCCCCCCC,Cam,,,cam@example.test,,cam@example.test,,,,,${bcryptHash("cam's password", 4).replace(/^\$2a\$/, "$2b$")},bcrypt,2026-12-03T12:47:36Z`,
    "",
  ].join("\n");
  assert.equal(checkExport("clerk", csv), undefined);
  const db = new PGlite();
  const q = query(db);
  const { report } = await move(source("clerk"), q, { prefix: "auth_", input: { users: csv } });
  assert.match(report.notes.join("\n"), /doesn't say who is banned/);
  assert.equal(report.counts.find((c) => c.label === "Password hashes")?.count, 3);
  const auth = await createAuth({ sql: pgSql(db as never), issuer: "https://x.example/auth", keys: await keysText(), app: "X", passwords: {} });
  for (const who of ["ana", "eve", "cam"]) {
    assert.deepEqual(await auth.signInWithPassword({ email: `${who}@example.test`, password: "wrong" }), { ok: false, reason: "invalid_credentials" });
    assert.ok((await auth.signInWithPassword({ email: `${who}@example.test`, password: `${who}'s password` })).ok, who);
  }
  assert.deepEqual((await q("select source_id, left(password_hash, 15) as kind, created_at from public.auth_users order by created_at")).rows, [
    { source_id: "user_3MxpAAAAAAAAAAAAAAAAAAAAAAA", kind: "$pbkdf2-sha256$", created_at: String(Date.UTC(2026, 11, 3, 12, 47, 18)) },
    { source_id: "user_3MxpBBBBBBBBBBBBBBBBBBBBBBB", kind: "$pbkdf2-sha256$", created_at: String(Date.UTC(2026, 11, 3, 12, 47, 28)) },
    { source_id: "user_3MxpCCCCCCCCCCCCCCCCCCCCCCC", kind: "$pbkdf2-sha256$", created_at: String(Date.UTC(2026, 11, 3, 12, 47, 36)) },
  ]);
  assert.equal((await q("select count(*) as n from public.auth_identities where subject like 'eve2%'")).rows[0]!.n, "0", "Eve's unverified address stays behind");
});

test("Clerk, moved: a second address is a way in too; Jane's bcrypt digest signs in", async () => {
  const db = new PGlite();
  const q = query(db);
  // Jane's digest is the sample's; give her one of a known password.
  const { bcryptHash } = await import("../src/passwords.ts");
  const csv = clerkCsv.replace("$2b$10$U4C0ZY8OG8y41F9LusfKyu3HRMBL0rCZcKBVsXhgr.n8Ou6FPhzO2", bcryptHash("jane's password", 4).replace(/^\$2a\$/, "$2b$"));
  await move(source("clerk"), q, { prefix: "auth_", input: { users: csv } });
  const auth = await createAuth({ sql: pgSql(db as never), issuer: "https://x.example/auth", keys: await keysText(), app: "X", passwords: {} });
  assert.ok((await auth.signInWithPassword({ email: "jane.doe@test.com", password: "jane's password" })).ok);
  assert.deepEqual(
    (await q("select i.provider, i.subject from public.auth_identities i join public.auth_users u on u.id = i.user_id where u.source_id = 'user_pipe_email_test' order by 1, 2")).rows,
    [
      { provider: "email", subject: "primary@test.com" },
      { provider: "email", subject: "secondary@test.com" },
      { provider: "phone", subject: "+12125550200" },
      { provider: "phone", subject: "+12125550201" },
    ],
  );
});

/**
 * The shape of a real export (an Auth0 tenant's users-exports job, format json, December 2026), with made-up users:
 * a field that is empty isn't there, identities carry profileData, database users are `auth0|<hex>`.
 */
const auth0Real = (who: string, hex: string, more: Record<string, unknown> = {}) =>
  JSON.stringify({
    user_id: `auth0|${hex}`,
    email: `${who}@example.test`,
    email_verified: true,
    name: who[0]!.toUpperCase() + who.slice(1),
    identities: [{ profileData: { email: `${who}@example.test`, email_verified: more.email_verified ?? true, name: who }, connection: "Username-Password-Authentication", user_id: hex, provider: "auth0", isSocial: false }],
    ...more,
    created_at: "2026-12-03T12:50:01.123Z",
  });
const auth0RealExport = [
  auth0Real("ana", "65f0aa0000000000000000a1"),
  auth0Real("bob", "65f0aa0000000000000000b2", { email_verified: false }),
  auth0Real("cal", "65f0aa0000000000000000c3", { blocked: true }),
  auth0Real("dan", "65f0aa0000000000000000d4", { last_login: "2026-12-03T13:00:00.000Z" }),
].join("\n");

test("Auth0, its export as it really comes: database users sign in with an email code as the same user, an unverified address stays behind, the blocked are left out and counted", async () => {
  assert.equal(checkExport("auth0", auth0RealExport), undefined);
  const db = new PGlite();
  const q = query(db);
  const { report } = await move(source("auth0"), q, { prefix: "auth_", input: { users: auth0RealExport } });
  const count = (label: string) => report.counts.find((c) => c.label === label)?.count;
  assert.deepEqual([count("Users"), count("Blocked"), count("Unverified"), count("No way in"), count("Password hashes")], [3, 1, 1, 1, 0]);
  const mail = inbox();
  const auth = await createAuth({ sql: pgSql(db as never), issuer: "https://x.example/auth", keys: await keysText(), app: "X", email: { send: mail } });
  for (const who of ["ana", "dan"]) {
    const moved = (await q(`select id from public.auth_users where source_id = 'auth0|${who === "ana" ? "65f0aa0000000000000000a1" : "65f0aa0000000000000000d4"}'`)).rows[0]!.id;
    assert.deepEqual(await auth.startEmail({ email: `${who}@example.test` }), { ok: true });
    const r = await auth.verifyEmail({ email: `${who}@example.test`, code: mail.last()!.code });
    assert.ok(r.ok && r.user.id === moved, who);
  }
  assert.deepEqual((await q("select source_id, email, last_sign_in_at is not null as signed_in_before from public.auth_users where name in ('Bob', 'Dan') order by name")).rows, [
    { source_id: "auth0|65f0aa0000000000000000b2", email: null, signed_in_before: "f" },
    { source_id: "auth0|65f0aa0000000000000000d4", email: "dan@example.test", signed_in_before: "t" },
  ]);
  assert.equal((await q("select count(*) as n from public.auth_identities where subject like 'bob@%'")).rows[0]!.n, "0", "Bob's unverified address stays behind");
  assert.equal((await q("select count(*) as n from public.auth_users where source_id like '%65f0aa0000000000000000c3%'")).rows[0]!.n, "0", "Cal, blocked, is left out");
  const withMfa = auth0RealExport + "\n" + auth0Real("eli", "65f0aa0000000000000000e5", { multifactor: ["guardian"] });
  assert.equal(readAuth0(withMfa, undefined).accounts.find((a) => a.name === "Eli")?.mfa, true);
});

/** Auth0's export (NDJSON), its documented fields and social users; the Google user is Auth0's own sample. */
const auth0Export = [
  { user_id: "google-oauth2|103547991597142817347", email: "johnfoo@gmail.com", email_verified: true, name: "John Foo", picture: "https://lh3.googleusercontent.com/x/photo.jpg", created_at: "2023-01-02T03:04:05.000Z", identities: [{ provider: "google-oauth2", user_id: "103547991597142817347", connection: "google-oauth2", isSocial: true }] },
  { user_id: "auth0|5f7c8ec7c33c6c004bbafe82", email: "ana@example.com", email_verified: true, created_at: "2022-01-02T03:04:05.000Z", identities: [{ provider: "auth0", user_id: "5f7c8ec7c33c6c004bbafe82", connection: "Username-Password-Authentication", isSocial: false }] },
  { user_id: "auth0|6a7c8ec7c33c6c004bbafe83", email: "bo@example.com", email_verified: false, identities: [{ provider: "auth0", user_id: "6a7c8ec7c33c6c004bbafe83", connection: "Username-Password-Authentication", isSocial: false }] },
  { user_id: "sms|5f7c8ec7c33c6c004bbafe84", phone_number: "+14155550100", phone_verified: true, identities: [{ provider: "sms", user_id: "5f7c8ec7c33c6c004bbafe84", connection: "sms", isSocial: false }] },
  { user_id: "github|583231", email: "octo@example.com", email_verified: true, identities: [{ provider: "github", user_id: 583231, connection: "github", isSocial: true }] },
  { user_id: "windowslive|abc", email: "w@example.com", email_verified: true, blocked: true, identities: [{ provider: "windowslive", user_id: "abc", connection: "windowslive", isSocial: true }] },
].map((u) => JSON.stringify(u)).join("\n");

test("Auth0, social and SMS users as documented: Google and GitHub by their ids, database users without a password unless the hashes file has it", async () => {
  const r = readAuth0(auth0Export, undefined);
  assert.equal(r.accounts.length, 5, "the blocked one stays");
  const [google, ana, bo, sms, github] = r.accounts;
  assert.deepEqual(google!.identities, [{ provider: "google", subject: "103547991597142817347", email: "johnfoo@gmail.com" }]);
  assert.deepEqual([ana!.emails, ana!.password], [["ana@example.com"], undefined]);
  assert.deepEqual(bo!.emails, [], "never verified");
  assert.deepEqual(sms!.phones, ["+14155550100"]);
  assert.deepEqual(github!.identities.map((i) => `${i.provider}:${i.subject}`), ["github:583231"]);
  assert.equal(r.counts.find((c) => c.label === "No password")?.count, 1);
  // The hashes file, by id or by address.
  const { bcryptHash } = await import("../src/passwords.ts");
  const hash = bcryptHash("ana's password", 4);
  const hashes = `${JSON.stringify({ _id: { $oid: "5f7c8ec7c33c6c004bbafe82" }, email: "ana@example.com", passwordHash: hash })}\n`;
  assert.equal(readAuth0(auth0Export, hashes).accounts[1]!.password, hash);
  assert.equal(readAuth0(auth0Export, JSON.stringify([{ email: "ANA@example.com", password_hash: hash }])).accounts[1]!.password, hash);
  assert.equal(checkExport("auth0-hashes", '{"email":"a@b.c","passwordHash":"plain"}'), "no bcrypt hashes in it (passwordHash or password_hash, $2a$/$2b$)");

  const db = new PGlite();
  const q = query(db);
  await move(source("auth0"), q, { prefix: "auth_", input: { users: auth0Export, hashes } });
  const auth = await createAuth({ sql: pgSql(db as never), issuer: "https://x.example/auth", keys: await keysText(), app: "X", passwords: {} });
  const signed = await auth.signInWithPassword({ email: "ana@example.com", password: "ana's password" });
  assert.ok(signed.ok);
  assert.equal((await q(`select source_id from public.auth_users where id = '${signed.ok && signed.user.id}'`)).rows[0]!.source_id, "auth0|5f7c8ec7c33c6c004bbafe82");
});

/** Auth.js's pg adapter schema, as its docs give it (integer ids), and an app table pointing at users. */
const AUTHJS = `
create table verification_token (identifier text not null, expires timestamptz not null, token text not null, primary key (identifier, token));
create table accounts (id serial, "userId" integer not null, type varchar(255) not null, provider varchar(255) not null, "providerAccountId" varchar(255) not null,
  refresh_token text, access_token text, expires_at bigint, id_token text, scope text, session_state text, token_type text, primary key (id));
create table sessions (id serial, "userId" integer not null, expires timestamptz not null, "sessionToken" varchar(255) not null, primary key (id));
create table users (id serial, name varchar(255), email varchar(255), "emailVerified" timestamptz, image text, primary key (id));
create table notes (id serial primary key, owner integer references users (id), body text);
insert into users (name, email, "emailVerified", image) values
  ('Ana', 'ana@example.com', now(), 'https://example.com/ana.png'),
  ('Bo', 'bo@example.com', null, null),
  (null, 'cy@example.com', now(), null);
insert into accounts ("userId", type, provider, "providerAccountId", access_token) values
  (1, 'oauth', 'google', '1098765', 'ya29.secret'),
  (2, 'oauth', 'github', '583231', 'gho_secret'),
  (2, 'oauth', 'discord', '42', null),
  (3, 'email', 'nodemailer', 'cy@example.com', null);
insert into notes (owner, body) values (1, 'hello');
`;

test("Auth.js: its tables read where they are (integer ids get UUIDs), the app's key on users named with the mapping", async () => {
  const db = new PGlite();
  await db.exec(AUTHJS);
  const q = query(db);
  const { report } = await move(source("authjs"), q, { prefix: "auth_" });
  const counts = Object.fromEntries(report.counts.map((c) => [c.label, c.count]));
  assert.deepEqual([counts.Users, counts.Google, counts.GitHub, counts.Email, counts["New ids"]], [3, 1, 1, 2, 3]);
  assert.match(report.counts.map((c) => c.note).join("\n"), /discord/);
  assert.deepEqual(report.attention.map((a) => a.name), ["notes.owner"]);
  assert.match(report.attention[0]!.todo, /source_id/);
  const rows = (await q("select source_id, email from public.auth_users order by source_id")).rows;
  assert.deepEqual(rows, [{ source_id: "1", email: "ana@example.com" }, { source_id: "2", email: null }, { source_id: "3", email: "cy@example.com" }]);
  assert.doesNotMatch(JSON.stringify((await q("select * from public.auth_identities")).rows), /secret/, "no provider token comes over");
});

/** Better Auth's core tables as its CLI makes them on Postgres (camelCase), with the anonymous and phone plugins. */
const BETTER_AUTH = (hash: string) => `
create table "user" (id text primary key, name text not null, email text not null unique, "emailVerified" boolean not null, image text,
  "createdAt" timestamptz not null default now(), "updatedAt" timestamptz not null default now(), "isAnonymous" boolean default false,
  "phoneNumber" text, "phoneNumberVerified" boolean);
create table account (id text primary key, "accountId" text not null, "providerId" text not null, "userId" text not null references "user" (id) on delete cascade,
  "accessToken" text, "refreshToken" text, "idToken" text, "accessTokenExpiresAt" timestamptz, "refreshTokenExpiresAt" timestamptz, scope text, password text,
  "createdAt" timestamptz not null default now(), "updatedAt" timestamptz not null default now());
create table session (id text primary key, "expiresAt" timestamptz not null, token text not null unique, "userId" text not null references "user" (id));
insert into "user" (id, name, email, "emailVerified", "isAnonymous", "phoneNumber", "phoneNumberVerified", "createdAt") values
  ('Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z', 'Ana', 'ana@example.com', true, false, '+59899123456', true, '2024-01-01'),
  ('0b0e7f46-8a1b-4c3d-9e5f-1a2b3c4d5e6f', 'Bo', 'bo@example.com', false, false, null, null, '2024-01-02'),
  ('anonUser000000000000000000000000', 'Anonymous', 'temp-123@anon.example.com', false, true, null, null, '2024-01-03');
insert into account (id, "accountId", "providerId", "userId", password) values
  ('a1', 'Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z', 'credential', 'Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z', '${hash}'),
  ('a2', '001234.abcd.0001', 'apple', 'Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z', null),
  ('a3', '0b0e7f46-8a1b-4c3d-9e5f-1a2b3c4d5e6f', 'credential', '0b0e7f46-8a1b-4c3d-9e5f-1a2b3c4d5e6f', '${hash}');
`;

test("Better Auth: its scrypt passwords sign in, a UUID id stays, anonymous users are guests, unverified addresses stay behind", async () => {
  const db = new PGlite();
  await db.exec(BETTER_AUTH(betterAuthHash("ana's password")));
  const q = query(db);
  const { report } = await move(source("better-auth"), q, { prefix: "auth_" });
  const counts = Object.fromEntries(report.counts.map((c) => [c.label, c.count]));
  assert.deepEqual([counts.Users, counts["Sign in with Apple"], counts["Password hashes"], counts["Guests (anonymous)"], counts["New ids"]], [3, 1, 1, 1, 2]);
  assert.equal((await q("select id from public.auth_users where source_id = '0b0e7f46-8a1b-4c3d-9e5f-1a2b3c4d5e6f'")).rows[0]!.id, "0b0e7f46-8a1b-4c3d-9e5f-1a2b3c4d5e6f");
  assert.deepEqual((await q("select email, is_guest from public.auth_users where source_id = 'anonUser000000000000000000000000'")).rows[0], { email: null, is_guest: "1" });
  assert.equal((await q("select phone from public.auth_users where source_id = 'Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z'")).rows[0]!.phone, "+59899123456");
  const auth = await createAuth({ sql: pgSql(db as never), issuer: "https://x.example/auth", keys: await keysText(), app: "X", passwords: {} });
  assert.ok((await auth.signInWithPassword({ email: "ana@example.com", password: "ana's password" })).ok);
  assert.deepEqual(await auth.signInWithPassword({ email: "bo@example.com", password: "ana's password" }), { ok: false, reason: "invalid_credentials" }, "Bo never verified it");
});

test("the readers' sources share the four steps: a move into tables the server made keeps its users, and the way back takes only the moved", async () => {
  const db = new PGlite();
  const auth = await createAuth({ sql: pgSql(db as never), issuer: "https://x.example/auth", keys: await keysText(), app: "X", guests: {} });
  const early = await auth.signInAsGuest();
  assert.ok(early.ok);
  await db.exec(`update public.auth_users set email = 'ana@example.com' where id = '${early.ok && early.user.id}'`);
  const q = query(db);
  const o = { prefix: "auth_", input: { users: firebaseExport, firebase: FIREBASE } };
  const report = await source("firebase").inspect(q, o);
  assert.equal(report.existing, true);
  assert.equal(report.counts.find((c) => c.label === "Here already")?.count, 1);
  const back = source("firebase").rollbackSql(report, o);
  assert.doesNotMatch(back, /drop table/);
  const r = await q(source("firebase").applySql(o));
  assert.ok(r.notices.some((n) => /shared: 1 addresses/.test(n)));
  assert.equal((await source("firebase").verify(q, o)).find((c) => c.label === "Shared")?.ok, false, "two accounts of one person: the check says so");
  await q(back);
  assert.deepEqual((await q("select id from public.auth_users")).rows.map((x) => x.id), [early.ok && early.user.id]);
});
