import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { gzipSync } from "node:zlib";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PGlite } from "@electric-sql/pglite";

import { bar, migrate, trustIssuer } from "../src/migrate-cli.ts";
import type { Query } from "../src/migrate.ts";
import type { InitIO } from "../src/init.ts";
import { issuerOf } from "../src/init.ts";
import { authFromEnv } from "../src/env.ts";
import { SUPABASE } from "./supabase-fixture.ts";

function query(db: PGlite): Query {
  const text = (v: unknown) => (v === null || v === undefined ? null : typeof v === "boolean" ? (v ? "t" : "f") : v instanceof Date ? v.toISOString() : typeof v === "object" ? JSON.stringify(v) : String(v));
  return async (sql) => {
    const notices: string[] = [];
    const results = await db.exec(sql, { onNotice: (n: { message: string }) => notices.push(n.message) } as never);
    return { rows: (results.at(-1)?.rows ?? []).map((r) => Object.fromEntries(Object.entries(r).map(([k, v]) => [k, text(v)]))), notices };
  };
}

function io(answers: string[]) {
  const said: string[] = [];
  const asked: string[] = [];
  const it: InitIO = {
    ask: async (q) => {
      asked.push(q);
      const a = answers.shift();
      if (a === undefined) throw new Error(`no answer for: ${q}`);
      return a;
    },
    say: (line) => said.push(line),
  };
  return { it, said, asked };
}

const URL_ = "postgresql://postgres.abcdefghijklmnopqrst:hunter2-secret@aws-0-us-east-1.pooler.supabase.com:5432/postgres";

async function setup(t: { after(fn: () => void): void }) {
  const dir = mkdtempSync(join(tmpdir(), "direct-auth-migrate-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const db = new PGlite();
  await db.exec(SUPABASE + `create or replace function auth.uid() returns uuid language sql as $$ select null::uuid $$;`);
  const connect = async () => ({ query: query(db), shown: "postgresql://postgres.abcdefghijklmnopqrst:•••••@aws-0-us-east-1.pooler.supabase.com:5432/postgres", close: async () => {} });
  return { dir, db, connect };
}

test("migrate: dry run only, no user moved, no address or password said; from here sign-ins wait for the move", async (t) => {
  const { dir, db, connect } = await setup(t);
  const a = io([]);
  const code = await migrate(a.it, { from: "supabase", db: URL_, prefix: "auth_", dryRun: true, yes: false, rollbackFile: join(dir, "back.sql"), connect });
  assert.equal(code, 0);
  const said = a.said.join("\n");
  assert.match(said, /━━━━ ━━━━ ──── ────  2 of 4  Dry run/);
  assert.match(said, /^ {2}Users {15}4 {3}of 5 in auth\.users$/m);
  assert.match(said, /Done by the move itself:\n {2}✓ public\.profiles\.id/);
  assert.match(said, /Needs a hand.*\n {2}triggers\n {4}! /);
  assert.match(said, /A dry run \(--dry-run\): no user was moved/);
  assert.match(said, /Until the move, direct-auth makes nobody here \(503 migration_pending\)/);
  assert.ok(!said.includes("hunter2"), "the password isn't said");
  assert.ok(!/@example\.com/.test(said), "no address is said");
  assert.equal((await db.query<{ t: string | null }>(`select to_regclass('public.auth_users') as t`)).rows[0]!.t, null);
  assert.equal(existsSync(join(dir, "back.sql")), false);
  // The one thing it leaves: the note that holds sign-ins until the move (row level security on, as the server has it).
  assert.deepEqual((await db.query<{ key: string }>(`select key from public.auth_meta`)).rows.map((r) => r.key), ["supabase_pending"]);
  assert.equal((await db.query<{ r: boolean }>(`select relrowsecurity as r from pg_class where oid = 'public.auth_meta'::regclass`)).rows[0]!.r, true);
});

test("migrate: the way back written first, a typed yes, moved, checked, the next steps for Supabase", async (t) => {
  const { dir, db, connect } = await setup(t);
  const stop = io(["nope"]);
  assert.equal(await migrate(stop.it, { from: "supabase", db: URL_, prefix: "auth_", dryRun: false, yes: false, rollbackFile: join(dir, "back.sql"), connect }), 0);
  assert.match(stop.said.join("\n"), /Stopped: nothing changed/);
  assert.equal((await db.query<{ t: string | null }>(`select to_regclass('public.auth_users') as t`)).rows[0]!.t, null);
  assert.equal(existsSync(join(dir, "back.sql")), false, "no way back for a move that didn't happen");

  const a = io(["move"]);
  const code = await migrate(a.it, { from: "supabase", db: URL_, prefix: "auth_", dryRun: false, yes: false, rollbackFile: join(dir, "back.sql"), issuer: "https://auth.acme.dev/auth", connect });
  const said = a.said.join("\n");
  assert.equal(code, 0, said);
  // The key was valid: the way back makes it valid again (once no row is of a user only direct-auth has).
  assert.match(
    readFileSync(join(dir, "back.sql"), "utf8"),
    /REFERENCES auth\.users\(id\) ON DELETE CASCADE not valid;\ndo \$\$ begin[\s\S]*validate constraint profiles_id_fkey;[\s\S]*drop table if exists public\.auth_guest_claims cascade;[\s\S]*drop table if exists public\.auth_users cascade;/,
  );
  // The order: Supabase's sign-ins off before the move; the app's new version, and the minimum, after it.
  const moved = said.indexOf("✓ Moved");
  const off = said.lastIndexOf("sign-ins and sign-ups off");
  assert.ok(off < moved && moved < said.lastIndexOf("make it the minimum"), "sign-ins off, move, then the new version");
  assert.match(said, /✓ Shared +no address, number or account split/);
  assert.match(said, /✓ Guest claims +1 guests can get back in/);
  assert.match(said, /claimGuest\(supabaseRefreshToken\) once/);
  assert.match(said, /✓ Moved, in one transaction\./);
  assert.match(said, /✓ Users +all 4 here/);
  assert.match(said, /the foreign key back on auth\.users, direct-auth's tables dropped/);
  assert.match(said, /✓ Sample +[0-9a-f]{4}…[0-9a-f]{4}/);
  assert.match(said, /npx direct-auth supabase-trust --project abcdefghijklmnopqrst --issuer https:\/\/auth\.acme\.dev\/auth/);
  assert.match(said, /PASSWORDS {11}1 /);
  assert.match(said, /GUESTS {14}1 /);
  assert.match(said, /createClient\(url, anonKey, \{ accessToken: \(\) => auth\.accessToken\(\) \}\)/);
  assert.match(said, /Release the new version and make it the minimum/);
  assert.match(said, /revoke Supabase's JWT signing key/);
  assert.ok(!/continueFromSupabase|cutover/.test(said));
  assert.ok(!said.includes("hunter2") && !/@example\.com/.test(said));
  assert.equal((await db.query<{ n: number }>(`select count(*)::int as n from public.auth_users`)).rows[0]!.n, 4);

  // It runs once: a second run is refused at the dry run, and changes nothing.
  const twice = io([]);
  assert.equal(await migrate(twice.it, { from: "supabase", db: URL_, prefix: "auth_", dryRun: false, yes: true, rollbackFile: join(dir, "back2.sql"), connect }), 1);
  assert.match(twice.said.join("\n"), /Can't go ahead: the users were moved here already: the move runs once/);
  assert.equal(existsSync(join(dir, "back2.sql")), false);

  // The rollback file works, and the move runs again after it.
  await db.exec(readFileSync(join(dir, "back.sql"), "utf8"));
  assert.equal((await db.query<{ t: string | null }>(`select to_regclass('public.auth_users') as t`)).rows[0]!.t, null);
  assert.deepEqual(
    (await db.query<{ r: string; v: boolean }>(`select confrelid::regclass::text as r, convalidated as v from pg_constraint where conrelid = 'public.profiles'::regclass and contype = 'f'`)).rows[0],
    { r: "auth.users", v: true },
  );
  // A way back already there is never written over: the move doesn't start.
  const kept = readFileSync(join(dir, "back.sql"), "utf8");
  const over = io([]);
  assert.equal(await migrate(over.it, { from: "supabase", db: URL_, prefix: "auth_", dryRun: false, yes: true, rollbackFile: join(dir, "back.sql"), connect }), 1);
  assert.match(over.said.join("\n"), /back\.sql is there already: give another with --rollback/);
  assert.equal(readFileSync(join(dir, "back.sql"), "utf8"), kept);
  assert.equal((await db.query<{ t: string | null }>(`select to_regclass('public.auth_users') as t`)).rows[0]!.t, null);
  const again = io([]);
  assert.equal(await migrate(again.it, { from: "supabase", db: URL_, prefix: "auth_", dryRun: false, yes: true, rollbackFile: join(dir, "back3.sql"), connect }), 0, again.said.join("\n"));
  assert.equal((await db.query<{ n: number }>(`select count(*)::int as n from public.auth_users`)).rows[0]!.n, 4);
});

test("migrate: a connection that fails says why without the password; an unknown source is refused", async (t) => {
  const { dir } = await setup(t);
  const a = io([]);
  const code = await migrate(a.it, {
    from: "supabase",
    db: URL_,
    prefix: "auth_",
    dryRun: true,
    yes: false,
    rollbackFile: join(dir, "x.sql"),
    connect: async () => {
      throw new Error(`password authentication failed for ${URL_} (hunter2-secret)`);
    },
  });
  assert.equal(code, 1);
  assert.match(a.said.join("\n"), /Couldn't connect: password authentication failed for •••••/);
  assert.ok(!a.said.join("\n").includes("hunter2"));
  // An error reading the database (the dry run's queries) says no more than a connection's does.
  const r = io([]);
  const failing = async () => ({
    shown: "db",
    close: async () => {},
    query: async (): Promise<never> => {
      throw new Error(`permission denied (${URL_}) for 3f2a9c1e-1111-4111-8111-111111111111 ana@example.com`);
    },
  });
  assert.equal(await migrate(r.it, { from: "supabase", db: URL_, prefix: "auth_", dryRun: true, yes: false, connect: failing }), 1);
  const told = r.said.join("\n");
  assert.match(told, /Couldn't read the database: permission denied \(•••••\) for 3f2a…1111 …@…/);
  assert.ok(!told.includes("hunter2") && !told.includes("ana@"));
  const b = io([]);
  assert.equal(await migrate(b.it, { from: "okta", prefix: "auth_", dryRun: true, yes: false, connect: async () => assert.fail() }), 1);
  assert.match(b.said.join("\n"), /--from is supabase, firebase, authjs, better-auth, clerk, auth0; not okta/);
});

test("supabase-trust: what's there read first, the change shown, made after a yes; the token never said", async () => {
  const calls: string[] = [];
  let trusted: string[] = [];
  const f = (async (url: string, init: RequestInit = {}) => {
    calls.push(`${init.method ?? "GET"} ${url} ${new Headers(init.headers).get("authorization") === "Bearer sbp_token_value" ? "ok" : "no"}`);
    if ((init.method ?? "GET") === "GET") return Response.json(trusted.map((u, i) => ({ id: String(i), oidc_issuer_url: u })));
    trusted.push((JSON.parse(String(init.body)) as { oidc_issuer_url: string }).oidc_issuer_url);
    return Response.json({ id: "x" }, { status: 201 });
  }) as unknown as typeof fetch;
  const no = io(["n"]);
  assert.equal(await trustIssuer(no.it, { project: "abcdefghijklmnopqrst", issuer: "https://auth.acme.dev/auth", token: "sbp_token_value", yes: false, f }), 0);
  assert.deepEqual(trusted, []);
  const a = io(["y"]);
  assert.equal(await trustIssuer(a.it, { project: "abcdefghijklmnopqrst", issuer: "https://auth.acme.dev/auth", token: "sbp_token_value", yes: false, f }), 0);
  assert.deepEqual(trusted, ["https://auth.acme.dev/auth"]);
  assert.match(a.said.join("\n"), /\{"oidc_issuer_url":"https:\/\/auth\.acme\.dev\/auth"\}/);
  const again = io([]);
  assert.equal(await trustIssuer(again.it, { project: "abcdefghijklmnopqrst", issuer: "https://auth.acme.dev/auth", token: "sbp_token_value", yes: false, f }), 0);
  assert.match(again.said.join("\n"), /already trusts/);
  assert.ok(calls.every((c) => c.endsWith(" ok") && c.includes("/v1/projects/abcdefghijklmnopqrst/config/auth/third-party-auth")));
  assert.ok(![...no.said, ...a.said, ...again.said].join("\n").includes("sbp_token_value"));
});

test("the sign-in's address: a name gets /auth, a URL stays; Supabase's function path isn't the routes' path", () => {
  assert.equal(issuerOf("auth.acme.dev"), "https://auth.acme.dev/auth");
  assert.equal(issuerOf("Auth.Acme.dev/"), "https://auth.acme.dev/auth");
  assert.equal(issuerOf("https://api.acme.dev/auth/"), "https://api.acme.dev/auth");
  assert.equal(issuerOf("localhost:8787"), "http://localhost:8787/auth");
  assert.equal(issuerOf("http://acme.dev/auth"), undefined);
  assert.equal(issuerOf("not a name"), undefined);
  const base = { DIRECT_AUTH_SIGNING_KEYS: "[]" };
  assert.equal(authFromEnv({ ...base, DIRECT_AUTH_ISSUER: "https://abcdefghijklmnopqrst.supabase.co/functions/v1/auth" }).basePath, "/auth");
  assert.equal(authFromEnv({ ...base, DIRECT_AUTH_ISSUER: "https://auth.acme.dev/auth" }).basePath, "/auth");
  assert.equal(authFromEnv({ ...base, DIRECT_AUTH_ISSUER: "https://acme.dev/api/auth", DIRECT_AUTH_BASE_PATH: "/auth" }).basePath, "/auth");
  assert.equal(authFromEnv({ ...base, DIRECT_AUTH_ISSUER: "https://auth.acme.dev/auth", DIRECT_AUTH_TABLE_PREFIX: "da_" }).tablePrefix, "da_");
  assert.throws(() => authFromEnv({ ...base, DIRECT_AUTH_ISSUER: "https://auth.acme.dev/auth", DIRECT_AUTH_TABLE_PREFIX: "Da-" }), /plain lowercase/);
  assert.equal(bar(1, 4), "━━━━ ──── ──── ────  1 of 4");
  assert.equal(bar(4, 4), "━━━━ ━━━━ ━━━━ ━━━━  4 of 4");
});

test("migrate: a failed move says why with the row's id masked and no address", async (t) => {
  const { dir, connect } = await setup(t);
  const failing = async (url: string) => {
    const c = await connect();
    return {
      ...c,
      query: async (sql: string) => {
        if (/^-- direct-auth: moving users/.test(sql.trimStart())) throw new Error('insert or update on table "profiles" violates foreign key constraint (Key (id)=(aeca469f-32db-4a58-b84a-6475cc3e9589) is not present; email ana@example.com)');
        return c.query(sql);
      },
    };
  };
  const a = io([]);
  assert.equal(await migrate(a.it, { from: "supabase", db: URL_, prefix: "auth_", dryRun: false, yes: true, rollbackFile: join(dir, "r.sql"), connect: failing }), 1);
  const said = a.said.join("\n");
  assert.match(said, /nothing changed \(the transaction rolled back\): .*\(Key \(id\)=\(aeca…9589\)/);
  assert.match(said, /email …@…\)/);
});

test("migrate with no flags: the source from a list, its export asked and checked, the hash key hidden, a typed yes, the id mapping in the next steps", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "direct-auth-migrate-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const { writeFileSync } = await import("node:fs");
  const exportFile = join(dir, "users.json");
  const wrong = join(dir, "wrong.json");
  writeFileSync(wrong, "{}");
  writeFileSync(exportFile, JSON.stringify({ users: [
    { localId: "Uid1PasswordVerified0000000a", email: "ana@example.com", emailVerified: true, passwordHash: "lSrfV15cpx95/sZS2W9c9Kp6i/LVgQNDNC/qzrCnh1SAyZvqmZqAjTdn3aoItz+VHjoZilo78198JAdRuid5lQ==", salt: "42xEC+ixf3L2lw==", createdAt: "1600000000000", providerUserInfo: [{ providerId: "password", rawId: "ana@example.com" }] },
    { localId: "Uid6Anonymous000000000000aaa", createdAt: "1600000005000", providerUserInfo: [] },
  ] }));
  const db = new PGlite();
  const connect = async () => ({ query: query(db), shown: "postgresql://postgres:•••••@localhost:5432/postgres", close: async () => {} });
  const signer = "jxspr8Ki0RYycVU8zykbdLGjFQ3McFUH0uiiTvC8pVMXAn210wjLNmdZJzxUECKbm0QsEmYUSDzZvpjeJ9WmXA==";
  const secrets: string[] = [];
  const a = io(["9", "firebase", join(dir, "nope.json"), wrong, exportFile, "", "", "", "move"]);
  a.it.askSecret = async (q) => {
    secrets.push(q);
    return secrets.length === 1 ? signer : URL_;
  };
  const code = await migrate(a.it, { db: undefined, prefix: "auth_", dryRun: false, yes: false, rollbackFile: join(dir, "back.sql"), issuer: "https://auth.acme.dev/auth", connect });
  const said = a.said.join("\n");
  assert.equal(code, 0, said);
  assert.match(said, /Where are the users now\?\n {2}1 {2}Supabase Auth/);
  assert.match(said, /No such file\./);
  assert.match(said, /not a Firebase export/);
  assert.deepEqual(secrets, ["  base64_signer_key (hidden) [Enter: no passwords]: ", "  Database URL (postgres://…, hidden as you type): "]);
  assert.match(said, /^ {2}Password hashes +1 /m);
  assert.match(said, /select id, source_id from public\.auth_users where source_id is not null;/);
  assert.ok(!said.includes(signer), "the key isn't said");
  assert.ok(!said.includes("hunter2"));
  assert.ok(!/@example\.com/.test(said));
  assert.match(readFileSync(join(dir, "back.sql"), "utf8"), /drop table if exists public\.auth_users cascade/);
});

test("migrate --yes without --from or --file: refused, nothing asked", async () => {
  const a = io([]);
  const connect = async () => {
    throw new Error("not reached");
  };
  assert.equal(await migrate(a.it, { prefix: "auth_", dryRun: false, yes: true, connect }), 1);
  assert.match(a.said.join("\n"), /--from is needed with --yes/);
  assert.equal(await migrate(a.it, { from: "clerk", prefix: "auth_", dryRun: false, yes: true, connect }), 1);
  assert.match(a.said.join("\n"), /--file is needed with --yes/);
});

test("Auth0's export as it downloads (.json.gz) moves without gunzipping it first", async () => {
  const dir = mkdtempSync(join(tmpdir(), "da-auth0-gz-"));
  try {
    const users = [
      { user_id: "auth0|65f0aa0000000000000000a1", email: "ana@example.test", email_verified: true, name: "Ana", identities: [{ profileData: { email: "ana@example.test", email_verified: true, name: "Ana" }, connection: "Username-Password-Authentication", user_id: "65f0aa0000000000000000a1", provider: "auth0", isSocial: false }], created_at: "2026-12-03T12:50:01.123Z" },
      { user_id: "auth0|65f0aa0000000000000000c3", email: "cal@example.test", email_verified: true, name: "Cal", identities: [{ profileData: { email: "cal@example.test", email_verified: true, name: "Cal" }, connection: "Username-Password-Authentication", user_id: "65f0aa0000000000000000c3", provider: "auth0", isSocial: false }], blocked: true, created_at: "2026-12-03T12:50:02.123Z" },
    ];
    const file = join(dir, "users.json.gz");
    writeFileSync(file, gzipSync(users.map((u) => JSON.stringify(u)).join("\n") + "\n"));
    const db = new PGlite();
    const connect = async () => ({ query: query(db), shown: "postgresql://postgres:•••••@localhost:5432/postgres", close: async () => {} });
    const a = io([]);
    const code = await migrate(a.it, { from: "auth0", file, db: "postgres://x", prefix: "auth_", dryRun: false, yes: true, rollbackFile: join(dir, "back.sql"), connect });
    const said = a.said.join("\n");
    assert.equal(code, 0, said);
    assert.match(said, /^ {2}Blocked +1 +left out/m);
    assert.deepEqual((await query(db)("select source_id from public.auth_users")).rows, [{ source_id: "auth0|65f0aa0000000000000000a1" }]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
