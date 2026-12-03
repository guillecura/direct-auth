import { test } from "node:test";
import assert from "node:assert/strict";
import { PGlite } from "@electric-sql/pglite";

import { maskId, supabaseRef, supabaseSource, type Query } from "../src/migrate.ts";
import { createAuth } from "../src/auth.ts";
import { pgSql } from "../src/stores/postgres.ts";
import { supabasePendingSql } from "../src/supabase.ts";
import { keysText } from "./helpers.ts";
import { SUPABASE } from "./supabase-fixture.ts";

/** PGlite as the wire protocol answers: every value as text, booleans as t and f. */
function query(db: PGlite): Query {
  const text = (v: unknown) => (v === null || v === undefined ? null : typeof v === "boolean" ? (v ? "t" : "f") : v instanceof Date ? v.toISOString() : typeof v === "object" ? JSON.stringify(v) : String(v));
  return async (sql) => {
    const notices: string[] = [];
    const results = await db.exec(sql, { onNotice: (n: { message: string }) => notices.push(n.message) } as never);
    const last = results.at(-1);
    return { rows: (last?.rows ?? []).map((r) => Object.fromEntries(Object.entries(r).map(([k, v]) => [k, text(v)]))), notices };
  };
}

const EXTRA = `
create or replace function auth.uid() returns uuid language sql as $$ select null::uuid $$;
create or replace function auth.jwt() returns jsonb language sql as $$ select '{}'::jsonb $$;
create function public.profile_email(uid uuid) returns text language sql as $$ select email from auth.users where id = uid $$;
create function public.is_admin() returns boolean language sql as $$ select coalesce((auth.jwt() -> 'app_metadata' ->> 'admin')::boolean, false) $$;
create schema if not exists storage;
create table storage.objects (id uuid primary key default gen_random_uuid(), owner uuid, owner_id text);
insert into storage.objects (owner, owner_id) values ('11111111-1111-4111-8111-111111111111', '11111111-1111-4111-8111-111111111111');
create view public.people as select id, email from auth.users;
alter table public.profiles enable row level security;
create policy own on public.profiles using (id = auth.uid());
insert into auth.identities (user_id, provider, provider_id, identity_data, created_at) values
  ('22222222-2222-4222-8222-222222222222', 'github', '777', '{}', now()),
  ('22222222-2222-4222-8222-222222222222', 'discord', '888', '{}', now());
`;

test("migrate, Supabase: the dry run counts and names what needs a hand, without an address", async () => {
  const db = new PGlite();
  await db.exec(SUPABASE + EXTRA);
  const r = await supabaseSource.inspect(query(db), { prefix: "auth_" });
  assert.equal(r.blocked, undefined);
  assert.equal(r.existing, false);
  const counts = Object.fromEntries(r.counts.map((c) => [c.label, c.count]));
  assert.equal(counts.Users, 4);
  assert.equal(counts["Sign in with Apple"], 1);
  assert.equal(counts.Email, 1);
  assert.equal(counts["Guests (anonymous)"], 1);
  assert.equal(counts["Password hashes"], 1);
  assert.equal(counts.Passkeys, 1);
  assert.equal(counts.Banned, 1);
  assert.equal(counts.GitHub, 1);
  assert.ok(r.counts.find((c) => c.label === "discord")?.warn);
  const names = r.attention.map((a) => `${a.kind}: ${a.name}`);
  assert.ok(names.includes("foreign key: public.profiles.id"));
  assert.ok(names.some((x) => x.startsWith("trigger: on_auth_user_created")));
  assert.ok(names.includes("function: public.profile_email()"));
  assert.ok(names.includes("claim: public.is_admin()"));
  assert.ok(names.includes("view: public.people"));
  assert.ok(r.notes.some((x) => x.includes("1 policy reads auth.uid()")));
  assert.ok(r.notes.some((x) => x.startsWith("Storage: 1 objects")));
  assert.ok(!JSON.stringify(r).includes("@example.com"), "no address in the report");
  assert.deepEqual(r.has, { guests: true, passwords: true, passkeys: true });
});

test("migrate, Supabase: apply, verify, refused a second time, roll back, apply again", async () => {
  const db = new PGlite();
  await db.exec(SUPABASE + EXTRA);
  const q = query(db);
  const o = { prefix: "auth_" };
  const report = await supabaseSource.inspect(q, o);
  const rollback = supabaseSource.rollbackSql(report, o);
  assert.match(rollback, /add constraint profiles_id_fkey FOREIGN KEY \(id\) REFERENCES auth\.users\(id\) ON DELETE CASCADE not valid;/);
  assert.match(rollback, /drop table if exists public\.auth_users cascade/);

  const applied = await q(supabaseSource.applySql(o));
  assert.ok(applied.notices.some((x) => x.includes("moved: public.profiles.id")));
  assert.ok(applied.notices.some((x) => /trigger on auth\.users: on_auth_user_created/.test(x)));
  const checks = await supabaseSource.verify(q, o);
  for (const c of checks) assert.ok(c.ok, `${c.label}: ${c.detail}`);
  assert.match(checks.find((c) => c.label === "Sample")!.detail, /^[0-9a-f]{4}…[0-9a-f]{4}/);
  assert.equal(checks.find((c) => c.label === "Foreign keys")!.detail, "1 on public.auth_users, none left on auth.users");

  // Once: the dry run says so, and the script itself refuses, changing nothing.
  assert.match((await supabaseSource.inspect(q, o)).blocked!, /moved here already: the move runs once/);
  await assert.rejects(q(supabaseSource.applySql(o)), /moved here already: it runs once/);
  await q("rollback");
  assert.equal((await q("select count(*) as n from public.auth_users")).rows[0]!.n, "4");
  assert.deepEqual((await q("select provider, subject from public.auth_identities where provider in ('github', 'discord')")).rows, [{ provider: "github", subject: "777" }], "GitHub comes over by its numeric id");

  await q(rollback);
  assert.equal((await q("select to_regclass('public.auth_users') as t")).rows[0]!.t, null);
  assert.equal((await q("select confrelid::regclass::text as r from pg_constraint where conrelid = 'public.profiles'::regclass and contype = 'f'")).rows[0]!.r, "auth.users");

  // And once more, from the start: the same as the first time.
  const again = await supabaseSource.inspect(q, o);
  assert.equal(again.existing, false);
  await q(supabaseSource.applySql(o));
  for (const c of await supabaseSource.verify(q, o)) assert.ok(c.ok, `${c.label}: ${c.detail}`);
});

test("migrate, Supabase: with direct-auth's tables there already (the server started first), the way back keeps them and takes the moved users out", async () => {
  const db = new PGlite();
  await db.exec(SUPABASE + EXTRA + supabasePendingSql());
  const auth = await createAuth({ sql: pgSql(db as never), issuer: "https://x.example/auth", keys: await keysText(), app: "X", guests: {} });
  // Nobody is made while Supabase's users wait to be moved; one made some other way (by hand, say) stays put.
  assert.deepEqual(await auth.signInAsGuest(), { ok: false, reason: "migration_pending" });
  const early = { user: { id: "99999999-9999-4999-8999-999999999999" } };
  await db.exec(`insert into public.auth_users (id, created_at, updated_at, is_guest) values ('${early.user.id}', 0, 0, 1)`);
  const q = query(db);
  const o = { prefix: "auth_" };
  const report = await supabaseSource.inspect(q, o);
  assert.equal(report.existing, true);
  assert.equal(report.blocked, undefined);
  const back = supabaseSource.rollbackSql(report, o);
  assert.doesNotMatch(back, /drop table/);
  await q(supabaseSource.applySql(o));
  for (const c of await supabaseSource.verify(q, o)) assert.ok(c.ok, `${c.label}: ${c.detail}`);
  assert.equal((await q("select count(*) as n from public.auth_users")).rows[0]!.n, "5");
  await q(back);
  assert.deepEqual((await q("select id from public.auth_users")).rows.map((r) => r.id), [early.user.id], "the user made here stays");
  assert.equal((await q("select count(*) as n from public.auth_meta where key = 'supabase_moved'")).rows[0]!.n, "0");
  assert.equal((await q("select count(*) as n from public.auth_meta where key = 'supabase_pending'")).rows[0]!.n, "1", "the way back holds sign-ins again");
  await q(supabaseSource.applySql(o));
  assert.equal((await q("select count(*) as n from public.auth_users")).rows[0]!.n, "5");
});

test("migrate: refuses a table of the same name that isn't direct-auth's, and a database with no auth.users", async () => {
  const db = new PGlite();
  await db.exec("create table public.auth_users (id int)");
  assert.match((await supabaseSource.inspect(query(db), { prefix: "auth_" })).blocked!, /no auth\.users/);
  await db.exec(SUPABASE);
  assert.match((await supabaseSource.inspect(query(db), { prefix: "auth_" })).blocked!, /isn't direct-auth's/);
});

test("ids masked, and a Supabase project's ref from its database URL", () => {
  assert.equal(maskId("11111111-1111-4111-8111-111111111111"), "1111…1111");
  assert.equal(supabaseRef("postgresql://postgres:x@db.abcdefghijklmnopqrst.supabase.co:5432/postgres"), "abcdefghijklmnopqrst");
  assert.equal(supabaseRef("postgresql://postgres.abcdefghijklmnopqrst:x@aws-0-us-east-1.pooler.supabase.com:6543/postgres"), "abcdefghijklmnopqrst");
  assert.equal(supabaseRef("postgresql://postgres:x@localhost:54322/postgres"), undefined);
});

test("migrate: rows of a banned user keep the move going; their key is added NOT VALID and said so", async () => {
  const db = new PGlite();
  await db.exec(SUPABASE + EXTRA + `insert into public.profiles values ('44444444-4444-4444-8444-444444444444', 'banned');`);
  const q = query(db);
  const report = await supabaseSource.inspect(q, { prefix: "auth_" });
  const said = report.attention.find((a) => a.kind === "foreign key" && !a.automatic);
  assert.match(said?.todo ?? "", /^1 row belongs to users left out \(banned or deleted\): the key is added NOT VALID.*validate constraint profiles_id_fkey$/);
  const applied = await q(supabaseSource.applySql({ prefix: "auth_" }));
  assert.ok(applied.notices.some((x) => /not validated: 1 rows belong to users left out/.test(x)));
  const fk = (await q("select convalidated from pg_constraint where conrelid = 'public.profiles'::regclass and contype = 'f'")).rows[0]!;
  assert.equal(fk.convalidated, "f");
  for (const c of await supabaseSource.verify(q, { prefix: "auth_" })) assert.ok(c.ok, `${c.label}: ${c.detail}`);
  // New rows are held to it.
  await assert.rejects(q(`insert into public.profiles values ('99999999-9999-4999-8999-999999999999', 'nobody')`), /violates foreign key/);
});
