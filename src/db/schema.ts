/**
 * The schema, as a list that only grows: each entry runs once, in order, and the count of those that ran is kept in
 * `{meta}`. A change to a table is a new entry, never an edit to one that shipped, and each entry is safe to run twice.
 *
 * Portable on purpose: ids are text (`crypto.randomUUID()`), times are integer milliseconds (`bigint`), flags are
 * integers. A user's id is `uuid` on Postgres (`{uuid}`), so an app's tables that pointed at Supabase's
 * `auth.users(id)` can point at `{users}(id)` with the same ids. Nothing a database needs that SQLite, D1 and Postgres don't all have.
 *
 * `{users}` is one row per person, with the email and phone they signed in with once checked, whether they are a
 * guest (no way to sign in yet), and their password's hash when they have one. `{identities}` is each
 * way they sign in (an Apple or Google account, an address, a number, a passkey): one user, many identities.
 * `{sessions}` is each signed-in device; `{refresh}` the refresh tokens a session has had, hashed, so a stolen one
 * used twice ends the session. `{codes}` the email and SMS codes, hashed. `{limits}` the counters the rate limits keep. `{passkeys}` the
 * passkeys' public keys; `{challenges}` the WebAuthn challenges waiting for an answer; `{guest_claims}` the guests
 * moved from Supabase Auth, by their old refresh token's hash. A user moved from another service keeps its old id in
 * `{users}.source_id`.
 */

import type { Sql } from "./sql.ts";

export type Migration = string | { readonly sqlite?: string; readonly postgres?: string };

export const MIGRATIONS: readonly Migration[] = [
  `create table if not exists {users} (
    id {uuid} primary key,
    email text unique,
    phone text unique,
    name text,
    picture text,
    created_at bigint not null,
    updated_at bigint not null,
    last_sign_in_at bigint
  )`,
  `create table if not exists {identities} (
    id text primary key,
    user_id {uuid} not null references {users} (id) on delete cascade,
    provider text not null,
    subject text not null,
    email text,
    data text,
    created_at bigint not null,
    last_used_at bigint not null,
    unique (provider, subject)
  )`,
  `create index if not exists {identities}_user on {identities} (user_id)`,
  `create table if not exists {sessions} (
    id text primary key,
    user_id {uuid} not null references {users} (id) on delete cascade,
    created_at bigint not null,
    refreshed_at bigint not null,
    expires_at bigint not null,
    revoked_at bigint,
    user_agent text
  )`,
  `create index if not exists {sessions}_user on {sessions} (user_id)`,
  `create table if not exists {refresh} (
    hash text primary key,
    session_id text not null references {sessions} (id) on delete cascade,
    created_at bigint not null,
    used_at bigint,
    uses integer not null default 0
  )`,
  `create index if not exists {refresh}_session on {refresh} (session_id)`,
  `create table if not exists {codes} (
    id text primary key,
    channel text not null check (channel in ('email', 'sms')),
    target text not null,
    hash text not null,
    attempts integer not null default 0,
    created_at bigint not null,
    expires_at bigint not null,
    used_at bigint
  )`,
  `create index if not exists {codes}_target on {codes} (channel, target, created_at)`,
  `create table if not exists {limits} (
    key text primary key,
    count integer not null,
    expires_at bigint not null
  )`,
  `create table if not exists {passkeys} (
    id text primary key,
    user_id {uuid} not null references {users} (id) on delete cascade,
    public_key text not null,
    alg integer not null,
    sign_count bigint not null default 0,
    transports text,
    name text,
    created_at bigint not null,
    last_used_at bigint
  )`,
  `create index if not exists {passkeys}_user on {passkeys} (user_id)`,
  `create table if not exists {challenges} (
    id text primary key,
    kind text not null,
    user_id {uuid},
    challenge text not null,
    expires_at bigint not null
  )`,
  // On Supabase every table in `public` is reachable through its Data API with the anon key. Row level security with
  // no policies shuts that door: only the server's own connection reads and writes them.
  { postgres: `alter table {users} enable row level security` },
  { postgres: `alter table {identities} enable row level security` },
  { postgres: `alter table {sessions} enable row level security` },
  { postgres: `alter table {refresh} enable row level security` },
  { postgres: `alter table {codes} enable row level security` },
  { postgres: `alter table {limits} enable row level security` },
  { postgres: `alter table {passkeys} enable row level security` },
  { postgres: `alter table {challenges} enable row level security` },
  { postgres: `alter table {meta} enable row level security` },
  // Guests (an account made with nothing to sign in with yet) and passwords.
  { sqlite: `alter table {users} add column is_guest integer not null default 0`, postgres: `alter table {users} add column if not exists is_guest integer not null default 0` },
  { sqlite: `alter table {users} add column password_hash text`, postgres: `alter table {users} add column if not exists password_hash text` },
  `create index if not exists {users}_guest on {users} (is_guest, last_sign_in_at)`,
  // Guests moved from Supabase Auth: the hashes of their Supabase refresh tokens, each good once to get back in.
  `create table if not exists {guest_claims} (
    hash text primary key,
    user_id {uuid} not null references {users} (id) on delete cascade,
    expires_at bigint not null
  )`,
  `create index if not exists {guest_claims}_user on {guest_claims} (user_id)`,
  { postgres: `alter table {guest_claims} enable row level security` },
  // Users moved from a service whose ids aren't UUIDs (Firebase, Clerk, Auth0, Auth.js, Better Auth): the old id,
  // for the app's own tables to be mapped with (`select id, source_id from {users}`).
  { sqlite: `alter table {users} add column source_id text`, postgres: `alter table {users} add column if not exists source_id text` },
  `create unique index if not exists {users}_source on {users} (source_id)`,
];

/** Brings a database up to the last entry of `MIGRATIONS`. Safe to call on every start. */
export async function migrate(sql: Sql): Promise<void> {
  await sql.run(`create table if not exists {meta} (key text primary key, value text not null)`);
  const [row] = await sql.all<{ value: string }>(`select value from {meta} where key = 'schema'`);
  const done = row ? Number(row.value) : 0;
  for (let i = done; i < MIGRATIONS.length; i += 1) {
    const m = MIGRATIONS[i]!;
    const statement = (typeof m === "string" ? m : m[sql.dialect])?.replace(/\{uuid\}/g, sql.dialect === "postgres" ? "uuid" : "text");
    const count = [
      `insert into {meta} (key, value) values ('schema', ?) on conflict (key) do update set value = excluded.value`,
      [String(i + 1)],
    ] as const;
    await sql.batch(statement ? [[statement, []], count] : [count]);
  }
}
