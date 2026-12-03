/**
 * Moving a Supabase project's users from Supabase Auth to direct-auth, once, in the same database, with the same ids:
 * one SQL script the owner reads and runs (`npx direct-auth supabase-sql > move.sql`, then the SQL editor or `psql`),
 * or that `direct-auth migrate` runs. It is a hard stop: no Supabase session comes over, so everyone signs in again
 * in the app's new version, and Supabase Auth's sign-ins go off.
 *
 * In one transaction it:
 *
 *   1. refuses a database moved into before (`supabase_moved` or `source_moved` in `{meta}`), and users with a second factor
 *      (`auth.mfa_factors`), which direct-auth doesn't check, unless `allowMfaLoss`;
 *   2. makes direct-auth's tables in `public` (what the server makes on its first start);
 *   3. takes every user Supabase has (not the banned, not the deleted; the anonymous ones as guests) with their
 *      confirmed address and number (not an SSO user's: their identity provider vouched for it, nobody here did),
 *      name, picture, password hash (bcrypt, only with a confirmed address; checked and made PBKDF2 at its first
 *      sign-in; not an address confirmed the moment it signed up, unless `keepUnprovenPasswords`), Apple and Google
 *      identities, passkeys (COSE, turned into a JWK at their first use), and for each guest the hashes of its
 *      Supabase refresh tokens, each good once to get back in (`POST /guest/claim`). An address,
 *      number, Apple, Google or GitHub account two accounts have stays with the older one (or the one here already);
 *   4. points every foreign key on `auth.users(id)` outside Supabase's own schemas at `{users}(id)`, keeping all of
 *      it (`on delete`, `on update`, deferrable);
 *   5. names the app's triggers on `auth.users` (a `handle_new_user`): where they belong now.
 *
 * `auth.uid()` keeps working in the policies once direct-auth is a Third-Party Auth issuer of the project: it reads
 * the access token's `sub`, which is the same id.
 */

import { MIGRATIONS } from "./db/schema.ts";

export interface MoveOptions {
  /** The tables' prefix (`auth_`). */
  prefix?: string;
  /** Move users who have a second factor, which direct-auth doesn't check (they sign in with the first alone). */
  allowMfaLoss?: boolean;
  /**
   * Keep the passwords of email sign-ups whose address was confirmed within seconds of the sign-up (Confirm email
   * off, or the admin API): nobody proved those addresses, so by default they move without the password, and the
   * address's owner gets in with an email code.
   */
  keepUnprovenPasswords?: boolean;
}

/** Who moves: not deleted, not banned now. */
export const ELIGIBLE = (u: string) => `${u}.deleted_at is null and (${u}.banned_until is null or ${u}.banned_until < now())`;

/**
 * A SAML SSO user: GoTrue keeps them apart from the others (an address is unique only among users who aren't), and
 * their address is whatever the tenant's identity provider asserted, marked confirmed.
 */
export const SSO = (u: string) => `coalesce(${u}.is_sso_user, false)`;

/** A user's confirmed address and number, as direct-auth keeps them (an SSO user's are nobody's proof). */
export const EMAIL_OF = (u: string) =>
  `case when ${u}.email_confirmed_at is not null and coalesce(${u}.email, '') <> '' and not ${SSO(u)} then lower(${u}.email) end`;
export const PHONE_OF = (u: string) =>
  `case when ${u}.phone_confirmed_at is not null and coalesce(${u}.phone, '') <> '' and not ${SSO(u)} then '+' || ltrim(${u}.phone, '+') end`;

/** A confirmed address's bcrypt hash, the only kind Supabase Auth makes. */
export const PASSWORD = (u: string) =>
  `case when ${EMAIL_OF(u)} is not null and ${u}.encrypted_password like '$2%' then ${u}.encrypted_password end`;

/**
 * An email sign-up whose address was confirmed within 2 seconds of it: Confirm email was off (or the admin API made
 * it), so nobody proved the address, and the password was set by whoever signed up with it.
 */
export const CONFIRMED_AT_ONCE = (u: string) => `(not ${SSO(u)} and ${u}.encrypted_password like '$2%'
  and exists (select 1 from auth.identities i where i.user_id = ${u}.id and i.provider = 'email')
  and not exists (select 1 from auth.identities i where i.user_id = ${u}.id and i.provider not in ('email', 'phone'))
  and ${u}.email_confirmed_at <= ${u}.created_at + interval '2 seconds')`;

/** The password hash that moves: a confirmed address's, and not an unproven one's unless asked. */
export const MOVED_PASSWORD = (u: string, keepUnproven = false) =>
  keepUnproven ? PASSWORD(u) : `case when not ${CONFIRMED_AT_ONCE(u)} then ${PASSWORD(u)} end`;

/** An anonymous user's Supabase refresh tokens still good: what the app on their device holds. */
export const GUEST_TOKENS = (u: string) =>
  `select rt.token from auth.refresh_tokens rt where rt.user_id = ${u}.id::text and not coalesce(rt.revoked, false) and coalesce(rt.token, '') <> ''`;

/** How long a moved guest's claim waits: 180 days. */
export const CLAIM_DAYS = 180;

/** Bytes as base64url, in SQL. */
export const B64URL = (col: string) => `translate(rtrim(replace(encode(${col}, 'base64'), E'\\n', ''), '='), '+/', '-_')`;

const ident = (s: string) => {
  if (!/^[a-z_][a-z0-9_]*$/.test(s)) throw new Error(`${s} is not a plain lowercase name`);
  return s;
};

const ms = (col: string) => `(extract(epoch from ${col}) * 1000)::bigint`;
const NOW = ms("now()");

/**
 * The dry run's note that Supabase Auth's users wait to be moved here: until a move clears it, direct-auth makes
 * nobody (503 migration_pending), so a sign-in can't make a second, empty account for one of them. Only this note
 * turns that on: auth.users' rows alone never do.
 */
export function supabasePendingSql(o: { prefix?: string } = {}): string {
  const t = (name: string) => `public.${ident(o.prefix ?? "auth_")}${name}`;
  return `create table if not exists ${t("meta")} (key text primary key, value text not null);
alter table ${t("meta")} enable row level security;
insert into ${t("meta")} (key, value) values ('supabase_pending', ${NOW}::text) on conflict (key) do nothing;
`;
}

export function supabaseMoveSql(o: MoveOptions = {}): string {
  const prefix = ident(o.prefix ?? "auth_");
  const t = (name: string) => `public.${prefix}${name}`;
  const tables = (sql: string) =>
    sql.replace(/\{uuid\}/g, "uuid").replace(/\{([a-z_]+)\}/g, (_m, name: string) => `${t(name)}`).replace(/public\.(\w+)_(\w+) on/g, "$1_$2 on");
  const schema = MIGRATIONS.map((m) => (typeof m === "string" ? m : m.postgres))
    .filter((m): m is string => !!m)
    .map((m) => `${tables(m)};`)
    // An index's own name takes no schema: `create index … public.auth_identities_user on …` is `auth_identities_user`.
    .map((m) => m.replace(/create index if not exists public\./g, "create index if not exists "))
    .join("\n\n");
  // Who goes first when two have one address or number: the older account.
  const older = (a: string, b: string) => `(coalesce(${a}.created_at, '-infinity'), ${a}.id) < (coalesce(${b}.created_at, '-infinity'), ${b}.id)`;

  return `-- direct-auth: moving users from Supabase Auth, once (read it before running it)
begin;
set local lock_timeout = '30s';
-- Every name below says its schema; this keeps what Postgres prints (a foreign key's definition) saying it too.
set local search_path = '';

-- 1. Once per database: run the way back first to move again.
do $$
begin
  if to_regclass('${t("meta")}') is not null then
    if exists (select 1 from ${t("meta")} where key in ('supabase_moved', 'source_moved')) then
      raise exception 'direct-auth: the users were moved here already: it runs once. To move again, run the way back first';
    end if;
  end if;
end $$;

-- 2. direct-auth's tables.
create table if not exists ${t("meta")} (key text primary key, value text not null);

${schema}

insert into ${t("meta")} (key, value) values ('schema', '${MIGRATIONS.length}')
  on conflict (key) do update set value = excluded.value;

${o.allowMfaLoss ? "" : `
-- Second factors: direct-auth doesn't check one, so these users would sign in with the first alone.
do $$
declare
  n bigint;
begin
  if to_regclass('auth.mfa_factors') is not null then
    select count(distinct f.user_id) into n from auth.mfa_factors f join auth.users u on u.id = f.user_id
    where f.status::text = 'verified' and ${ELIGIBLE("u")}
      and not exists (select 1 from ${t("users")} d where d.id = u.id);
    if n > 0 then
      raise exception 'direct-auth: % users have a second factor (auth.mfa_factors), which direct-auth does not check: they would sign in with the first alone. To go ahead anyway: migrate --without-mfa (or supabase-sql --without-mfa)', n;
    end if;
  end if;
end $$;
`}
-- Nothing on Supabase Auth's side changes while this reads it (its sign-ins should be off already).
do $$
declare
  r text;
begin
  foreach r in array array['auth.users', 'auth.identities', 'auth.webauthn_credentials', 'auth.refresh_tokens'] loop
    if to_regclass(r) is not null then execute format('lock table %s in share mode', r); end if;
  end loop;
end $$;

-- 3. The users, then their ways in. An address or number another account has (here already, or an older one moving)
--    stays with it; the newer account moves without it, and with no password (a password goes with an address).
create temporary table da_moving on commit drop as
select u.id, u.created_at, u.updated_at, u.last_sign_in_at, coalesce(u.is_anonymous, false) as guest,
  ${EMAIL_OF("u")} as email, ${PHONE_OF("u")} as phone, ${MOVED_PASSWORD("u", o.keepUnprovenPasswords)} as password,
  coalesce(u.raw_user_meta_data ->> 'full_name', u.raw_user_meta_data ->> 'name') as name,
  coalesce(u.raw_user_meta_data ->> 'avatar_url', u.raw_user_meta_data ->> 'picture') as picture
from auth.users u
where ${ELIGIBLE("u")} and not exists (select 1 from ${t("users")} d where d.id = u.id);

do $$
declare
  emails bigint;
  phones bigint;
  accounts bigint;
begin
  with x as (
    update pg_temp.da_moving m set email = null, password = null
    where m.email is not null and (
      exists (select 1 from ${t("users")} d where d.email = m.email)
      or exists (select 1 from ${t("identities")} i where i.provider = 'email' and i.subject = m.email)
      or exists (select 1 from pg_temp.da_moving o where o.email = m.email and ${older("o", "m")}))
    returning 1)
  select count(*) into emails from x;
  with x as (
    update pg_temp.da_moving m set phone = null
    where m.phone is not null and (
      exists (select 1 from ${t("users")} d where d.phone = m.phone)
      or exists (select 1 from ${t("identities")} i where i.provider = 'phone' and i.subject = m.phone)
      or exists (select 1 from pg_temp.da_moving o where o.phone = m.phone and ${older("o", "m")}))
    returning 1)
  select count(*) into phones from x;
  select count(*) into accounts from auth.identities i join pg_temp.da_moving m on m.id = i.user_id
  where i.provider in ('apple', 'google', 'github') and exists (select 1 from ${t("identities")} d where d.provider = i.provider and d.subject = i.provider_id);
  if emails + phones + accounts > 0 then
    raise notice 'shared: % addresses, % numbers, % Apple, Google or GitHub accounts another account has: they stay with it, and these move without them', emails, phones, accounts;
  end if;
end $$;

insert into ${t("users")} (id, email, phone, name, picture, created_at, updated_at, last_sign_in_at, is_guest, password_hash)
select m.id, m.email, m.phone, m.name, m.picture,
  ${ms("coalesce(m.created_at, now())")}, ${ms("coalesce(m.updated_at, m.created_at, now())")}, ${ms("m.last_sign_in_at")},
  case when m.guest then 1 else 0 end, m.password
from pg_temp.da_moving m
order by m.created_at, m.id;

insert into ${t("identities")} (id, user_id, provider, subject, email, created_at, last_used_at)
select pg_catalog.gen_random_uuid()::text, m.id, 'email', m.email, m.email, ${ms("coalesce(m.created_at, now())")}, ${ms("coalesce(m.last_sign_in_at, m.created_at, now())")}
from pg_temp.da_moving m where m.email is not null
on conflict (provider, subject) do nothing;

insert into ${t("identities")} (id, user_id, provider, subject, email, created_at, last_used_at)
select pg_catalog.gen_random_uuid()::text, m.id, 'phone', m.phone, null, ${ms("coalesce(m.created_at, now())")}, ${ms("coalesce(m.last_sign_in_at, m.created_at, now())")}
from pg_temp.da_moving m where m.phone is not null
on conflict (provider, subject) do nothing;

insert into ${t("identities")} (id, user_id, provider, subject, email, created_at, last_used_at)
select pg_catalog.gen_random_uuid()::text, i.user_id, i.provider, i.provider_id, lower(i.identity_data ->> 'email'),
  ${ms("coalesce(i.created_at, now())")}, ${ms("coalesce(i.last_sign_in_at, i.created_at, now())")}
from auth.identities i join pg_temp.da_moving m on m.id = i.user_id
where i.provider in ('apple', 'google', 'github') and coalesce(i.provider_id, '') <> ''
on conflict (provider, subject) do nothing;

do $$
begin
  if to_regclass('auth.webauthn_credentials') is not null then
    insert into ${t("passkeys")} (id, user_id, public_key, alg, sign_count, transports, name, created_at, last_used_at)
    select ${B64URL("c.credential_id")}, c.user_id, 'cose:' || ${B64URL("c.public_key")}, 0, c.sign_count, c.transports::text, nullif(c.friendly_name, ''),
      ${ms("coalesce(c.created_at, now())")}, ${ms("c.last_used_at")}
    from auth.webauthn_credentials c join pg_temp.da_moving m on m.id = c.user_id
    on conflict (id) do nothing;
  end if;
end $$;

-- Guests: nothing to sign in with, so each gets back in with the Supabase refresh token their app kept, once, within
-- ${CLAIM_DAYS} days (POST /guest/claim). Only the hash is kept. Supabase Auth still trades a refresh token for a new
-- one with its sign-ins off: the claim takes an unrevoked one from auth.refresh_tokens too, while the user's claim waits.
do $$
begin
  if to_regclass('auth.refresh_tokens') is not null then
    insert into ${t("guest_claims")} (hash, user_id, expires_at)
    select ${B64URL("pg_catalog.sha256(pg_catalog.convert_to(g.token, 'UTF8'))")}, m.id, ${NOW} + ${CLAIM_DAYS}::bigint * 86400000
    from pg_temp.da_moving m cross join lateral (${GUEST_TOKENS("m")}) g
    where m.guest
    on conflict (hash) do nothing;
  end if;
end $$;

-- 4. Foreign keys on auth.users(id) point at ${t("users")}(id) instead, with all they said (on delete, on update,
-- deferrable). Rows of users left out (banned, deleted) have no row to point at: the key is made NOT VALID, which
-- holds for every new row and keeps those, and validated when there are none. A partitioned table's key is moved on
-- the table itself (its partitions follow), and can't be NOT VALID: with such rows the move stops.
do $$
declare
  r record;
  def text;
  orphans bigint;
begin
  for r in
    select c.conname, c.conrelid::regclass as tbl, a.attname as col, pg_get_constraintdef(c.oid) as def, k.relkind = 'p' as partitioned
    from pg_constraint c
    join pg_attribute a on a.attrelid = c.conrelid and a.attnum = c.conkey[1]
    join pg_class k on k.oid = c.conrelid
    join pg_namespace n on n.oid = k.relnamespace
    where c.contype = 'f'
      and c.confrelid = 'auth.users'::regclass
      and c.conparentid = 0
      and array_length(c.conkey, 1) = 1
      and c.confkey = array[(select attnum from pg_attribute where attrelid = 'auth.users'::regclass and attname = 'id')]::int2[]
      and n.nspname not in ('auth', 'storage', 'realtime', 'supabase_functions', 'supabase_migrations', 'extensions', 'graphql', 'graphql_public', 'vault', 'pgsodium', 'pgsodium_masks', 'net', 'cron', 'pgbouncer', '_realtime', '_analytics', 'pgmq', 'pgtle')
      and n.nspname not like 'pg\\_%'
  loop
    def := regexp_replace(r.def, '\\s+NOT VALID$', '');
    if position('REFERENCES auth.users(id)' in def) = 0 then
      raise exception 'direct-auth: % on % reads %, not REFERENCES auth.users(id): move it by hand', r.conname, r.tbl, def;
    end if;
    def := replace(def, 'REFERENCES auth.users(id)', 'REFERENCES ${t("users")}(id)');
    execute format('select count(*) from %s x where x.%I is not null and not exists (select 1 from ${t("users")} u where u.id = x.%I)', r.tbl, r.col, r.col) into orphans;
    if r.partitioned and orphans > 0 then
      raise exception 'direct-auth: %.% is partitioned and % rows belong to users left out (banned or deleted); its key can''t be NOT VALID: delete those rows, or move the key by hand', r.tbl, r.col, orphans;
    end if;
    execute format('alter table %s drop constraint %I', r.tbl, r.conname);
    if orphans = 0 then
      execute format('alter table %s add constraint %I %s', r.tbl, r.conname, def);
      raise notice 'moved: %.% now references ${t("users")} (%)', r.tbl, r.col, def;
    else
      execute format('alter table %s add constraint %I %s not valid', r.tbl, r.conname, def);
      raise notice 'moved: %.% now references ${t("users")} (%), not validated: % rows belong to users left out (banned or deleted)', r.tbl, r.col, def, orphans;
    end if;
  end loop;
end $$;

-- 5. The app's triggers on auth.users: Supabase Auth makes no users from now on.
do $$
declare
  r record;
begin
  for r in select tgname, tgfoid::regproc as fn from pg_trigger where tgrelid = 'auth.users'::regclass and not tgisinternal loop
    raise notice 'trigger on auth.users: % runs %(): new users are made in ${t("users")} now: make it a trigger after insert there, and drop this one', r.tgname, r.fn;
  end loop;
end $$;

insert into ${t("meta")} (key, value) values ('supabase_moved', ${NOW}::text);
delete from ${t("meta")} where key = 'supabase_pending';

commit;
`;
}
