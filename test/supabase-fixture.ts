/** A small stand-in for Supabase's auth schema, with an app table pointing at auth.users. */
export const SUPABASE = `
create schema auth;
create table auth.users (
  id uuid primary key, email text, phone text, email_confirmed_at timestamptz, phone_confirmed_at timestamptz,
  raw_user_meta_data jsonb, created_at timestamptz, updated_at timestamptz, last_sign_in_at timestamptz,
  deleted_at timestamptz, is_anonymous boolean, banned_until timestamptz, encrypted_password text,
  is_sso_user boolean not null default false
);
create table auth.identities (
  id uuid primary key default gen_random_uuid(), user_id uuid references auth.users (id), provider text, provider_id text,
  identity_data jsonb, created_at timestamptz, last_sign_in_at timestamptz
);
create table auth.webauthn_credentials (
  id uuid primary key default gen_random_uuid(), user_id uuid not null references auth.users (id) on delete cascade,
  credential_id bytea not null, public_key bytea not null, sign_count bigint not null default 0,
  transports jsonb not null default '[]', friendly_name text not null default '', created_at timestamptz not null default now(),
  last_used_at timestamptz
);
create function public.handle_new_user() returns trigger language plpgsql as $$ begin return new; end $$;
create trigger on_auth_user_created after insert on auth.users for each row execute function public.handle_new_user();
create table public.profiles (id uuid primary key references auth.users (id) on delete cascade, bio text);
insert into auth.users values
  ('11111111-1111-4111-8111-111111111111', 'Ana@Example.com', null, now(), null, '{"full_name":"Ana"}', now(), now(), now(), null, false, null, '$2a$04$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW'),
  ('22222222-2222-4222-8222-222222222222', null, '59899123456', null, now(), '{}', now(), now(), null, null, false, null, null),
  ('33333333-3333-4333-8333-333333333333', null, null, null, null, '{}', now(), now(), null, null, true, null, null),
  ('44444444-4444-4444-8444-444444444444', 'bad@example.com', null, now(), null, '{}', now(), now(), null, null, false, now() + interval '10 years', null),
  ('55555555-5555-4555-8555-555555555555', 'unconfirmed@example.com', null, null, null, '{}', now(), now(), null, null, false, null, '$2a$04$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW');
insert into auth.webauthn_credentials (user_id, credential_id, public_key, sign_count, transports, friendly_name) values
  ('11111111-1111-4111-8111-111111111111', '\\xfbff00', '\\xa50102032620012158', 3, '["internal","hybrid"]', 'iPhone');
insert into auth.identities (user_id, provider, provider_id, identity_data, created_at) values
  ('11111111-1111-4111-8111-111111111111', 'apple', '000123.abc', '{"email":"ana@example.com"}', now()),
  ('11111111-1111-4111-8111-111111111111', 'email', '11111111-1111-4111-8111-111111111111', '{"email":"Ana@Example.com"}', now()),
  ('22222222-2222-4222-8222-222222222222', 'phone', '22222222-2222-4222-8222-222222222222', '{"phone":"59899123456"}', now()),
  ('55555555-5555-4555-8555-555555555555', 'email', '55555555-5555-4555-8555-555555555555', '{"email":"unconfirmed@example.com"}', now());
insert into public.profiles values ('11111111-1111-4111-8111-111111111111', 'hi');
create table auth.sessions (
  id uuid primary key, user_id uuid not null references auth.users (id) on delete cascade, created_at timestamptz,
  updated_at timestamptz, refreshed_at timestamp, not_after timestamptz, user_agent text
);
create table auth.refresh_tokens (
  id bigserial primary key, token varchar(255), user_id varchar(255), revoked boolean, created_at timestamptz,
  updated_at timestamptz, parent varchar(255), session_id uuid references auth.sessions (id) on delete cascade
);
insert into auth.sessions values
  ('66666666-6666-4666-8666-666666666666', '33333333-3333-4333-8333-333333333333', now(), now(), now(), null, 'Guest/1.0'),
  ('77777777-7777-4777-8777-777777777777', '44444444-4444-4444-8444-444444444444', now(), now(), now(), null, 'Banned/1.0');
insert into auth.refresh_tokens (token, user_id, revoked, created_at, session_id) values
  ('guest-old-tok', '33333333-3333-4333-8333-333333333333', true, now(), '66666666-6666-4666-8666-666666666666'),
  ('guest-live-tok', '33333333-3333-4333-8333-333333333333', false, now(), '66666666-6666-4666-8666-666666666666'),
  ('banned-tok', '44444444-4444-4444-8444-444444444444', false, now(), '77777777-7777-4777-8777-777777777777');
`;
