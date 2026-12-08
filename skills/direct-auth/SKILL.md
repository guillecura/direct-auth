---
name: direct-auth
description: Add sign-in to a project with the direct-auth package (Sign in with Apple, Google, GitHub, email and SMS codes, passwords, passkeys, guests, checked by the project's own backend, with accounts and sessions on its own database). Use when the user wants sign-in or sign-up, to replace Supabase Auth, Firebase Auth or Auth0, account deletion with Apple's revocation, or the iOS, Android or web client that signs in.
---

# direct-auth

Sign-in from the project's own backend: Apple, Google, GitHub, email and SMS codes, passwords, passkeys and guests, with
accounts and sessions
on the project's database (SQLite, Postgres, D1). Zero dependencies. The full manual is the package's README:
`node_modules/direct-auth/README.md`, or https://whitebear.io/en/oss/direct-auth/docs; the HTTP contract is
`docs/API.md` in the repository. Read the section you need before writing code.

## Start with the wizards

1. `npx direct-auth init` where the server runs: where it runs, the address of the sign-in (`auth.example.com`), which
   ways in, the Apple `.p8` (checked with Apple), the Google client IDs, the GitHub OAuth app (where to make it, its callback URL), the mail and SMS senders (with a test send),
   the DNS records (shown, made at Cloudflare with a token if the user wants, waited for), the signing key; it writes
   `.env` and for Supabase or Cloudflare offers to upload the secrets. Let the user run it when it asks for files,
   tokens or codes; never print a key's value.
2. `npx direct-auth app` in each app's folder: it adds the Swift package, the Android library or the web client.
3. `npx direct-auth dns example.com` before sending mail: SPF, DKIM and DMARC (MX on the root domain is only for
   receiving and isn't needed).
4. Leaving Supabase Auth is a hard stop, in this order: the user turns Supabase Auth's sign-ins and sign-ups off,
   then `npx direct-auth migrate` (dry run, rollback file, a typed `move`, checks; it runs once), then
   `npx direct-auth supabase-trust --project <ref> --issuer <issuer>`, then the app's new version (with direct-auth)
   is released as the minimum version; everyone signs in once more as the same user; no session comes over. From
   the dry run until the move the server answers sign-ins with `503 migration_pending`. In the new version, an app holding Supabase's
   anonymous session calls `claimGuest(supabaseRefreshToken)` once at launch, before anything else, then forgets
   it. A failed `Shared` check means two accounts of one person: run the rollback file, don't go on. The user types
   the database URL; never put it in a command line or a file. Move the app's `handle_new_user` trigger from
   `auth.users` to `auth_users`. Once the update is out, have the user revoke Supabase's JWT signing key (or the
   legacy secret) in the dashboard.
   Second factors stop the move; `--without-mfa` is the user's decision, not yours. A database elsewhere needs its
   CA file (`sslrootcert`) or a server offering SCRAM-SHA-256-PLUS; never suggest `channel_binding=prefer` to get
   past that.

## Moving users from another service

`npx direct-auth migrate --from <source>` (or no flags: it asks). Every source is the same hard stop: the old
service's sign-ups off first, then the move (dry run, rollback file, a typed `move`, checks; it runs once), then the
app's new version with direct-auth released as the minimum. Everyone signs in again as the same user; no session
comes over. Let the user run it and type the database URL and secrets; never print a key, a hash or an address. A
failed `Shared` check means two accounts of one person: run the rollback file (`psql "$DATABASE_URL" -f FILE`).
Where ids aren't UUIDs, users get new ones and `auth_users.source_id` keeps the old: map the app's tables with it
(`update t set user_id = u.id::text from auth_users u where u.source_id = t.user_id`) before the new version reads
them. `--keep-unproven-passwords` (moving unverified addresses as checked) is the user's decision, not yours.

- **Supabase**: step 4 above.
- **Firebase**: `firebase auth:export users.json --format=json --project <id>`, after Authentication › Settings › User
  actions › Enable create is off. Hash parameters from Authentication › Users › ⋮ › Password hash parameters into a
  file outside the repository: `--from firebase --file users.json --hash-config hash.txt --db <the server's
  Postgres>`. Without them passwords stay behind (email codes). Guests move but start over (no claim).
- **Auth.js**: same database as its adapter's tables: `--from authjs`. No passwords; unverified (OAuth) addresses
  stay behind. The dry run names the app's foreign keys on Auth.js's users table: map them with `source_id`.
- **Better Auth**: same database: `--from better-auth` (after `disableSignUp`). Its scrypt passwords move; UUID ids
  stay; anonymous users become guests (no claim).
- **Clerk**: Dashboard › Users › Export (after Restrictions › Sign-up mode: Restricted): `--from clerk --file
  users.csv`. bcrypt digests move; Google, Apple and GitHub accounts aren't in the export, so those users tap the
  same button and join by their verified address.
- **Auth0**: a users export job (format json, fields user_id, email, email_verified, phone_number, phone_verified,
  name, picture, blocked, created_at, last_login, identities): `--from auth0 --file users.json [--hashes FILE]`.
  Without the hashes (only through Auth0's support) database users sign in with an email code and can set a
  password.

Delete the export files after the move: they hold hashes and addresses.

## Where it runs

| Runtime | Server | Database |
| --- | --- | --- |
| Supabase Edge Functions, Deno | `createAuthServer` from `npm:direct-auth@0.1.1`, `Deno.serve(server.fetch)` | `npm:direct-auth@0.1.1/postgres` with postgres.js |
| Node, Bun (a VPS, Docker) | `serve(server)` from `direct-auth/node` | `direct-auth/sqlite` or `direct-auth/postgres` |
| Cloudflare Workers | `server.fetch` | `direct-auth/d1` |
| Browser | `createAuthClient` from `direct-auth/client` | |

Options come from the environment with `authFromEnv(env)`; only the database is passed by hand.

## Rules

- The issuer URL (`DIRECT_AUTH_ISSUER`) never changes once apps use it: it is in every token, and in Supabase's
  Third-Party Auth setting. Prefer a name of the project's own (`https://auth.example.com/auth`): moving the server
  is then pointing that name elsewhere, with the same database and the same `DIRECT_AUTH_SIGNING_KEYS`.
- On Supabase: the issuer is trusted through the Management API (`supabase-trust`; the dashboard has no generic
  OIDC entry); `auth.uid()` then reads the token's `sub`, and `is_anonymous` is there for guests.
- Guests (`POST /guest`), linking (`/link/apple`, `/link/google` with the request's nonce, `/link/github`, `/link/email`, `POST /password`), unlinking
  (`DELETE /identity/<id>`) and changing the address (`/email/change`) keep the user's id. `409 identity_in_use`
  means that way in belongs to another account: let the user choose (switch accounts, or keep this one); never merge
  accounts in code. `401 reauth_needed` means sign in again first.
- Passwords need email codes (`PASSWORDS=1` with `MAIL_SENDER`): sign-up and reset take a code before the password.
- Sign in with Apple in an app needs the `.p8` on the server (`APPLE_*`) so account deletion can revoke it, as App
  Store guideline 5.1.1(v) asks. The app sends the authorization code with the ID token.
- GitHub needs an OAuth app (`GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`) whose callback URL is the app's own: a web
  page that calls `finishGitHub()`, `myapp://github` on iOS, an App Link on Android. Use the clients' helpers: they make
  the state and the PKCE verifier and check the state; never send the secret to an app.
- SMS goes only to the calling codes in `SMS_COUNTRIES`: never set it wider than the countries the app serves (SMS
  pumping fraud bills per message).
- APIs check the access token with the issuer's JWKS (`/.well-known/jwks.json`) or `verifyAccessToken`; never trust a
  user id sent in a body.
- Keys live in the environment or the platform's secrets. Never commit a `.p8`, `DIRECT_AUTH_SIGNING_KEYS` or a
  sender's key, and never echo them.
