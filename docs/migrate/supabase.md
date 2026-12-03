# Moving from Supabase Auth

The users move inside the same database, with the same ids, so `auth.uid()`, your foreign keys and Storage keep working. It is a hard stop: everyone signs in once more, as the same user.

## What you need

- The database URL: Project Settings › Database › Connection string (the direct connection, or the session pooler). Typed when asked, hidden.
- Supabase's CA, for a checked connection: Database Settings › SSL Configuration › Download certificate, then `?sslrootcert=prod-ca-2021.crt` on the URL.

## The order

1. `npx direct-auth init` and deploy the server.
2. Build the app's new version with the direct-auth client. Don't release it yet.
3. Turn Supabase Auth's sign-ins and sign-ups off: Authentication › Sign In / Providers.
4. `npx direct-auth migrate`, pick Supabase Auth (or `--from supabase`). Read the dry run, type `move`. From the dry run until the move, the server makes nobody (`503 migration_pending`): the dry run leaves a note in `auth_meta` (`supabase_pending`), and the move takes it out.
5. `npx direct-auth supabase-trust --project <ref> --issuer <issuer>`.
6. Move the app's trigger on `auth.users` (a `handle_new_user`) to `auth_users`.
7. Release the new version and make it the minimum.
8. Revoke Supabase's JWT signing key (Project Settings › JWT Keys).

## What moves

- Every user but the banned and the deleted, same id. Anonymous users as guests.
- Confirmed addresses and numbers; Apple, Google and GitHub accounts.
- bcrypt password hashes of confirmed addresses (made PBKDF2 at each first sign-in). An address confirmed the moment it signed up (Confirm email off) proves nothing: its password stays behind unless `--keep-unproven-passwords`.
- Passkeys.
- Every foreign key on `auth.users(id)`, pointed at `auth_users(id)` with all it said.

## What doesn't

- Sessions: nobody's comes over, but a guest's (below).
- Second factors: users with one stop the move unless `--without-mfa` (they would sign in with the first alone).
- SSO (SAML) addresses: they move unconfirmed.
- Triggers, functions, policies and views that read `auth.users` or the metadata: the dry run names each, with what to do.

## What users notice

- Everyone signs in again, as the same user, with the same data.
- Email and phone users get a code, password users use their password, Apple, Google and GitHub users tap the button.
- Guests: the app calls `claimGuest(supabaseRefreshToken)` once at the new version's first start, before anything else, and gets the same account back. Claims work until the claim window ends (180 days after the move), even if an older version refreshed its Supabase session in between. A guest whose app holds no Supabase session starts over.

## Rollback

The move writes the way back first (`--rollback FILE`, never over a file there). `psql "$DATABASE_URL" -f FILE` puts the foreign keys back on `auth.users` and takes the moved users out (or drops direct-auth's tables, if the move made them). Then the move can run again.

## Checklist

- [ ] Server deployed
- [ ] New app version built, not released
- [ ] Supabase Auth sign-ins and sign-ups off
- [ ] Dry run read: second factors, shared addresses, what needs a hand
- [ ] Moved; every check passed; rollback file kept
- [ ] `supabase-trust` done
- [ ] `handle_new_user` moved to `auth_users`
- [ ] New version released as the minimum
- [ ] Supabase's JWT signing key revoked
