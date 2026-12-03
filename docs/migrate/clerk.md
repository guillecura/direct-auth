# Moving from Clerk

The users move from Clerk's CSV export into direct-auth's tables in the Postgres database your server uses. It is a hard stop: everyone signs in once more, as the same user.

## What you need

- The export: Clerk Dashboard › Settings › User exports (a CSV with the password digests). Its columns: `id`, `first_name`, `last_name`, `username`, `primary_email_address`, `primary_phone_number`, `verified_email_addresses`, `unverified_email_addresses`, `verified_phone_numbers`, `unverified_phone_numbers`, `totp_secret`, `password_digest`, `password_hasher`, `created_at`. It holds password hashes: keep it out of the repository and delete it after.
- The database URL of the Postgres your direct-auth server uses.

## The order

1. `npx direct-auth init` and deploy the server, on that database.
2. Build the app's new version with the direct-auth client. Don't release it yet.
3. Stop new sign-ups in Clerk: Configure › Restrictions › Sign-up mode: Restricted.
4. Export (above), right after.
5. `npx direct-auth migrate`, pick Clerk, give the CSV (or `--from clerk --file users.csv`). Read the dry run, type `move`.
6. Give your own tables the new ids (below).
7. Release the new version and make it the minimum. Turn Clerk off after.

## What moves

- Every user. Clerk's ids (`user_...`) aren't UUIDs, so each user gets a new id; the Clerk id stays in `auth_users.source_id`.
- Verified addresses and numbers (the primary first; the others are ways in too).
- bcrypt password digests, `$2a$` (made by Clerk) and `$2b$` (imported alike), made PBKDF2 at each first sign-in.
- When each account was made (`created_at`).

## What doesn't

- Sessions.
- Google, Apple and GitHub accounts: Clerk's export doesn't have them. A user who signed in with one taps the same button; the account is joined by the verified address they share.
- Passwords hashed with anything but bcrypt: those users sign in with an email code.
- Second factors (a `totp_secret` in the CSV): direct-auth doesn't check one, so they would sign in with the first alone. Users with one stop the move unless `--without-mfa`.
- Unverified addresses: a second address Clerk never verified stays behind (the verified ones move).
- Bans: the CSV doesn't say who is banned, so a banned user moves and signs in with their password like anyone. Note the banned users' ids in Clerk (Users, filtered by Banned) before the move, then take them out: `delete from public.auth_users where source_id in ('user_…');`. Or delete their rows from the CSV before the move.

## Your own tables

```sql
update public.notes n set user_id = u.id::text from public.auth_users u where u.source_id = n.user_id;
```

## What users notice

- Everyone signs in again: password users with their password, the others with a code or the provider's button.

## Rollback

`psql "$DATABASE_URL" -f <rollback file>` takes the moved users out (or drops direct-auth's tables, if the move made them).

## Checklist

- [ ] Server deployed on the target database
- [ ] New app version built, not released
- [ ] Clerk sign-ups restricted, then exported
- [ ] Banned users' Clerk ids noted (the CSV doesn't say)
- [ ] Dry run read: other hashes, unverified only
- [ ] Moved; every check passed; rollback file kept; the CSV deleted
- [ ] Banned users deleted from `auth_users` by `source_id`
- [ ] Own tables mapped with `source_id`
- [ ] New version released as the minimum; Clerk off
