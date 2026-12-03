# Moving from Auth0

The users move from Auth0's bulk export into direct-auth's tables in the Postgres database your server uses. It is a hard stop: everyone signs in once more, as the same user.

## What you need

- The export: a users export job (Management API `POST /api/v2/jobs/users-exports`, `format: "json"`) with these fields, each as `{ "name": "…" }`: `user_id`, `email`, `email_verified`, `name`, `identities`, `phone_number`, `phone_verified`, `blocked`, `multifactor`, `created_at`, `last_login` (and `picture`, if you want it). Ask for `blocked` and `multifactor` even if nobody has them: without them a blocked user moves, and a user with a second factor moves without anyone being told. When the job is done, its `location` is a `.json.gz`: give that file as it is (or gunzipped). Each line is a user; a field that is empty isn't there at all.
- Optional: the password hashes. Auth0 gives them only through a support ticket. Each line (or array element) with the user's id (`_id`, `user_id`) or `email`, and a bcrypt `passwordHash` or `password_hash`. By address, a line counts only for a verified address, and only in the user's own connection when it names one. Without them, database users sign in with an email code.
- The database URL of the Postgres your direct-auth server uses.

## The order

1. `npx direct-auth init` and deploy the server, on that database.
2. Build the app's new version with the direct-auth client. Don't release it yet.
3. Stop new sign-ups in Auth0: each database connection's Disable Sign Ups, and the social connections you no longer want.
4. Export (above), right after.
5. `npx direct-auth migrate`, pick Auth0, give the export and the hashes file if you have one (or `--from auth0 --file users.json --hashes hashes.json`). Read the dry run, type `move`.
6. Give your own tables the new ids (below).
7. Release the new version and make it the minimum. Turn Auth0 off after.

## What moves

- Every user but the blocked (the dry run counts them). Auth0's ids (`auth0|...`, `google-oauth2|...`) aren't UUIDs, so each user gets a new id; the Auth0 id stays in `auth_users.source_id`.
- Verified addresses, verified numbers (and SMS users' numbers), Apple, Google and GitHub accounts.
- With the hashes file: database users' bcrypt hashes (made PBKDF2 at each first sign-in).

## What doesn't

- Sessions.
- Without the hashes file: passwords. Database users sign in with an email code, and can set a password then.
- Addresses Auth0 never verified: the user moves without it, so (without a password) has no way in until given one; the dry run counts them as "No way in". `--keep-unproven-passwords` moves a database user's address as checked.
- Second factors (`multifactor` in the export): direct-auth doesn't check one, so they would sign in with the first alone. Users with one stop the move unless `--without-mfa`.
- Other connections (enterprise, other social ones): the dry run counts them.

## Your own tables

```sql
update public.notes n set user_id = u.id::text from public.auth_users u where u.source_id = n.user_id;
```

## What users notice

- Everyone signs in again. Database users without a moved hash get an email code, then can set a password.

## Rollback

`psql "$DATABASE_URL" -f <rollback file>` takes the moved users out (or drops direct-auth's tables, if the move made them).

## Checklist

- [ ] Server deployed on the target database
- [ ] New app version built, not released
- [ ] Auth0 sign-ups off, then exported with `blocked` and `multifactor` among the fields (and the hashes, if asked for)
- [ ] Dry run read: unverified, other connections, no password
- [ ] Moved; every check passed; rollback file kept; the files deleted
- [ ] Own tables mapped with `source_id`
- [ ] New version released as the minimum; Auth0 off
