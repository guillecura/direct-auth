# Moving from Auth.js

Auth.js keeps its users in your database (its adapter's `users` and `accounts` tables). The users move into direct-auth's tables beside them. It is a hard stop: everyone signs in once more, as the same user.

## What you need

- The database URL, the one Auth.js's adapter uses (Postgres). The tables are found in `public`: `users`, `user` or `User` with `emailVerified`, and `accounts`, `account` or `Account` with `providerAccountId`, camelCase or snake_case.

## The order

1. `npx direct-auth init` and deploy the server, on the same database.
2. Build the app's new version with the direct-auth client. Don't release it yet.
3. Stop new sign-ins in the old version (take its sign-in routes down, or deploy a version without them).
4. `npx direct-auth migrate`, pick Auth.js (or `--from authjs`). Read the dry run, type `move`.
5. Give your own tables the new ids (below).
6. Release the new version and make it the minimum. Drop Auth.js's tables after.

## What moves

- Every user. Auth.js ids (integers, cuids) aren't UUIDs, so each user gets a new id; the old one stays in `auth_users.source_id`. A UUID id is kept as it is.
- Verified addresses (`emailVerified` set) and Apple, Google and GitHub accounts, by the provider's account id.

## What doesn't

- Sessions, verification tokens and provider tokens.
- Addresses Auth.js never verified (an OAuth user's, mostly): those users get in with their provider, as before.
- Passwords: Auth.js keeps none (its credentials provider is your code). Those users sign in with an email code, and can set a password then.
- Other providers: the dry run counts them.

## Your own tables

The dry run names each foreign key on Auth.js's users table. Map it with `source_id`, then point it at `auth_users`:

```sql
alter table public.notes add column user_uuid uuid;
update public.notes n set user_uuid = u.id from public.auth_users u where u.source_id = n.owner::text;
```

## What users notice

- Everyone signs in again: Apple, Google and GitHub with the button, the others with an email code.

## Rollback

`psql "$DATABASE_URL" -f <rollback file>` takes the moved users out (or drops direct-auth's tables, if the move made them). Auth.js's tables are never touched.

## Checklist

- [ ] Server deployed on the same database
- [ ] New app version built, not released
- [ ] Old sign-ins stopped
- [ ] Dry run read: foreign keys to map, unverified addresses, other providers
- [ ] Moved; every check passed; rollback file kept
- [ ] Own tables mapped with `source_id`
- [ ] New version released as the minimum; Auth.js tables dropped
