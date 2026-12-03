# Moving from Better Auth

Better Auth keeps its users in your database (`user` and `account`). The users move into direct-auth's tables beside them. It is a hard stop: everyone signs in once more, as the same user.

## What you need

- The database URL Better Auth uses (Postgres). The tables are found in `public`: `user` or `users` with `emailVerified`, and `account` or `accounts` with `providerId`, camelCase or snake_case.

## The order

1. `npx direct-auth init` and deploy the server, on the same database.
2. Build the app's new version with the direct-auth client. Don't release it yet.
3. Stop new sign-ups in the old version (`emailAndPassword: { disableSignUp: true }`, and the providers' `disableSignUp`).
4. `npx direct-auth migrate`, pick Better Auth (or `--from better-auth`). Read the dry run, type `move`.
5. Give your own tables the new ids, if they changed (below).
6. Release the new version and make it the minimum. Drop Better Auth's tables after.

## What moves

- Every user but the banned (the admin plugin's `banned`, with no `banExpires` or one still ahead): the dry run counts them. A UUID id is kept; any other id gets a new one, the old one in `auth_users.source_id`.
- Verified addresses, verified phone numbers (the phone number plugin), and Apple, Google and GitHub accounts.
- Passwords (`providerId` credential): Better Auth's scrypt, checked as it is and made PBKDF2 at each first sign-in.
- Anonymous users (the anonymous plugin), as guests.

## What doesn't

- Sessions and provider tokens.
- Addresses Better Auth never verified, with their passwords: an email code to one of them starts a new account. `--keep-unproven-passwords` moves them as checked, with the password.
- Passwords made with a custom hasher: those users sign in with an email code.
- Second factors (the two-factor plugin: `twoFactorEnabled`, or a secret in `twoFactor`): direct-auth doesn't check one, so they would sign in with the first alone. Users with one stop the move unless `--without-mfa`.
- Other providers: the dry run counts them; those users need another way in.
- Guests' sessions: there is no claim, so a guest starts over.

## Your own tables

The dry run names each foreign key on Better Auth's user table. Where ids changed, map them with `source_id`:

```sql
update public.notes n set user_id = u.id::text from public.auth_users u where u.source_id = n.user_id;
```

## What users notice

- Everyone signs in again: password users with their password, the others with a code or the provider's button.
- Guests start over.

## Rollback

`psql "$DATABASE_URL" -f <rollback file>` takes the moved users out (or drops direct-auth's tables, if the move made them). Better Auth's tables are never touched.

## Checklist

- [ ] Server deployed on the same database
- [ ] New app version built, not released
- [ ] Old sign-ups stopped
- [ ] Dry run read: foreign keys, unverified addresses, custom hashes
- [ ] Moved; every check passed; rollback file kept
- [ ] Own tables mapped with `source_id` where ids changed
- [ ] New version released as the minimum; Better Auth's tables dropped
