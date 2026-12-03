# Moving from Firebase Auth

The users move from Firebase's export into direct-auth's tables in the Postgres database your server uses. It is a hard stop: everyone signs in once more, as the same user.

## What you need

- The export: `firebase auth:export users.json --format=json --project <project-id>`.
- The password hash parameters: Firebase console › Authentication › Users › ⋮ › Password hash parameters. Copy the block into a file (`hash.txt`), or type the values when asked. The signer key is a secret: keep the file out of the repository. Without them, password users sign in with an email code instead.
- The database URL of the Postgres your direct-auth server uses.

## The order

1. `npx direct-auth init` and deploy the server, on that database.
2. Build the app's new version with the direct-auth client. Don't release it yet.
3. Turn new sign-ups off in Firebase: Authentication › Settings › User actions (untick Enable create), and the providers you no longer want.
4. Export (above), right after.
5. `npx direct-auth migrate`, pick Firebase Auth, give the export and the parameters (or `--from firebase --file users.json --hash-config hash.txt`). Read the dry run, type `move`.
6. Give your own tables the new ids (below).
7. Release the new version and make it the minimum. Turn Firebase Auth off after.

## What moves

- Every user but the disabled. Firebase's uid isn't a UUID, so each user gets a new id; the uid stays in `auth_users.source_id`.
- Verified addresses, phone numbers, Apple (`apple.com`), Google (`google.com`) and GitHub (`github.com`) accounts.
- Password hashes of verified addresses: Firebase's scrypt, checked as it is and made PBKDF2 at each first sign-in.
- Anonymous users, as guests.

## What doesn't

- Sessions: nobody's comes over.
- Addresses Firebase never verified, with their passwords: an email code to one of them starts a new account. `--keep-unproven-passwords` moves them as checked, with the password; only do that if you trust how those addresses got there.
- Other providers (Facebook, Twitter, Microsoft, ...): the dry run counts them; those users need another way in.
- Second factors (`mfaInfo`): direct-auth doesn't check one, so they would sign in with the first alone. Users with one stop the move unless `--without-mfa`.
- Guests' sessions: unlike Supabase there is no claim, so a guest starts over in the new version.

## Your own tables

Your tables keep Firebase uids. Map them once, before the new version reads them:

```sql
update public.notes n set user_id = u.id::text from public.auth_users u where u.source_id = n.user_id;
```

`select id, source_id from public.auth_users` is the whole mapping.

## What users notice

- Everyone signs in again: password users with their password, others with an email or SMS code, Apple, Google and GitHub users with the button.
- Guests start over.

## Rollback

`psql "$DATABASE_URL" -f <rollback file>` takes the moved users out (or drops direct-auth's tables, if the move made them). Then the move can run again.

## Checklist

- [ ] Server deployed on the target database
- [ ] New app version built, not released
- [ ] Firebase sign-ups off, then exported
- [ ] Hash parameters at hand (kept out of the repository)
- [ ] Dry run read: unverified addresses, other providers, shared addresses
- [ ] Moved; every check passed; rollback file kept
- [ ] Own tables mapped with `source_id`
- [ ] New version released as the minimum; Firebase Auth off
