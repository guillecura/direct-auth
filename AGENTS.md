# direct-auth: notes for agents working on this repository

Sign-in from your own backend: Sign in with Apple (with revocation), Google, email and SMS codes and passkeys,
checked with WebCrypto, with accounts and sessions on the project's database, a server, a wizard, and clients for
iOS, Android and the web. The README is the manual and the docs at https://whitebear.io/en/oss/direct-auth/docs are
built from it at each release tag: keep it true whenever code changes. `docs/API.md` is the HTTP contract every
client follows.

## Layout

- `src/jwt.ts`, `jwks.ts`, `keys.ts`: tokens, providers' keys, the server's own signing keys.
- `src/providers/`: Apple and Google ID tokens, Apple's revocation (`apple-revoke.ts`).
- `src/codes.ts`, `phone.ts`, `messages.ts`, `src/senders/`: email and SMS codes, their limits, their text, and the
  senders (HTTP APIs, SMTP, an Android phone, dev).
- `src/passkeys.ts`: WebAuthn, with its own small CBOR reader.
- `src/accounts.ts`, `sessions.ts`, `auth.ts`: users and identities, sessions with rotating refresh tokens, and
  `createAuth`, which ties them together. `src/server.ts`: the HTTP routes. `src/env.ts`: options from the environment.
- `src/db/`: the SQL interface, the schema, the rate limit counters. `src/stores/`: SQLite, Postgres and D1.
- `src/supabase.ts`: the SQL that moves a project's users from Supabase Auth.
- `src/client.ts`: the browser's client. `clients/swift`, `clients/android`: the apps'.
- `src/cli.ts` and the wizard: `npx direct-auth init`, `keys`, `dns`, `supabase-sql`, `app`.
- `examples/`: Supabase, Node, Cloudflare, Docker. `skills/direct-auth/SKILL.md`: the skill users copy.

## Rules

- Zero runtime dependencies. Everything runs on Deno, Node 22.18+, Bun and Workers, except SMTP (Node, Bun, Deno)
  and `direct-auth/node`.
- A failed check answers a reason, never throws, and never carries a token, a code or a key. Codes, refresh tokens
  and Apple's tokens are stored hashed or encrypted, never as they are.
- The schema only grows: a change is a new entry at the end of `MIGRATIONS`, never an edit to one that shipped.
- Never log, print or commit a key, a token, a code or a `.p8`; tests use generated ones.

## Check

```sh
npm test && npm run typecheck && npm run build
deno check --no-lock src/index.ts src/server.ts src/client.ts
swift test
cd clients/android && ./gradlew testDebugUnitTest
```

Releases are a version bump and a `vX.Y.Z` tag, made by the maintainers only (README, Develop).
