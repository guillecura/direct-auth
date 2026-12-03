# The HTTP API

What `createAuthServer(…).fetch` answers, and what every client calls. JSON in and out (`content-type:
application/json`), under a base path (`/auth` unless told otherwise). The issuer's URL is the server's public URL
with that base path: `https://auth.example.com/auth` on a name of your own (the same on every host, so moving the
server changes nothing for the apps), or on Supabase without one `https://<ref>.supabase.co/functions/v1/auth`.

## Signing in

Every route that signs someone in answers `200` with a **session**:

```json
{
  "user": { "id": "uuid", "email": "ana@example.com", "phone": null, "name": "Ana", "picture": null, "createdAt": 1764700000000, "isGuest": false, "hasPassword": false },
  "accessToken": "eyJ…",
  "refreshToken": "base64url",
  "expiresIn": 3600,
  "tokenType": "Bearer",
  "sessionId": "uuid",
  "created": false
}
```

`created` is true when the user is new. In cookie mode (below) `refreshToken` is left out.

| Route | Body | Notes |
| --- | --- | --- |
| `POST /apple` | `{ idToken, nonce?, name?, authorizationCode?, redirectUri? }` | `nonce`: the raw nonce; Apple is given its SHA-256 hex, and only that is accepted in the token. A token carrying a nonce is refused without it, and each nonce works once. `name`: the full name Apple gives the app the first time only. `authorizationCode`: kept (exchanged for Apple's refresh token) so deleting the account can revoke it; `redirectUri` only for a website's code. |
| `POST /google` | `{ idToken, nonce? }` | The nonce given to Google, as it was given. Each works once. |
| `POST /github` | `{ code, redirectUri?, codeVerifier? }` | The code GitHub's redirect gave, the callback URL it was asked with, and the PKCE verifier (S256). The state is the client's to check. The server trades the code, reads the user and its addresses, and keeps no GitHub token. The subject is GitHub's numeric id; an address joins an account only if it is the primary one and verified. `401 github_invalid_code`; `503 github_unavailable`. Limited per IP. |
| `POST /email/start` | `{ email, locale? }` | Sends a code. `200 { "ok": true }`, the same whether or not the address has an account. |
| `POST /email/verify` | `{ email, code }` | |
| `POST /sms/start` | `{ phone, locale? }` | `phone` as typed; it is cleaned into E.164. |
| `POST /sms/verify` | `{ phone, code }` | |
| `POST /passkey/signin/start` | `{}` | `200 { challengeId, options }`, `options` being WebAuthn's `PublicKeyCredentialRequestOptionsJSON` (base64url strings). |
| `POST /passkey/signin/finish` | `{ challengeId, credential }` | `credential`: WebAuthn's `AuthenticationResponseJSON` (`id`, `rawId`, `type`, `response.{clientDataJSON, authenticatorData, signature, userHandle}`, base64url). |
| `POST /password/signin` | `{ email, password }` | With `passwords` on. A wrong password and an address with no account answer alike, `401 invalid_credentials`, in about the same time. Any address the account has proven works. A Supabase bcrypt hash is checked as it is and replaced with PBKDF2-SHA256 on that sign-in. Limited per IP, per IP and address, and per address a day (`429 rate_limited`). |
| `POST /password/signup` | `{ email, code, password }` | After `POST /email/start`: the code proves the address, then the password is set (the account made if there is none). A password set here never works for an address that hasn't taken a code. One moved from Supabase works for the address Supabase had confirmed for it. |
| `POST /password/reset` | `{ email, code, password }` | The same, for a forgotten password: every other session of the user ends. |
| `POST /guest` | `{ name? }` | With `guests` on: a new user with nothing to sign in with (`isGuest: true`, and `is_anonymous: true` in the token). Limited per IP (and in all when the IP isn't known); `humanCheck` is asked with `"guest"`. Guests unused for `guests.days` are deleted. |
| `POST /guest/claim` | `{ supabaseRefreshToken }` | A guest moved from Supabase Auth, back in: the refresh token of the anonymous session its app kept. Once, within 180 days of the move, while the user is still a guest. A token Supabase Auth gave after the move (an older app refreshed) counts too, while Supabase hasn't revoked it; anything else is `401 invalid_token`. Limited per IP as `/guest`. |
| `POST /refresh` | `{ refreshToken }` | A new session (the refresh token changes every time: keep the new one). Used again within 10 seconds (two tabs, a restored browser), it answers the same new token; later, it ends the session (`token_reused`). Limited per IP, generously (`429 rate_limited`). |

## Signed in

These take the access token as `Authorization: Bearer <accessToken>`, and only while its session is still on: signing out ends its access tokens here at once.

| Route | Body | Answer |
| --- | --- | --- |
| `GET /user` | | `{ user, identities: [{ id, provider, email, createdAt, lastUsedAt }], passkeys: [{ id, name, createdAt, lastUsedAt }] }` |
| `POST /signout` | `{ everywhere? }` | `{ "ok": true }`. This session, or every session of the user. In cookie mode the cookie alone signs out, without an access token (`everywhere` then needs the session's current cookie). |
| `DELETE /user` | `{ appleAuthorizationCode? }` | `{ "ok": true }`. Only within 10 minutes of signing in (`freshMinutes`), except for a guest; later `401 reauth_needed`. Deletes the account and revokes Sign in with Apple. When the user signed in with Apple and the server keeps no token of theirs to revoke (accounts moved from elsewhere), it answers `409 { "error": "apple_code_needed" }`: the app runs Sign in with Apple again and sends the new `authorizationCode`. |
| `POST /passkey/register/start` | `{}` | `{ challengeId, options }`, `options` being `PublicKeyCredentialCreationOptionsJSON`. Only within 10 minutes of signing in (`freshMinutes`); later `401 reauth_needed`: sign in again, then add it. |
| `POST /passkey/register/finish` | `{ challengeId, credential, name? }` | `{ passkey: { id, name, createdAt } }`. `credential`: `RegistrationResponseJSON` (`response.{clientDataJSON, attestationObject, transports?}`). |
| `DELETE /passkey/<id>` | | `{ "ok": true }`. Not the last way in (`409 last_way_in`). |
| `POST /link/apple` | as `POST /apple`, `nonce` required | Adds Sign in with Apple to this account: an **account change** (below). Without a nonce, `400 nonce_needed`: only a token asked for this request adds a way in. |
| `POST /link/google` | as `POST /google`, `nonce` required | Adds Google (`400 nonce_needed` without one). |
| `POST /link/github` | as `POST /github` | Adds GitHub. |
| `POST /link/email` | `{ email, code }` | Adds an address, with the code `POST /email/start` sent to it. |
| `POST /email/change` | `{ email, code }` | The account's address becomes this one (the code sent to the new address); the old one no longer signs in, and the password, if any, stays with the account. |
| `POST /password` | `{ password }` | Sets or changes the password; the account needs an address (`400 email_needed`). Every other session ends. Limited per user (`429 rate_limited`). |
| `DELETE /password` | | Removes it, unless it is the last way in. |
| `DELETE /identity/<id>` | | Removes a way in (`id` from `GET /user`), unless it is the last (`409 last_way_in`). Removing Apple revokes its token. |

An **account change** answers `200 { user, accessToken, expiresIn, tokenType }` for the same session: the user as
it is now, and an access token with its claims (a guest who linked something is no longer `is_anonymous`). The
refresh token stays. Linking something that already signs another account in answers `409 identity_in_use`, and so
does an Apple or Google account whose checked address or number is another account's: the user id never changes
behind the app's back, and the app decides (sign in to that account instead, or say so). `hasPassword` is true for
any password the account has, one moved from Supabase Auth included, and `DELETE /password` removes it.

Adding or removing a way in, a password or the address, or deleting the account, needs a sign-in in the last 10 minutes (`freshMinutes`),
like adding a passkey; later `401 reauth_needed`. A guest is never asked: there is nothing to sign in again with.

## For the platform

| Route | |
| --- | --- |
| `GET /.well-known/openid-configuration` | OpenID discovery: `issuer`, `jwks_uri`. What Supabase's Third-Party Auth reads. |
| `GET /.well-known/jwks.json` | The public keys that sign the access tokens. |
| `POST /apple/notifications` | Apple's server-to-server notifications (set this URL in the Apple Developer portal): an Apple account deleted or its consent withdrawn signs that user out everywhere. |

## Errors

`{ "error": "<reason>" }` with:

| Status | Reasons |
| --- | --- |
| 400 | `bad_request`, `nonce_needed`, `invalid_email`, `invalid_phone`, `password_too_short`, `password_too_long`, `email_needed` |
| 401 | `unauthorized` (no or bad access token, or its session ended), `reauth_needed`, `invalid_credentials`, `invalid_code`, `expired`, `too_many_attempts`, `invalid_token`, `session_ended`, `token_reused`, `apple_*` / `google_*` / `github_*` (the token's problem: `apple_audience`, `google_expired`, `apple_nonce_reused`…), `passkey_*` |
| 403 | `country_not_allowed`, `google_domain`, `human_check_failed` |
| 404 | `not_found`, `*_not_configured` |
| 409 | `apple_code_needed`, `identity_in_use`, `last_way_in` |
| 413 | `too_large` (a body over 64 KB) |
| 429 | `rate_limited`, `too_soon` (with `Retry-After`) |
| 502 | `send_failed` |
| 503 | `apple_keys_unavailable`, `google_keys_unavailable`, `github_unavailable`, `migration_pending` (Postgres, from `migrate`'s Supabase dry run until the move: nobody is made meanwhile) |

## The access token

An ES256 JWT, one hour: `iss` the issuer, `sub` the user's id (a UUID), `aud` `authenticated`, `role`
`authenticated`, `sid` the session, `is_anonymous` (true for a guest, as Supabase's tokens say it), `email` and
`phone` when known, plus any claims the server adds. Anything that
trusts the issuer's JWKS can check it: Supabase (Third-Party Auth: `auth.uid()` is `sub`), PostgREST, Hasura, an
API of your own (`verifyAccessToken`).

A client refreshes it a minute before `expiresIn` runs out, or when an API answers 401.

## Browsers: cookie mode

A web app on the same site as the server sends the header `X-Direct-Auth-Cookie: 1` (and `credentials: "include"`).
The refresh token then goes in a `__Host-direct_auth_refresh` cookie (`HttpOnly; Secure; SameSite=Lax; Path=/`), never in the JSON, and
`/refresh` and `/signout` read it from there with an empty body (`/signout` needs no access token then). The header can't be sent from another site without
the server's CORS allowing it, which is what keeps another site from refreshing in the user's name.

## Behind a proxy

The Worker `direct-auth init` makes for a name of your own on Supabase sends the caller's IP in
`X-Direct-Auth-IP`, with the secret it shares with the server in `X-Direct-Auth-Proxy` (`proxySecret`,
`DIRECT_AUTH_PROXY_SECRET`). Without the right secret those headers are ignored, so nobody can pick the IP their
rate limits count against.

Otherwise the IP is only what a client can't set: Cloudflare's `cf-connecting-ip` on Workers, the last
`X-Forwarded-For` hop on Supabase Edge Functions (Supabase's gateway adds it), the connection's address under
`Deno.serve`, `Bun.serve` and `serve()`. `X-Forwarded-For` from anywhere else counts only with `trustProxy` (or
`behindProxy` for `serve()`): with a proxy of yours in front, or on Vercel or Netlify. A port on an address
(`203.0.113.7:51234`, `[2001:db8::1]:443`) is left out, so a new port is the same caller.

On Supabase Edge Functions, that last hop is an assumption about a gateway direct-auth doesn't run: that it
appends the caller's address and nothing after it. For per-IP limits that hold whatever it does, put the proxy
Worker in front (`direct-auth init` makes it) with `proxySecret`, and leave `trustProxy` off.

## CORS

Browsers on other origins are let in only from the origins the server lists (`origins`).
