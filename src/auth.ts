/**
 * `createAuth`: everything a backend needs to sign people in, as plain functions over its database. The HTTP routes
 * (`direct-auth/server`) are a thin layer over these, and an app that has its own router can call them directly.
 *
 *   const auth = await createAuth({
 *     sql: await openSqlite("./auth.db"),
 *     issuer: "https://auth.example.com",
 *     keys: process.env.DIRECT_AUTH_SIGNING_KEYS,
 *     apple: { clientIds: ["com.example.app"] },
 *     google: { clientIds: ["123-abc.apps.googleusercontent.com"] },
 *     email: { send: resend({ apiKey, from: "Example <hello@example.com>" }) },
 *     sms: { send: twilio({ … }), countries: ["+598"] },
 *     app: "Example",
 *   });
 *   const r = await auth.signInWithApple({ idToken, nonce });   // { ok, user, tokens } or { ok: false, reason }
 */

import {
  changeEmail,
  createGuest,
  deleteUserRows,
  getUser,
  identitiesOf,
  linkIdentity,
  listIdentities,
  resolveUser,
  staleGuests,
  unlinkIdentity,
  userOfIdentity,
  ownerOf,
  removePasskey,
  removePasswordHash,
  type User,
} from "./accounts.ts";
import { bcryptCost, burnBcrypt, burnPassword, burnScrypt, defaultIterations, firebaseParams, hashPassword, maxIterations, movedKind, pbkdf2Iterations, topUp, verifyPassword } from "./passwords.ts";
import { count, hit } from "./db/limits.ts";
import { passkeys as passkeyStore, type PasskeyOptions } from "./passkeys.ts";
import { appleRevoker, type AppleKeyOptions } from "./providers/apple-revoke.ts";
import { APPLE_ISSUER } from "./providers/apple.ts";
import { remoteJwks } from "./jwks.ts";
import { verifyJwt } from "./jwt.ts";
import { checkCode, createCode, DEFAULT_LIMITS, pruneCodes, type CodeLimits, type CodeOptions } from "./codes.ts";
import { hmac, hmacKey, sha256 } from "./crypto.ts";
import { pruneLimits } from "./db/limits.ts";
import { migrate } from "./db/schema.ts";
import { withTables, type Sql } from "./db/sql.ts";
import { loadSigningKeys, type PrivateJwk, type SigningKeys } from "./keys.ts";
import { renderCode } from "./messages.ts";
import { allowedPrefix, normalizePhone } from "./phone.ts";
import { apple as appleVerifier, type AppleOptions } from "./providers/apple.ts";
import { google as googleVerifier, type GoogleOptions } from "./providers/google.ts";
import { github as githubVerifier, type GitHubOptions } from "./providers/github.ts";
import type { Identity, IdentityResult } from "./providers/identity.ts";
import type { Sender } from "./senders/types.ts";
import {
  accessToken,
  checkAccessToken,
  createSession,
  revokeOtherSessions,
  liveSession,
  listSessions,
  refreshSession,
  revokeSession,
  revokeUserSessions,
  sessionOfRefresh,
  type RefreshFailure,
  type SessionOptions,
  type Tokens,
} from "./sessions.ts";
import { fromBase64, utf8 } from "./base64.ts";

export interface AuthOptions extends Omit<SessionOptions, "issuer"> {
  sql: Sql;
  /** The issuer's public URL (`https://auth.example.com`, or a path under one): the tokens' `iss`. */
  issuer: string;
  /** `DIRECT_AUTH_SIGNING_KEYS`: the JSON array of private JWKs (or base64 of it), or the keys themselves. */
  keys: string | readonly PrivateJwk[] | undefined;
  /** The project's name, as the codes' messages say it. */
  app: string;
  /** The tables' prefix (`auth_`). */
  tablePrefix?: string;
  /**
   * Sign in with Apple. With `revoke` (the team's Sign in with Apple key), the app's authorization code is kept as
   * Apple's refresh token, and deleting the account revokes it, as App Store guideline 5.1.1(v) asks.
   */
  apple?: AppleOptions & { revoke?: AppleKeyOptions };
  google?: GoogleOptions;
  /** GitHub's OAuth app: the server trades the app's code for who it is (`POST /github`). */
  github?: GitHubOptions;
  /** Passkeys: the site's domain as the relying party, and the origins the apps' answers come from. */
  passkeys?: PasskeyOptions;
  email?: { send: Sender } & CodeOptions;
  sms?: {
    send: Sender;
    /** The calling codes SMS may go to (`["+598", "+54"]`). None by default: SMS goes nowhere until this says where. */
    countries: readonly string[];
    /** The site's domain, for the line that lets browsers and phones fill the code in. */
    domain?: string;
  } & CodeOptions;
  /**
   * Guests: `POST /guest` makes an account with nothing to sign in with yet, for an app that lets people in before
   * they pick a way to sign in. `days`: a guest nobody used for that long is deleted at `prune()` (never, unless set).
   */
  guests?: { days?: number };
  /**
   * Email and password, on top of the codes (needs `email`: an address is proven by a code before a password is set
   * on it, at sign-up and at reset). `iterations`: PBKDF2's count for new hashes (600,000; 100,000 on Workers).
   * `minLength`: 8.
   */
  passwords?: { iterations?: number; minLength?: number };
  limits?: Partial<CodeLimits>;
  /** Runs after a user is deleted (the app's own rows), guests pruned included. */
  onDelete?: (user: User) => Promise<void> | void;
  /**
   * Apple's server-to-server notice about a user (`consent-revoked`, `account-delete`, `email-disabled`,
   * `email-enabled`). For the first two the user is already signed out everywhere and the Apple sign-in forgotten;
   * this is for anything more (deleting the account when it has no other way in, for one).
   */
  onAppleNotice?: (notice: { type: string; userId: string; subject: string; email?: string }) => Promise<void> | void;
  /** Creates the tables on start (true). */
  migrate?: boolean;
}

export type SignInResult = { ok: true; user: User; tokens: Tokens; created: boolean } | { ok: false; reason: string };

/** What a change to the signed-in account answers: the user as they are now, and an access token that says so. */
export type AccountResult = { ok: true; user: User; accessToken: string; expiresIn: number } | { ok: false; reason: string };

export interface AppleSignIn {
  idToken: string;
  nonce?: string;
  name?: string;
  authorizationCode?: string;
  redirectUri?: string;
}

export interface Context {
  ip?: string;
  userAgent?: string;
  now?: number;
}

const EMAIL = /^[^\s@<>()[\]\\,;:"]+@[^\s@<>()[\]\\,;:"]+\.[^\s@<>()[\]\\,;:"]+$/;

export function normalizeEmail(input: string): string | null {
  const e = input.trim().toLowerCase();
  return e.length <= 254 && EMAIL.test(e) ? e : null;
}

export async function createAuth(o: AuthOptions) {
  if (!o.keys) throw new Error("direct-auth: keys is missing (DIRECT_AUTH_SIGNING_KEYS: npx direct-auth init makes them)");
  const keys: SigningKeys = await loadSigningKeys(o.keys);
  const sql = withTables(o.sql, o.tablePrefix ?? "auth_");
  if (o.migrate !== false) await migrate(sql);
  const issuer = o.issuer.replace(/\/+$/, "");
  const sessions: SessionOptions = { ...o, issuer };
  const limits: CodeLimits = { ...DEFAULT_LIMITS, ...o.limits };
  // The codes' HMAC key comes from the signing key, so there is no other secret to keep: a rotation only voids codes
  // still waiting, which last ten minutes.
  const codeKey = await hmacKey(utf8(`direct-auth codes ${keys.secret}`));
  const apple = o.apple ? appleVerifier(o.apple) : null;
  const revoker = o.apple?.revoke ? appleRevoker(o.apple.revoke) : null;
  const appleJwks = o.apple ? o.apple.jwks ?? remoteJwks("https://appleid.apple.com/auth/keys", o.apple) : null;
  const pk = o.passkeys ? passkeyStore(sql, o.passkeys) : null;
  const google = o.google ? googleVerifier(o.google) : null;
  const gh = o.github ? githubVerifier(o.github) : null;
  if (o.sms && !o.sms.countries.length) throw new Error("direct-auth: sms.countries is empty: say which calling codes SMS may go to");

  /**
   * A nonce works once: the token it came with can't be sent again (copied from a log, a proxy, another backend).
   * Kept as a hash until the token would have expired anyway.
   */
  const spend = async (kind: string, value: string, until: number, now: number): Promise<boolean> => {
    try {
      await sql.run(`insert into {challenges} (id, kind, challenge, expires_at) values (?, ?, '', ?)`, [
        `${kind}:${await sha256(value)}`,
        kind,
        Math.max(until, now + 60_000),
      ]);
      return true;
    } catch {
      return false;
    }
  };
  const tokenExp = (token: string, now: number) => {
    try {
      const exp = JSON.parse(atob(token.split(".")[1]!.replace(/-/g, "+").replace(/_/g, "/"))).exp;
      return typeof exp === "number" ? exp * 1000 : now + 3_600_000;
    } catch {
      return now + 3_600_000;
    }
  };

  // Supabase Auth's users waiting to be moved here: migrate's dry run leaves 'supabase_pending' in {meta}, and a
  // finished move takes it out. Meanwhile a sign-in would make a second, empty account for one of them, and the move
  // would hand it their address, so nobody is made. Nothing else turns this on (auth.users' rows alone never do).
  // No note: asked again a minute later at most; a note: asked every time, so the move ends the wait at once.
  let clearUntil = sql.dialect === "postgres" ? 0 : Infinity;
  const migrationPending = async (): Promise<boolean> => {
    const now = Date.now();
    if (now < clearUntil) return false;
    let waiting = false;
    try {
      waiting = (await sql.all(`select 1 as x from {meta} where key = 'supabase_pending'`)).length > 0;
    } catch {
      // No {meta} readable: nothing waits.
    }
    if (!waiting) clearUntil = now + 60_000;
    return waiting;
  };

  const finish = async (r: IdentityResult, c: Context): Promise<SignInResult> => {
    if (!r.ok) return r;
    if (await migrationPending()) return { ok: false, reason: "migration_pending" };
    const now = c.now ?? Date.now();
    const { user, created } = await resolveUser(sql, r.identity, now);
    const tokens = await createSession(sql, keys, sessions, user, c.userAgent, now);
    return { ok: true, user, tokens, created };
  };

  const startCode = async (channel: "email" | "sms", target: string, locale: string | undefined, c: Context, prefix?: string) => {
    const conf = channel === "email" ? o.email! : o.sms!;
    const made = await createCode(sql, codeKey, { channel, target, ip: c.ip, prefix, limits, options: conf, now: c.now });
    if (!made.ok) return made;
    const message = renderCode({ channel, code: made.code, app: o.app, locale, minutes: made.minutes, domain: o.sms?.domain });
    const sent = await conf.send({ channel, to: target, code: made.code, ...message, locale: locale ?? "en" });
    return sent.ok ? { ok: true as const } : { ok: false as const, reason: "send_failed", detail: sent.reason };
  };

  const iterations = o.passwords?.iterations ?? defaultIterations();
  // How long a password check takes must not say whether the address has an account. A check costs what its hash
  // costs: PBKDF2 at its iteration count, or bcrypt (hashes moved from Supabase Auth, where every account has one,
  // random for those who never set a password). So each PBKDF2 check is topped up to the highest count stored, and an
  // address with no hash to check does the work of one that has: bcrypt or PBKDF2, picked for that address by a keyed
  // hash in the proportion the stored hashes have, the same every time it's tried. Nobody pays for both.
  // The proportions are read again every 10 minutes, and at once after a move (`supabase_moved` or `source_moved` in {meta}).
  const decoyKey = await hmacKey(utf8(`direct-auth decoys ${keys.secret}`));
  type HashStats = {
    at: number;
    marker: string | null;
    bcryptShare: number;
    bcryptCost: number;
    topIterations: number;
    /** Hashes moved from Firebase and Better Auth (scrypt), as shares of all, after bcrypt's. */
    firebaseShare: number;
    firebase: { rounds: number; memCost: number };
    betterAuthShare: number;
  };
  let stats: HashStats | undefined;
  const hashStats = async (): Promise<HashStats> => {
    const marks = await sql.all<{ value: string }>(`select value from {meta} where key in ('supabase_moved', 'source_moved') order by key`);
    const marker = marks.map((m) => m.value).join(",") || null;
    if (stats && Date.now() - stats.at < 10 * 60_000 && stats.marker === marker) return stats;
    const [n] = await sql.all<{ b: unknown; p: unknown; f: unknown; a: unknown }>(
      `select sum(case when password_hash like '$2%' then 1 else 0 end) as b, sum(case when password_hash like '$pbkdf2-%' then 1 else 0 end) as p,
         sum(case when password_hash like '$fbscrypt$%' then 1 else 0 end) as f, sum(case when password_hash like '$bascrypt$%' then 1 else 0 end) as a from {users}`,
    );
    const [one] = await sql.all<{ password_hash: string }>(`select password_hash from {users} where password_hash like '$2%' limit 1`);
    const [fire] = await sql.all<{ password_hash: string }>(`select password_hash from {users} where password_hash like '$fbscrypt$%' limit 1`);
    // The highest iteration count stored, in one row whatever the number of users: \`$pbkdf2-sha256$i=\` is 17
    // characters, then the count's digits up to the next \`$\` (one column per length, as SQLite has no regex).
    const digits = [1, 2, 3, 4, 5, 6, 7, 8, 9];
    const [top9] = await sql.all<Record<string, unknown>>(
      `select ${digits.map((d) => `max(case when substr(password_hash, ${18 + d}, 1) = '$' then cast(substr(password_hash, 18, ${d}) as integer) end) as i${d}`).join(", ")}
       from {users} where password_hash like '$pbkdf2-sha256$i=%'`,
    );
    const b = Number(n?.b ?? 0);
    const k = Number(n?.p ?? 0);
    const fb = Number(n?.f ?? 0);
    const ba = Number(n?.a ?? 0);
    const all = b + k + fb + ba;
    const top = Math.min(
      digits.reduce((m, d) => Math.max(m, Number(top9?.[`i${d}`] ?? 0) || 0), iterations),
      maxIterations(),
    );
    stats = {
      at: Date.now(),
      marker,
      bcryptShare: all ? b / all : 0,
      bcryptCost: (one && bcryptCost(one.password_hash)) || 10,
      topIterations: top,
      firebaseShare: all ? fb / all : 0,
      firebase: (fire && firebaseParams(fire.password_hash)) || { rounds: 8, memCost: 14 },
      betterAuthShare: all ? ba / all : 0,
    };
    return stats;
  };
  const decoy = async (email: string, password: string, s: HashStats) => {
    const pick = fromBase64(await hmac(decoyKey, email));
    const draw = ((pick[0]! << 24) | (pick[1]! << 16) | (pick[2]! << 8) | pick[3]!) >>> 0;
    const at = draw / 2 ** 32;
    if (at < s.bcryptShare) await burnBcrypt(password, s.bcryptCost);
    else if (at < s.bcryptShare + s.firebaseShare) await burnScrypt(password, "firebase", s.firebase);
    else if (at < s.bcryptShare + s.firebaseShare + s.betterAuthShare) await burnScrypt(password, "better-auth");
    else await burnPassword(password, s.topIterations);
  };
  const minLength = o.passwords?.minLength ?? 8;
  const passwordProblem = (p: unknown): string | null =>
    typeof p !== "string" || [...p].length < minLength ? "password_too_short" : p.length > 1024 ? "password_too_long" : null;

  const checkApple = async (a: AppleSignIn, c: Context): Promise<IdentityResult> => {
    if (!apple) return { ok: false, reason: "apple_not_configured" };
    const r = await apple.verify(a.idToken, { nonce: a.nonce, name: a.name, now: c.now });
    const now = c.now ?? Date.now();
    if (r.ok && a.nonce && !(await spend("nonce-apple", a.nonce, tokenExp(a.idToken, now), now))) return { ok: false, reason: "apple_nonce_reused" };
    return r;
  };

  /**
   * The app's authorization code becomes Apple's refresh token, kept sealed for revoking at deletion. A failure here
   * doesn't stop the sign-in: deleting the account asks the app for a new code instead.
   */
  const keepAppleToken = async (identity: Identity, a: AppleSignIn) => {
    if (!revoker || !a.authorizationCode || !identity.clientId) return;
    const kept = await revoker.exchange(a.authorizationCode, identity.clientId, a.redirectUri);
    if (kept.ok) {
      await sql.run(`update {identities} set data = ? where provider = 'apple' and subject = ?`, [
        JSON.stringify({ clientId: identity.clientId, token: kept.sealed }),
        identity.subject,
      ]);
    }
  };

  // A code costs GitHub three calls: limited per IP, as a refresh is.
  const checkGitHub = async (a: { code: string; redirectUri?: string; codeVerifier?: string }, c: Context): Promise<IdentityResult> => {
    if (!gh) return { ok: false, reason: "github_not_configured" };
    if (!a.code || a.code.length > 512) return { ok: false, reason: "github_invalid_code" };
    const now = c.now ?? Date.now();
    // Per IP; with none known (no proxy header trusted), no shared bucket one caller could fill for everyone.
    if (c.ip && !(await hit(sql, `github-ip:${c.ip}`, limits.githubPerIp, now))) return { ok: false, reason: "rate_limited" };
    return gh.exchange(a);
  };
  const checkGoogle = async (a: { idToken: string; nonce?: string }, c: Context): Promise<IdentityResult> => {
    if (!google) return { ok: false, reason: "google_not_configured" };
    const r = await google.verify(a.idToken, { nonce: a.nonce, now: c.now });
    const now = c.now ?? Date.now();
    if (r.ok && a.nonce && !(await spend("nonce-google", a.nonce, tokenExp(a.idToken, now), now))) return { ok: false, reason: "google_nonce_reused" };
    return r;
  };

  const checkEmailCode = async (a: { email: string; code: string }, c: Context): Promise<{ ok: true; email: string } | { ok: false; reason: string }> => {
    if (!o.email) return { ok: false, reason: "email_not_configured" };
    const email = normalizeEmail(a.email);
    if (!email) return { ok: false, reason: "invalid_email" };
    const r = await checkCode(sql, codeKey, { channel: "email", target: email, code: a.code, options: o.email, ip: c.ip, limits, now: c.now });
    return r.ok ? { ok: true, email } : r;
  };

  /** A new access token for the same session, saying what changed (`email`, `is_anonymous`). */
  const reissue = async (userId: string, sessionId: string, now: number): Promise<AccountResult> => {
    const user = await getUser(sql, userId);
    if (!user) return { ok: false, reason: "not_found" };
    const access = await accessToken(keys, sessions, user, sessionId, now);
    return { ok: true, user, accessToken: access.token, expiresIn: access.expiresIn };
  };

  return {
    keys,
    sql,
    issuer,

    /** The identity token an app got from Sign in with Apple, with the raw nonce it asked with, and the name Apple gave it the first time. */
    async signInWithApple(a: AppleSignIn, c: Context = {}): Promise<SignInResult> {
      const r = await checkApple(a, c);
      const signed = await finish(r, c);
      if (signed.ok && r.ok) await keepAppleToken(r.identity, a);
      return signed;
    },

    async signInWithGoogle(a: { idToken: string; nonce?: string }, c: Context = {}): Promise<SignInResult> {
      return finish(await checkGoogle(a, c), c);
    },

    /** GitHub: the code its redirect gave the app, the redirect URI, and the PKCE verifier the app made. */
    async signInWithGitHub(a: { code: string; redirectUri?: string; codeVerifier?: string }, c: Context = {}): Promise<SignInResult> {
      return finish(await checkGitHub(a, c), c);
    },

    /** A guest: an account with nothing to sign in with yet. Linking a way in later keeps its id. */
    async signInAsGuest(a: { name?: string } = {}, c: Context = {}): Promise<SignInResult> {
      if (!o.guests) return { ok: false, reason: "guests_not_configured" };
      const now = c.now ?? Date.now();
      const allowed = c.ip ? await hit(sql, `guest-ip:${c.ip}`, limits.guestPerIp, now) : await hit(sql, "guest-no-ip", limits.guestWithoutIp, now);
      if (!allowed) return { ok: false, reason: "rate_limited" };
      if (await migrationPending()) return { ok: false, reason: "migration_pending" };
      const name = typeof a.name === "string" && a.name.trim() ? a.name.trim().slice(0, 100) : null;
      const user = await createGuest(sql, name, now);
      const tokens = await createSession(sql, keys, sessions, user, c.userAgent, now);
      return { ok: true, user, tokens, created: true };
    },

    /**
     * A guest moved from Supabase Auth, back on their device: the refresh token of the anonymous session the app kept
     * from Supabase (the move stored its hash, for 180 days). It works once, for a user who is still a guest, and
     * answers a session for that same user; anything else is `invalid_token`. Supabase Auth still trades a refresh
     * token for a new one with its sign-ins off, so an old app that refreshed after the move holds a token the move
     * never saw: one Supabase has and hasn't revoked counts too, while that user's claim waits.
     */
    async claimGuest(a: { supabaseRefreshToken: string }, c: Context = {}): Promise<SignInResult> {
      const now = c.now ?? Date.now();
      const allowed = c.ip ? await hit(sql, `guest-ip:${c.ip}`, limits.guestPerIp, now) : await hit(sql, "guest-no-ip", limits.guestWithoutIp, now);
      if (!allowed) return { ok: false, reason: "rate_limited" };
      const token = typeof a.supabaseRefreshToken === "string" ? a.supabaseRefreshToken.slice(0, 1024) : "";
      // Taken and spent in one statement: two claims at once, one session.
      let [row] = await sql.all<{ user_id: string }>(`delete from {guest_claims} where hash = ? and expires_at > ? returning user_id`, [await sha256(token), now]);
      if (!row && token && sql.dialect === "postgres") {
        try {
          const [rt] = await sql.all<{ user_id: string }>(`select user_id::text as user_id from auth.refresh_tokens where token = ? and not coalesce(revoked, false)`, [token]);
          if (rt) [row] = await sql.all<{ user_id: string }>(`delete from {guest_claims} where user_id = ? and expires_at > ? returning user_id`, [String(rt.user_id), now]);
        } catch {
          // No auth.refresh_tokens here, or not readable by this role: only the tokens the move kept count.
        }
      }
      // Once: whichever token it was, that user's other claims go too.
      if (row) await sql.run(`delete from {guest_claims} where user_id = ?`, [String(row.user_id)]);
      const user = row ? await getUser(sql, String(row.user_id)) : null;
      if (!user?.isGuest) return { ok: false, reason: "invalid_token" };
      await sql.run(`update {users} set last_sign_in_at = ?, updated_at = ? where id = ?`, [now, now, user.id]);
      const tokens = await createSession(sql, keys, sessions, user, c.userAgent, now);
      return { ok: true, user, tokens, created: false };
    },

    /**
     * Email and password. Wrong address, wrong password, an account without one: all answer `invalid_credentials`,
     * in the same time, so nobody learns which addresses have accounts.
     */
    async signInWithPassword(a: { email: string; password: string }, c: Context = {}): Promise<SignInResult> {
      if (!o.passwords) return { ok: false, reason: "passwords_not_configured" };
      const email = normalizeEmail(a.email);
      if (!email) return { ok: false, reason: "invalid_email" };
      const now = c.now ?? Date.now();
      // Tries per address from one IP, tightly; per address from anywhere, loosely (a day's worth), so someone else
      // can't easily lock the owner out; per IP across addresses.
      const checks: [string, typeof limits.passwordPerIp][] = [[`password:${email}`, limits.passwordPerAccount]];
      if (c.ip) checks.unshift([`password-ip:${c.ip}`, limits.passwordPerIp], [`password-ip-account:${c.ip}:${email}`, limits.passwordPerIpAccount]);
      for (const [k, l] of checks) if ((await count(sql, k, l, now)) >= l.max) return { ok: false, reason: "rate_limited" };
      for (const [k, l] of checks) if (!(await hit(sql, k, l, now))) return { ok: false, reason: "rate_limited" };
      if (typeof a.password !== "string" || a.password.length > 1024) return { ok: false, reason: "invalid_credentials" };
      // The account's address, or any other address it has proven (a reset by code works from each of them).
      // One account, the same every time: the one signing in with the address (an email identity), then the one
      // going by it.
      const owner = await ownerOf(sql, "email", email);
      const [row] = owner ? await sql.all<{ id: string; password_hash: string | null }>(`select id, password_hash from {users} where id = ?`, [owner]) : [];
      const s = await hashStats();
      if (!row?.password_hash || (movedKind(row.password_hash) === null && pbkdf2Iterations(row.password_hash) === null)) {
        await decoy(email, a.password, s);
        return { ok: false, reason: "invalid_credentials" };
      }
      const r = await verifyPassword(a.password, row.password_hash, iterations);
      const n = pbkdf2Iterations(row.password_hash);
      if (n !== null) await topUp(a.password, n, s.topIterations);
      if (!r.ok) return { ok: false, reason: "invalid_credentials" };
      // A hash moved from elsewhere (bcrypt, scrypt), or made with fewer iterations: replaced now that the password is known.
      if (r.rehash) {
        const again = await hashPassword(a.password, iterations);
        await sql.run(`update {users} set password_hash = ? where id = ? and password_hash = ?`, [again, row.id, row.password_hash]);
      }
      await sql.run(`update {users} set last_sign_in_at = ? where id = ?`, [now, row.id]);
      const user = (await getUser(sql, row.id))!;
      const tokens = await createSession(sql, keys, sessions, user, c.userAgent, now);
      return { ok: true, user, tokens, created: false };
    },

    /**
     * Signing up with a password, or resetting it: the code `startEmail` sent proves the address, then the password
     * is set on its account (made if new) and every other session of it ends.
     */
    async setPasswordWithCode(a: { email: string; code: string; password: string }, c: Context = {}): Promise<SignInResult> {
      if (!o.passwords || !o.email) return { ok: false, reason: "passwords_not_configured" };
      const email = normalizeEmail(a.email);
      if (!email) return { ok: false, reason: "invalid_email" };
      const weak = passwordProblem(a.password);
      if (weak) return { ok: false, reason: weak };
      const r = await checkCode(sql, codeKey, { channel: "email", target: email, code: a.code, options: o.email, ip: c.ip, limits, now: c.now });
      if (!r.ok) return r;
      if (await migrationPending()) return { ok: false, reason: "migration_pending" };
      const now = c.now ?? Date.now();
      const { user: found, created } = await resolveUser(sql, { provider: "email", subject: email, email, emailVerified: true }, now);
      await sql.run(`update {users} set password_hash = ?, updated_at = ? where id = ?`, [await hashPassword(a.password, iterations), now, found.id]);
      await revokeOtherSessions(sql, found.id, null, now);
      const user = (await getUser(sql, found.id))!;
      const tokens = await createSession(sql, keys, sessions, user, c.userAgent, now);
      return { ok: true, user, tokens, created };
    },

    /** Sets or replaces the signed-in user's password (an address needed), and signs their other devices out. */
    async setPassword(userId: string, sessionId: string, password: string, c: Context = {}): Promise<AccountResult> {
      if (!o.passwords) return { ok: false, reason: "passwords_not_configured" };
      const weak = passwordProblem(password);
      if (weak) return { ok: false, reason: weak };
      const user = await getUser(sql, userId);
      if (!user) return { ok: false, reason: "not_found" };
      if (!user.email) return { ok: false, reason: "email_needed" };
      const now = c.now ?? Date.now();
      if (!(await hit(sql, `password-set:${userId}`, limits.passwordSetPerUser, now))) return { ok: false, reason: "rate_limited" };
      await sql.run(`update {users} set password_hash = ?, is_guest = 0, updated_at = ? where id = ?`, [await hashPassword(password, iterations), now, userId]);
      await revokeOtherSessions(sql, userId, sessionId, now);
      return reissue(userId, sessionId, now);
    },

    /** Removes the user's password, unless it is their last way in. */
    async removePassword(userId: string, sessionId: string, c: Context = {}): Promise<AccountResult> {
      const r = await removePasswordHash(sql, userId, c.now ?? Date.now());
      return r.ok ? reissue(userId, sessionId, c.now ?? Date.now()) : r;
    },

    /** Adds Sign in with Apple to the signed-in user (a guest becomes a full account, with the same id). */
    async linkApple(userId: string, sessionId: string, a: AppleSignIn, c: Context = {}): Promise<AccountResult> {
      // Linking adds a way in to an account for good: only a token made for this request (its nonce) will do, never
      // one replayed from elsewhere.
      if (!a.nonce) return { ok: false, reason: "nonce_needed" };
      const r = await checkApple(a, c);
      if (!r.ok) return r;
      const linked = await linkIdentity(sql, userId, r.identity, c.now);
      if (!linked.ok) return linked;
      await keepAppleToken(r.identity, a);
      return reissue(userId, sessionId, c.now ?? Date.now());
    },

    /** Adds GitHub to the signed-in account: a code made for this request (GitHub's codes work once, for ten minutes). */
    async linkGitHub(userId: string, sessionId: string, a: { code: string; redirectUri?: string; codeVerifier?: string }, c: Context = {}): Promise<AccountResult> {
      const r = await checkGitHub(a, c);
      if (!r.ok) return r;
      const linked = await linkIdentity(sql, userId, r.identity, c.now);
      return linked.ok ? reissue(userId, sessionId, c.now ?? Date.now()) : linked;
    },

    async linkGoogle(userId: string, sessionId: string, a: { idToken: string; nonce?: string }, c: Context = {}): Promise<AccountResult> {
      if (!a.nonce) return { ok: false, reason: "nonce_needed" };
      const r = await checkGoogle(a, c);
      if (!r.ok) return r;
      const linked = await linkIdentity(sql, userId, r.identity, c.now);
      return linked.ok ? reissue(userId, sessionId, c.now ?? Date.now()) : linked;
    },

    /** Adds an address (proven by the code `startEmail` sent) to the signed-in user. */
    async linkEmail(userId: string, sessionId: string, a: { email: string; code: string }, c: Context = {}): Promise<AccountResult> {
      const checked = await checkEmailCode(a, c);
      if (!checked.ok) return checked;
      const linked = await linkIdentity(sql, userId, { provider: "email", subject: checked.email, email: checked.email, emailVerified: true }, c.now);
      return linked.ok ? reissue(userId, sessionId, c.now ?? Date.now()) : linked;
    },

    /** Changes the signed-in user's address to one proven by a code: email sign-in and the password move to it. */
    async changeEmail(userId: string, sessionId: string, a: { email: string; code: string }, c: Context = {}): Promise<AccountResult> {
      const checked = await checkEmailCode(a, c);
      if (!checked.ok) return checked;
      const changed = await changeEmail(sql, userId, checked.email, c.now);
      return changed.ok ? reissue(userId, sessionId, c.now ?? Date.now()) : changed;
    },

    /** Removes one of the user's ways in (`identities()`'s `id`), unless it is the last. An Apple one is revoked at Apple. */
    async unlink(userId: string, sessionId: string, identityId: string, c: Context = {}): Promise<AccountResult> {
      const r = await unlinkIdentity(sql, userId, identityId);
      if (!r.ok) return r;
      if (r.removed.provider === "apple" && revoker && r.removed.data?.token && r.removed.data.clientId) {
        await revoker.revoke(r.removed.data.token, r.removed.data.clientId);
      }
      return reissue(userId, sessionId, c.now ?? Date.now());
    },

    /** Sends a code to an address. Answers the same whether or not someone has signed in with it. */
    async startEmail(a: { email: string; locale?: string }, c: Context = {}) {
      if (!o.email) return { ok: false as const, reason: "email_not_configured" };
      const email = normalizeEmail(a.email);
      if (!email) return { ok: false as const, reason: "invalid_email" };
      return startCode("email", email, a.locale, c);
    },

    async verifyEmail(a: { email: string; code: string }, c: Context = {}): Promise<SignInResult> {
      const r = await checkEmailCode(a, c);
      if (!r.ok) return r;
      return finish({ ok: true, identity: { provider: "email", subject: r.email, email: r.email, emailVerified: true } }, c);
    },

    /** Sends a code by SMS, only to the calling codes `sms.countries` allows. */
    async startSms(a: { phone: string; locale?: string }, c: Context = {}) {
      if (!o.sms) return { ok: false as const, reason: "sms_not_configured" };
      const phone = normalizePhone(a.phone);
      if (!phone) return { ok: false as const, reason: "invalid_phone" };
      const prefix = allowedPrefix(phone, o.sms.countries);
      if (!prefix) return { ok: false as const, reason: "country_not_allowed" };
      return startCode("sms", phone, a.locale, c, prefix);
    },

    async verifySms(a: { phone: string; code: string }, c: Context = {}): Promise<SignInResult> {
      if (!o.sms) return { ok: false, reason: "sms_not_configured" };
      const phone = normalizePhone(a.phone);
      if (!phone) return { ok: false, reason: "invalid_phone" };
      const r = await checkCode(sql, codeKey, { channel: "sms", target: phone, code: a.code, options: o.sms, ip: c.ip, limits, now: c.now });
      if (!r.ok) return r;
      return finish({ ok: true, identity: { provider: "phone", subject: phone, phone, emailVerified: false } }, c);
    },

    async refresh(refreshToken: string, c: Context = {}): Promise<{ ok: true; tokens: Tokens } | { ok: false; reason: RefreshFailure | "rate_limited" }> {
      if (c.ip && !(await hit(sql, `refresh-ip:${c.ip}`, limits.refreshPerIp, c.now ?? Date.now()))) return { ok: false, reason: "rate_limited" };
      return refreshSession(sql, keys, sessions, refreshToken, (id) => getUser(sql, id), c.now);
    },

    /** The access token's claims when this server signed it and it is still good. */
    async verifyAccessToken(token: string, c: Context = {}) {
      return checkAccessToken(keys, sessions, token, c.now);
    },

    /**
     * The access token's user, only while its session is still on: signed out (here or everywhere) ends it at once,
     * where a check of the token alone would let it work until it expires. For routes that change the account.
     */
    async signedIn(token: string, c: Context = {}): Promise<{ userId: string; sessionId: string; sessionCreatedAt: number } | null> {
      const r = await checkAccessToken(keys, sessions, token, c.now);
      if (!r.ok || typeof r.claims.sub !== "string" || typeof r.claims.sid !== "string") return null;
      const live = await liveSession(sql, r.claims.sid, c.now);
      if (!live || live.userId !== r.claims.sub) return null;
      return { userId: live.userId, sessionId: r.claims.sid, sessionCreatedAt: live.createdAt };
    },

    signOut: (sessionId: string, c: Context = {}) => revokeSession(sql, sessionId, c.now),
    /**
     * Signs out with a refresh token (a web app's cookie): its session, or with `everywhere` every session of its
     * user, which only the session's current token may do (an old copy of it ends nothing but its own session).
     */
    async signOutWithRefresh(refreshToken: string, everywhere = false, c: Context = {}): Promise<boolean> {
      const s = await sessionOfRefresh(sql, refreshToken, c.now);
      if (!s) return false;
      if (everywhere && s.current) await revokeUserSessions(sql, s.userId, c.now);
      else await revokeSession(sql, s.sessionId, c.now);
      return true;
    },
    async signOutEverywhere(userId: string, c: Context = {}) {
      await revokeUserSessions(sql, userId, c.now);
    },
    getUser: (userId: string) => getUser(sql, userId),
    identities: (userId: string) => listIdentities(sql, userId),
    sessions: (userId: string, c: Context = {}) => listSessions(sql, userId, c.now),

    /**
     * Deletes the user and everything here that was theirs, then the app's own `onDelete`. Sign in with Apple is
     * revoked first when the server has Apple's key: with the token kept at sign-in, or with `appleAuthorizationCode`
     * (a fresh Sign in with Apple) when none was kept, which is the case of accounts moved from elsewhere. Without
     * either it answers `apple_code_needed` and deletes nothing.
     */
    async deleteUser(userId: string, a: { appleAuthorizationCode?: string; redirectUri?: string } = {}): Promise<{ ok: true; appleRevoked: boolean | null } | { ok: false; reason: string }> {
      const user = await getUser(sql, userId);
      if (!user) return { ok: false, reason: "not_found" };
      let appleRevoked: boolean | null = null;
      const appleIds = revoker ? await identitiesOf(sql, userId, "apple") : [];
      for (const id of appleIds) {
        let r: { ok: boolean } | null = null;
        if (id.data?.token && id.data.clientId) r = await revoker!.revoke(id.data.token, id.data.clientId);
        if ((!r || !r.ok) && a.appleAuthorizationCode) {
          for (const clientId of id.data?.clientId ? [id.data.clientId] : o.apple!.clientIds) {
            r = await revoker!.revokeCode(a.appleAuthorizationCode, clientId, a.redirectUri);
            if (r.ok) break;
          }
        }
        if (!r) return { ok: false, reason: "apple_code_needed" };
        appleRevoked = (appleRevoked ?? true) && r.ok;
      }
      await deleteUserRows(sql, userId);
      await o.onDelete?.(user);
      return { ok: true, appleRevoked };
    },

    /**
     * Apple's server-to-server notification (the `payload` Apple posts), checked against Apple's keys. A withdrawn
     * consent or a deleted Apple account signs the user out everywhere and forgets that Apple sign-in.
     */
    async appleNotification(payload: string, c: Context = {}): Promise<{ ok: true; type: string } | { ok: false; reason: string }> {
      if (!appleJwks || !o.apple) return { ok: false, reason: "apple_not_configured" };
      // Apple's notices carry `iat` and `jti` but no `exp`: a day old at most, and each one once.
      const r = await verifyJwt(payload, {
        key: (kid, alg) => appleJwks.key(kid, alg),
        issuer: APPLE_ISSUER,
        audience: o.apple.clientIds,
        algorithms: ["RS256"],
        requireExp: false,
        maxAge: 86_400,
        now: c.now,
      });
      if (!r.ok) return { ok: false, reason: `apple_${r.reason}` };
      const now = c.now ?? Date.now();
      if (typeof r.claims.jti === "string" && !(await spend("apple-notice", r.claims.jti, now + 2 * 86_400_000, now))) return { ok: true, type: "duplicate" };
      let event: { type?: string; sub?: string; email?: string };
      try {
        event = typeof r.claims.events === "string" ? JSON.parse(r.claims.events) : (r.claims.events as typeof event);
      } catch {
        return { ok: false, reason: "bad_request" };
      }
      if (!event?.type || !event.sub) return { ok: false, reason: "bad_request" };
      const userId = await userOfIdentity(sql, "apple", event.sub);
      if (!userId) return { ok: true, type: event.type };
      if (event.type === "consent-revoked" || event.type === "account-delete") {
        await revokeUserSessions(sql, userId, c.now);
        await sql.run(`delete from {identities} where provider = 'apple' and subject = ?`, [event.sub]);
      }
      await o.onAppleNotice?.({ type: event.type, userId, subject: event.sub, email: event.email });
      return { ok: true, type: event.type };
    },

    passkeys: {
      async registrationOptions(userId: string, c: Context = {}) {
        if (!pk) return { ok: false as const, reason: "passkeys_not_configured" };
        const user = await getUser(sql, userId);
        if (!user) return { ok: false as const, reason: "not_found" };
        return { ok: true as const, ...(await pk.registrationOptions(user, c.now)) };
      },
      /** A guest who adds a passkey becomes a full account. */
      async register(userId: string, a: { challengeId: unknown; credential: unknown; name?: unknown }, c: Context = {}) {
        if (!pk) return { ok: false as const, reason: "passkeys_not_configured" };
        const r = await pk.register(userId, a, c.now);
        if (r.ok) await sql.run(`update {users} set is_guest = 0 where id = ?`, [userId]);
        return r;
      },
      async signInOptions(c: Context = {}) {
        if (!pk) return { ok: false as const, reason: "passkeys_not_configured" };
        return { ok: true as const, ...(await pk.signInOptions(c.now)) };
      },
      async signIn(a: { challengeId: unknown; credential: unknown }, c: Context = {}): Promise<SignInResult> {
        if (!pk) return { ok: false, reason: "passkeys_not_configured" };
        const r = await pk.signIn(a, c.now);
        if (!r.ok) return r;
        const user = await getUser(sql, r.userId);
        if (!user) return { ok: false, reason: "passkey_unknown" };
        const now = c.now ?? Date.now();
        await sql.run(`update {users} set last_sign_in_at = ? where id = ?`, [now, user.id]);
        const tokens = await createSession(sql, keys, sessions, user, c.userAgent, now);
        return { ok: true, user, tokens, created: false };
      },
      list: (userId: string) => (pk ? pk.list(userId) : Promise.resolve([])),
      /** Removes a passkey, unless it is the user's last way in (`last_way_in`). */
      async remove(userId: string, id: string): Promise<{ ok: true } | { ok: false; reason: "not_found" | "last_way_in" }> {
        if (!pk) return { ok: false, reason: "not_found" };
        return removePasskey(sql, userId, id);
      },
    },

    /** OpenID discovery: what Supabase's Third-Party Auth (or any API) reads to trust these tokens. */
    discovery() {
      return {
        issuer,
        jwks_uri: `${issuer}/.well-known/jwks.json`,
        id_token_signing_alg_values_supported: ["ES256"],
        subject_types_supported: ["public"],
        response_types_supported: ["id_token"],
        claims_supported: ["sub", "aud", "exp", "iat", "iss", "role", "email", "phone", "sid", "is_anonymous"],
      };
    },

    jwks: () => ({ keys: keys.public }),

    /** Clears spent codes, old counters and, with `guests.days`, guests nobody used for that long: once an hour is plenty. */
    async prune(c: Context = {}) {
      await pruneCodes(sql, c.now);
      await pruneLimits(sql, c.now);
      await sql.run(`delete from {challenges} where expires_at < ?`, [c.now ?? Date.now()]);
      await sql.run(`delete from {guest_claims} where expires_at < ?`, [c.now ?? Date.now()]);
      if (o.guests?.days) {
        for (const id of await staleGuests(sql, o.guests.days, c.now)) {
          const user = await getUser(sql, id);
          if (user && (await deleteUserRows(sql, id))) await o.onDelete?.(user);
        }
      }
    },
  };
}

export type Auth = Awaited<ReturnType<typeof createAuth>>;
