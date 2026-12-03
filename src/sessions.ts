/**
 * Sessions: a short access token anyone can check with the published keys (an ES256 JWT, an hour), and a refresh
 * token only this server can use, kept hashed, replaced at each use. A refresh token used again later (copied off a
 * device and used by someone else, or the device's own old copy) ends the whole session. Within a few seconds of its
 * first use it answers the same new token again: two tabs, or a browser restoring several, racing to refresh with one
 * token all end up with the one session.
 *
 * The access token is what Supabase (as a third-party issuer), Hasura, PostgREST or any API reads: `sub` is the
 * user's id, `role` is `authenticated`, `aud` is the audience given (`authenticated` by default, as Supabase expects).
 */

import { hmac, hmacKey, randomToken, sha256 } from "./crypto.ts";
import { utf8 } from "./base64.ts";
import { num, type Sql } from "./db/sql.ts";
import { signJwt, verifyJwt, type Claims } from "./jwt.ts";
import { staticJwks } from "./jwks.ts";
import type { SigningKeys } from "./keys.ts";
import type { User } from "./accounts.ts";

const DAY = 86_400_000;

export interface SessionOptions {
  /** The issuer's URL, the tokens' `iss`: where `/.well-known/openid-configuration` is served. */
  issuer: string;
  /** The tokens' `aud` (`authenticated`). */
  audience?: string;
  /** Seconds an access token lasts (3600). */
  accessTtl?: number;
  /** Days a session lives without being used (60). */
  idleDays?: number;
  /** Days a session lives at most, used or not (365). */
  maxDays?: number;
  /** Seconds a used refresh token still works, for racing requests (10). */
  reuseGrace?: number;
  /** More claims for the access token (an app's own), from the user. Never anything secret: anyone can read them. */
  claims?: (user: User) => Record<string, unknown> | Promise<Record<string, unknown>>;
}

export interface Tokens {
  accessToken: string;
  refreshToken: string;
  /** Seconds until the access token expires. */
  expiresIn: number;
  tokenType: "Bearer";
  sessionId: string;
}

const RESERVED = new Set(["iss", "sub", "aud", "exp", "iat", "nbf", "jti", "sid", "role", "is_anonymous"]);

export async function accessToken(keys: SigningKeys, o: SessionOptions, user: User, sessionId: string, now = Date.now()): Promise<{ token: string; expiresIn: number }> {
  const ttl = o.accessTtl ?? 3600;
  const iat = Math.floor(now / 1000);
  const extra = Object.fromEntries(Object.entries((await o.claims?.(user)) ?? {}).filter(([k]) => !RESERVED.has(k)));
  const claims: Claims = {
    ...extra,
    iss: o.issuer,
    sub: user.id,
    aud: o.audience ?? "authenticated",
    iat,
    exp: iat + ttl,
    sid: sessionId,
    role: "authenticated",
    // Supabase's own claim for a guest, so policies written for its anonymous sign-ins read the same.
    is_anonymous: user.isGuest,
    ...(user.email ? { email: user.email } : {}),
    ...(user.phone ? { phone: user.phone } : {}),
  };
  const token = await signJwt({ alg: "ES256", kid: keys.signer.kid, typ: "JWT" }, claims, keys.signer.key);
  return { token, expiresIn: ttl };
}

export async function createSession(sql: Sql, keys: SigningKeys, o: SessionOptions, user: User, userAgent?: string, now = Date.now()): Promise<Tokens> {
  const sessionId = crypto.randomUUID();
  const refresh = randomToken();
  await sql.batch([
    [
      `insert into {sessions} (id, user_id, created_at, refreshed_at, expires_at, user_agent) values (?, ?, ?, ?, ?, ?)`,
      [sessionId, user.id, now, now, now + (o.maxDays ?? 365) * DAY, userAgent?.slice(0, 300) ?? null],
    ],
    [`insert into {refresh} (hash, session_id, created_at) values (?, ?, ?)`, [await sha256(refresh), sessionId, now]],
  ]);
  const access = await accessToken(keys, o, user, sessionId, now);
  return { accessToken: access.token, refreshToken: refresh, expiresIn: access.expiresIn, tokenType: "Bearer", sessionId };
}

const successorKeys = new WeakMap<SigningKeys, Promise<CryptoKey>>();
const successorKey = (keys: SigningKeys) => {
  let k = successorKeys.get(keys);
  if (!k) successorKeys.set(keys, (k = hmacKey(utf8(`direct-auth refresh ${keys.secret}`))));
  return k;
};

export type RefreshFailure = "invalid_token" | "session_ended" | "token_reused";

export async function refreshSession(
  sql: Sql,
  keys: SigningKeys,
  o: SessionOptions,
  refreshToken: string,
  getUser: (id: string) => Promise<User | null>,
  now = Date.now(),
): Promise<{ ok: true; tokens: Tokens } | { ok: false; reason: RefreshFailure }> {
  const hash = await sha256(refreshToken);
  const [row] = await sql.all<{ session_id: string; used_at: unknown; uses: unknown; user_id: string; refreshed_at: unknown; expires_at: unknown; revoked_at: unknown }>(
    `select r.session_id, r.used_at, r.uses, s.user_id, s.refreshed_at, s.expires_at, s.revoked_at
     from {refresh} r join {sessions} s on s.id = r.session_id where r.hash = ?`,
    [hash],
  );
  if (!row) return { ok: false, reason: "invalid_token" };
  const idle = (o.idleDays ?? 60) * DAY;
  if (row.revoked_at !== null || num(row.expires_at) < now || num(row.refreshed_at) + idle < now) {
    return { ok: false, reason: "session_ended" };
  }
  // A used token works again within a few seconds (requests of one app, or tabs, racing), answering the same new token,
  // and never later: a use after that is someone else's copy, and ends the session.
  const grace = (o.reuseGrace ?? 10) * 1000;
  if (row.used_at !== null && num(row.used_at) + grace < now) {
    await revokeSession(sql, row.session_id, now);
    return { ok: false, reason: "token_reused" };
  }
  const { changes: taken } = await sql.run(
    `update {refresh} set uses = uses + 1, used_at = coalesce(used_at, ?) where hash = ? and (used_at is null or used_at >= ?)`,
    [now, hash, now - grace],
  );
  if (!taken) {
    // Gone since it was read (its session ended meanwhile): not a reuse.
    const [still] = await sql.all(`select 1 as x from {refresh} where hash = ?`, [hash]);
    if (!still) return { ok: false, reason: "invalid_token" };
    await revokeSession(sql, row.session_id, now);
    return { ok: false, reason: "token_reused" };
  }
  const user = await getUser(row.user_id);
  if (!user) return { ok: false, reason: "session_ended" };

  // The next token follows from this one under a key only the server has, so every racing request gets the same.
  const next = await hmac(await successorKey(keys), refreshToken);
  await sql.batch([
    [`insert into {refresh} (hash, session_id, created_at) values (?, ?, ?) on conflict (hash) do nothing`, [await sha256(next), row.session_id, now]],
    [`update {sessions} set refreshed_at = ? where id = ?`, [now, row.session_id]],
    // Tokens used long ago are only needed to spot a reuse; a day later they go.
    [`delete from {refresh} where session_id = ? and used_at is not null and used_at < ?`, [row.session_id, now - DAY]],
  ]);
  const access = await accessToken(keys, o, user, row.session_id, now);
  return { ok: true, tokens: { accessToken: access.token, refreshToken: next, expiresIn: access.expiresIn, tokenType: "Bearer", sessionId: row.session_id } };
}

/** The live session a refresh token belongs to, and whether that token is its current one (not used yet). */
export async function sessionOfRefresh(sql: Sql, refreshToken: string, now = Date.now()): Promise<{ sessionId: string; userId: string; current: boolean } | null> {
  const [row] = await sql.all<{ session_id: string; user_id: string; used_at: unknown }>(
    `select r.session_id, s.user_id, r.used_at from {refresh} r join {sessions} s on s.id = r.session_id
     where r.hash = ? and s.revoked_at is null and s.expires_at >= ?`,
    [await sha256(refreshToken), now],
  );
  return row ? { sessionId: row.session_id, userId: row.user_id, current: row.used_at === null } : null;
}

export async function revokeSession(sql: Sql, sessionId: string, now = Date.now()): Promise<void> {
  await sql.batch([
    [`update {sessions} set revoked_at = coalesce(revoked_at, ?) where id = ?`, [now, sessionId]],
    [`delete from {refresh} where session_id = ?`, [sessionId]],
  ]);
}

export async function revokeUserSessions(sql: Sql, userId: string, now = Date.now()): Promise<void> {
  await sql.batch([
    [`update {sessions} set revoked_at = coalesce(revoked_at, ?) where user_id = ?`, [now, userId]],
    [`delete from {refresh} where session_id in (select id from {sessions} where user_id = ?)`, [userId]],
  ]);
}

/** Ends every session of the user but `keep` (a new password signs the other devices out). */
export async function revokeOtherSessions(sql: Sql, userId: string, keep: string | null, now = Date.now()): Promise<void> {
  await sql.batch([
    [`delete from {refresh} where session_id in (select id from {sessions} where user_id = ? and id <> ?)`, [userId, keep ?? ""]],
    [`update {sessions} set revoked_at = coalesce(revoked_at, ?) where user_id = ? and id <> ?`, [now, userId, keep ?? ""]],
  ]);
}

/** Checks an access token this server signed: for an API that runs beside it. Others check it with the JWKS. */
export async function checkAccessToken(keys: SigningKeys, o: SessionOptions, token: string, now = Date.now()) {
  const jwks = staticJwks(keys.public);
  return verifyJwt(token, {
    key: (kid, alg) => jwks.key(kid, alg),
    issuer: o.issuer,
    audience: o.audience ?? "authenticated",
    algorithms: ["ES256"],
    now,
    leeway: 5,
  });
}

export interface SessionInfo {
  id: string;
  createdAt: number;
  refreshedAt: number;
  userAgent: string | null;
}

export async function listSessions(sql: Sql, userId: string, now = Date.now()): Promise<SessionInfo[]> {
  const rows = await sql.all<{ id: string; created_at: unknown; refreshed_at: unknown; user_agent: string | null }>(
    `select id, created_at, refreshed_at, user_agent from {sessions}
     where user_id = ? and revoked_at is null and expires_at > ? order by refreshed_at desc`,
    [userId, now],
  );
  return rows.map((r) => ({ id: r.id, createdAt: num(r.created_at), refreshedAt: num(r.refreshed_at), userAgent: r.user_agent }));
}

/** A session that is still on: not signed out, not past its end, its user still there. Null otherwise. */
export async function liveSession(sql: Sql, sessionId: string, now = Date.now()): Promise<{ userId: string; createdAt: number } | null> {
  const [row] = await sql.all<{ user_id: string; created_at: unknown }>(
    `select s.user_id, s.created_at from {sessions} s join {users} u on u.id = s.user_id
     where s.id = ? and s.revoked_at is null and s.expires_at > ?`,
    [sessionId, now],
  );
  return row ? { userId: row.user_id, createdAt: num(row.created_at) } : null;
}
