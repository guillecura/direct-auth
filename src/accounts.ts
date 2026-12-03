/**
 * From an identity to a user: the one it already belongs to; else the user with the same address or number, when
 * the provider checked it (so Apple and Google with the same Gmail are one person); else a new user. A provider's
 * address that nobody checked is kept on the identity, never used to join two accounts.
 */

import { num, type Sql } from "./db/sql.ts";
import type { Identity } from "./providers/identity.ts";

/**
 * Whether the user's password is one they are known to know: one set here (PBKDF2). A hash moved from Supabase
 * (bcrypt) may be the random one GoTrue gives every user made without a password, so it isn't counted as a way in
 * (removing everything else would leave the account with nothing anyone knows) until it has signed someone in, and
 * been replaced with PBKDF2 then. It signs in all the same, and `hasPassword` says so: any stored hash is a password,
 * and the user can remove it.
 */
export const provenPassword = (hash: string | null | undefined): boolean => !!hash && hash.startsWith("$pbkdf2-");

export interface User {
  id: string;
  email: string | null;
  phone: string | null;
  name: string | null;
  picture: string | null;
  createdAt: number;
  lastSignInAt: number | null;
  /** Made with nothing to sign in with yet (`POST /guest`): it becomes a full account when a way in is linked. */
  isGuest: boolean;
  hasPassword: boolean;
}

interface UserRow {
  id: string;
  email: string | null;
  phone: string | null;
  name: string | null;
  picture: string | null;
  created_at: unknown;
  last_sign_in_at: unknown;
  is_guest: unknown;
  password_hash: string | null;
}

const toUser = (r: UserRow): User => ({
  id: r.id,
  email: r.email,
  phone: r.phone,
  name: r.name,
  picture: r.picture,
  createdAt: num(r.created_at),
  lastSignInAt: r.last_sign_in_at === null ? null : num(r.last_sign_in_at),
  isGuest: num(r.is_guest) === 1,
  hasPassword: !!r.password_hash,
});

export async function getUser(sql: Sql, id: string): Promise<User | null> {
  const [row] = await sql.all<UserRow>(`select * from {users} where id = ?`, [id]);
  return row ? toUser(row) : null;
}

async function byIdentity(sql: Sql, i: Identity): Promise<string | null> {
  const [row] = await sql.all<{ user_id: string }>(`select user_id from {identities} where provider = ? and subject = ?`, [i.provider, i.subject]);
  return row?.user_id ?? null;
}

/**
 * Who has this address or number: an account's own sign-in with it (an email or phone identity, so a second
 * address an account proved counts), then the one it goes by. One answer, the same every time.
 */
export async function ownerOf(sql: Sql, kind: "email" | "phone", value: string, except?: string): Promise<string | null> {
  const [row] = await sql.all<{ id: string }>(
    `select id from (
       select user_id as id, 0 as rank, created_at from {identities} where provider = ? and subject = ?${except ? " and user_id <> ?" : ""}
       union all select id, 1 as rank, created_at from {users} where ${kind === "email" ? "email" : "phone"} = ?${except ? " and id <> ?" : ""}
     ) x order by rank, created_at, id limit 1`,
    except ? [kind, value, except, value, except] : [kind, value, value],
  );
  return row?.id ?? null;
}

async function byVerified(sql: Sql, i: Identity): Promise<string | null> {
  if (i.phone) {
    const id = await ownerOf(sql, "phone", i.phone);
    if (id) return id;
  }
  if (i.email && i.emailVerified) {
    const id = await ownerOf(sql, "email", i.email);
    if (id) return id;
  }
  return null;
}

/** The user `identity` signs in as, made or joined as needed. `created` says whether the user is new. */
export async function resolveUser(sql: Sql, identity: Identity, now = Date.now()): Promise<{ user: User; created: boolean }> {
  for (let attempt = 0; attempt < 2; attempt += 1) {
    let userId = await byIdentity(sql, identity);
    let created = false;
    try {
      if (!userId) {
        userId = await byVerified(sql, identity);
        const statements: (readonly [string, readonly unknown[]])[] = [];
        if (!userId) {
          userId = crypto.randomUUID();
          created = true;
          statements.push([
            `insert into {users} (id, email, phone, name, picture, created_at, updated_at) values (?, ?, ?, ?, ?, ?, ?)`,
            [userId, identity.emailVerified ? identity.email ?? null : null, identity.phone ?? null, identity.name ?? null, identity.picture ?? null, now, now],
          ]);
        }
        statements.push([
          `insert into {identities} (id, user_id, provider, subject, email, created_at, last_used_at) values (?, ?, ?, ?, ?, ?, ?)`,
          [crypto.randomUUID(), userId, identity.provider, identity.subject, identity.email ?? null, now, now],
        ]);
        await sql.batch(statements);
      }
    } catch (e) {
      // Two first sign-ins at once: the other one made the row. Read it again.
      if (attempt === 0 && /unique|constraint|duplicate/i.test(String((e as Error)?.message))) continue;
      throw e;
    }

    // What the provider vouches for fills in what the user doesn't have yet; nothing the user has is overwritten.
    await sql.batch([
      [`update {identities} set last_used_at = ?, email = coalesce(?, email) where provider = ? and subject = ?`, [now, identity.email ?? null, identity.provider, identity.subject]],
      [
        `update {users} set last_sign_in_at = ?, updated_at = ?,
           name = coalesce(name, ?), picture = coalesce(picture, ?)
         where id = ?`,
        [now, now, identity.name ?? null, identity.picture ?? null, userId],
      ],
    ]);
    if (identity.emailVerified && identity.email) {
      await sql.run(`update {users} set email = ? where id = ? and email is null and not exists (select 1 from {users} u where u.email = ?)`, [identity.email, userId, identity.email]);
    }
    if (identity.phone) {
      await sql.run(`update {users} set phone = ? where id = ? and phone is null and not exists (select 1 from {users} u where u.phone = ?)`, [identity.phone, userId, identity.phone]);
    }
    const user = await getUser(sql, userId);
    if (!user) throw new Error("the user was deleted while signing in");
    return { user, created };
  }
  throw new Error("could not resolve the user");
}

export interface IdentityInfo {
  id: string;
  provider: string;
  subject: string;
  email: string | null;
  createdAt: number;
  lastUsedAt: number;
}

/** The identities of one provider a user has, with what is kept for each (Apple's sealed token). */
export async function identitiesOf(sql: Sql, userId: string, provider: string): Promise<{ subject: string; data: Record<string, string> | null }[]> {
  const rows = await sql.all<{ subject: string; data: string | null }>(`select subject, data from {identities} where user_id = ? and provider = ?`, [userId, provider]);
  return rows.map((r) => ({ subject: r.subject, data: r.data ? (JSON.parse(r.data) as Record<string, string>) : null }));
}

export async function userOfIdentity(sql: Sql, provider: string, subject: string): Promise<string | null> {
  const [row] = await sql.all<{ user_id: string }>(`select user_id from {identities} where provider = ? and subject = ?`, [provider, subject]);
  return row?.user_id ?? null;
}

export async function listIdentities(sql: Sql, userId: string): Promise<IdentityInfo[]> {
  const rows = await sql.all<{ id: string; provider: string; subject: string; email: string | null; created_at: unknown; last_used_at: unknown }>(
    `select id, provider, subject, email, created_at, last_used_at from {identities} where user_id = ? order by created_at`,
    [userId],
  );
  return rows.map((r) => ({ id: r.id, provider: r.provider, subject: r.subject, email: r.email, createdAt: num(r.created_at), lastUsedAt: num(r.last_used_at) }));
}

/** Everything the user had here, gone: identities, sessions and their tokens, the user. */
export async function deleteUserRows(sql: Sql, userId: string): Promise<boolean> {
  const before = await getUser(sql, userId);
  if (!before) return false;
  await sql.batch([
    [`delete from {refresh} where session_id in (select id from {sessions} where user_id = ?)`, [userId]],
    [`delete from {sessions} where user_id = ?`, [userId]],
    [`delete from {identities} where user_id = ?`, [userId]],
    [`delete from {passkeys} where user_id = ?`, [userId]],
    [`delete from {challenges} where user_id = ?`, [userId]],
    [`delete from {codes} where target = ? or target = ?`, [before.email ?? "", before.phone ?? ""]],
    [`delete from {users} where id = ?`, [userId]],
  ]);
  return true;
}

/** A guest: an account with nothing to sign in with yet, kept on the device's session until a way in is linked. */
export async function createGuest(sql: Sql, name: string | null, now = Date.now()): Promise<User> {
  const id = crypto.randomUUID();
  await sql.run(
    `insert into {users} (id, name, created_at, updated_at, last_sign_in_at, is_guest) values (?, ?, ?, ?, ?, 1)`,
    [id, name, now, now, now],
  );
  return (await getUser(sql, id))!;
}

export type LinkFailure = "identity_in_use" | "not_found";

/**
 * Adds `identity` to the signed-in user, keeping their id (a guest becomes a full account). An identity that
 * already signs someone else in, or an address that is someone else's, answers `identity_in_use`: the app decides
 * (switch to that account, or keep this one).
 */
export async function linkIdentity(sql: Sql, userId: string, identity: Identity, now = Date.now()): Promise<{ ok: true; user: User } | { ok: false; reason: LinkFailure }> {
  const user = await getUser(sql, userId);
  if (!user) return { ok: false, reason: "not_found" };
  const owner = await byIdentity(sql, identity);
  if (owner && owner !== userId) return { ok: false, reason: "identity_in_use" };
  if (identity.provider === "email" || identity.provider === "phone") {
    if (await ownerOf(sql, identity.provider, identity.subject, userId)) return { ok: false, reason: "identity_in_use" };
  }
  // An Apple or Google account whose checked address or number is another account's: the same person has that
  // account already, which a sign-in with it would open. The app decides, as for an identity in use.
  if (!owner && identity.email && identity.emailVerified && (await ownerOf(sql, "email", identity.email, userId))) return { ok: false, reason: "identity_in_use" };
  if (!owner && identity.phone && (await ownerOf(sql, "phone", identity.phone, userId))) return { ok: false, reason: "identity_in_use" };
  if (!owner) {
    try {
      await sql.run(
        `insert into {identities} (id, user_id, provider, subject, email, created_at, last_used_at) values (?, ?, ?, ?, ?, ?, ?)`,
        [crypto.randomUUID(), userId, identity.provider, identity.subject, identity.email ?? null, now, now],
      );
    } catch (e) {
      if (/unique|constraint|duplicate/i.test(String((e as Error)?.message))) return { ok: false, reason: "identity_in_use" };
      throw e;
    }
  }
  await sql.run(
    `update {users} set is_guest = 0, updated_at = ?, name = coalesce(name, ?), picture = coalesce(picture, ?) where id = ?`,
    [now, identity.name ?? null, identity.picture ?? null, userId],
  );
  if (identity.emailVerified && identity.email) {
    await sql.run(`update {users} set email = ? where id = ? and email is null and not exists (select 1 from {users} u where u.email = ?)`, [identity.email, userId, identity.email]);
  }
  if (identity.phone) {
    await sql.run(`update {users} set phone = ? where id = ? and phone is null and not exists (select 1 from {users} u where u.phone = ?)`, [identity.phone, userId, identity.phone]);
  }
  return { ok: true, user: (await getUser(sql, userId))! };
}

/**
 * The account's address becomes `email` (already proven by a code): the email sign-in moves with it, and a
 * password keeps working with the new address.
 */
export async function changeEmail(sql: Sql, userId: string, email: string, now = Date.now()): Promise<{ ok: true; user: User } | { ok: false; reason: LinkFailure }> {
  const user = await getUser(sql, userId);
  if (!user) return { ok: false, reason: "not_found" };
  if (user.email === email) return { ok: true, user };
  const [taken] = await sql.all<{ id: string }>(
    `select id from {users} where email = ? and id <> ?
     union select user_id as id from {identities} where provider = 'email' and subject = ? and user_id <> ?`,
    [email, userId, email, userId],
  );
  if (taken) return { ok: false, reason: "identity_in_use" };
  const statements: (readonly [string, readonly unknown[]])[] = [];
  if (user.email) statements.push([`delete from {identities} where user_id = ? and provider = 'email' and subject = ?`, [userId, user.email]]);
  statements.push(
    [
      `insert into {identities} (id, user_id, provider, subject, email, created_at, last_used_at) values (?, ?, 'email', ?, ?, ?, ?)
       on conflict (provider, subject) do nothing`,
      [crypto.randomUUID(), userId, email, email, now, now],
    ],
    [`update {users} set email = ?, is_guest = 0, updated_at = ? where id = ?`, [email, now, userId]],
  );
  try {
    await sql.batch(statements);
  } catch (e) {
    if (/unique|constraint|duplicate/i.test(String((e as Error)?.message))) return { ok: false, reason: "identity_in_use" };
    throw e;
  }
  return { ok: true, user: (await getUser(sql, userId))! };
}

/** How many ways in a user has: identities, passkeys, and a password while they have an address to use it with. */
export async function waysIn(sql: Sql, userId: string): Promise<{ identities: number; passkeys: number; password: boolean }> {
  const [i] = await sql.all<{ n: unknown }>(`select count(*) as n from {identities} where user_id = ?`, [userId]);
  const [p] = await sql.all<{ n: unknown }>(`select count(*) as n from {passkeys} where user_id = ?`, [userId]);
  const [u] = await sql.all<{ email: string | null; password_hash: string | null; addresses: unknown }>(
    `select email, password_hash, (select count(*) from {identities} e where e.user_id = u.id and e.provider = 'email') as addresses from {users} u where id = ?`,
    [userId],
  );
  return { identities: num(i?.n), passkeys: num(p?.n), password: (!!u?.email || num(u?.addresses) > 0) && provenPassword(u?.password_hash ?? null) };
}

/**
 * The statement every removal of a way in starts with: the user's row, locked until the removal commits (Postgres),
 * so two removals at once take turns and the second sees what the first left. SQLite and D1 run one batch at a time.
 */
const LOCK = `update {users} set updated_at = updated_at where id = ?`;
/** A password that has worked here (PBKDF2), with an address to use it with: one way in, as SQL on `u`. */
const PASSWORD_WAY = (except: string) =>
  `u.password_hash like '$pbkdf2-%' and (${except} or exists (select 1 from {identities} e where e.user_id = u.id and e.provider = 'email' and e.id <> ?))`;

/** Removes a passkey of the user unless it is their last way in, in one statement after the lock. */
export async function removePasskey(sql: Sql, userId: string, id: string): Promise<{ ok: true } | { ok: false; reason: "not_found" | "last_way_in" }> {
  const [mine] = await sql.all<{ id: string }>(`select id from {passkeys} where id = ? and user_id = ?`, [id, userId]);
  if (!mine) return { ok: false, reason: "not_found" };
  await sql.batch([
    [LOCK, [userId]],
    [
      `delete from {passkeys} where id = ? and user_id = ? and (
        (select count(*) from {identities} i where i.user_id = ?)
        + (select count(*) from {passkeys} o where o.user_id = ? and o.id <> ?)
        + (select count(*) from {users} u where u.id = ? and ${PASSWORD_WAY("u.email is not null")})
      ) >= 1`,
      [id, userId, userId, userId, id, userId, ""],
    ],
  ]);
  const [still] = await sql.all<{ id: string }>(`select id from {passkeys} where id = ?`, [id]);
  return still ? { ok: false, reason: "last_way_in" } : { ok: true };
}

/** Removes the user's password unless it is their last way in, in one statement after the lock. */
export async function removePasswordHash(sql: Sql, userId: string, now = Date.now()): Promise<{ ok: true } | { ok: false; reason: "not_found" | "last_way_in" }> {
  const [had] = await sql.all<{ password_hash: string | null }>(`select password_hash from {users} where id = ?`, [userId]);
  if (!had?.password_hash) return { ok: false, reason: "not_found" };
  await sql.batch([
    [LOCK, [userId]],
    [
      `update {users} set password_hash = null, updated_at = ? where id = ? and password_hash is not null and (
        (select count(*) from {identities} i where i.user_id = ?) + (select count(*) from {passkeys} p where p.user_id = ?)
      ) >= 1`,
      [now, userId, userId, userId],
    ],
  ]);
  const [u] = await sql.all<{ password_hash: string | null }>(`select password_hash from {users} where id = ?`, [userId]);
  return u?.password_hash ? { ok: false, reason: "last_way_in" } : { ok: true };
}

/**
 * Removes one of the user's identities, unless it is their last way in. Removing the address the account goes by
 * clears it (and with it the password's use, which needs an address).
 */
export async function unlinkIdentity(
  sql: Sql,
  userId: string,
  identityId: string,
): Promise<{ ok: true; removed: { provider: string; subject: string; data: Record<string, string> | null } } | { ok: false; reason: "not_found" | "last_way_in" }> {
  const [row] = await sql.all<{ provider: string; subject: string; data: string | null }>(
    `select provider, subject, data from {identities} where id = ? and user_id = ?`,
    [identityId, userId],
  );
  if (!row) return { ok: false, reason: "not_found" };
  const now = Date.now();
  // One statement decides, after the lock: what's left (the other identities, the passkeys, a password with an
  // address still to use it with) must be one way in at least. Two removals at once can't both pass.
  await sql.batch([
    [LOCK, [userId]],
    [
      `delete from {identities} where id = ? and user_id = ? and (
        (select count(*) from {identities} o where o.user_id = ? and o.id <> ?)
        + (select count(*) from {passkeys} p where p.user_id = ?)
        + (select count(*) from {users} u where u.id = ? and ${PASSWORD_WAY("(u.email is not null and not (? = 'email' and u.email = ?))")})
      ) >= 1`,
      [identityId, userId, userId, identityId, userId, userId, row.provider, row.subject, identityId],
    ],
    // The address or number the account went by goes with it.
    [
      `update {users} set email = null, updated_at = ? where id = ? and ? = 'email' and email = ? and not exists (select 1 from {identities} where id = ?)`,
      [now, userId, row.provider, row.subject, identityId],
    ],
    [
      `update {users} set phone = null, updated_at = ? where id = ? and ? = 'phone' and phone = ? and not exists (select 1 from {identities} where id = ?)`,
      [now, userId, row.provider, row.subject, identityId],
    ],
  ]);
  const [still] = await sql.all<{ id: string }>(`select id from {identities} where id = ?`, [identityId]);
  if (still) return { ok: false, reason: "last_way_in" };
  return { ok: true, removed: { provider: row.provider, subject: row.subject, data: row.data ? (JSON.parse(row.data) as Record<string, string>) : null } };
}

/** Guests nobody has used for `days` (a moved guest whose claim still waits isn't): their ids, for deleting (oldest first, at most `limit`). */
export async function staleGuests(sql: Sql, days: number, now = Date.now(), limit = 500): Promise<string[]> {
  const cutoff = now - days * 86_400_000;
  const rows = await sql.all<{ id: string }>(
    `select u.id from {users} u
     where u.is_guest = 1 and coalesce(u.last_sign_in_at, u.created_at) < ?
       and not exists (select 1 from {sessions} s where s.user_id = u.id and s.refreshed_at >= ?)
       and not exists (select 1 from {guest_claims} g where g.user_id = u.id and g.expires_at > ?)
     order by u.created_at limit ?`,
    [cutoff, cutoff, now, limit],
  );
  return rows.map((r) => r.id);
}
