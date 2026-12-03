/**
 * The other sources of `direct-auth migrate`: Firebase Auth, Clerk and Auth0 from their export files, Auth.js and
 * Better Auth from their tables in the same Postgres database. Each is only a reader: it turns what the service kept
 * into `Account`s, one shape for all, and one writer moves those into direct-auth's tables, once, in one transaction.
 *
 * What a reader keeps: an address or number only once the service had checked it (a password goes with a checked
 * address), Apple, Google and GitHub accounts by their subject, anonymous users as guests (with no claim: their
 * sessions don't come over), and the password hashes direct-auth can check (bcrypt, Firebase's and Better Auth's
 * scrypt), each made PBKDF2 at its first sign-in. An id that isn't a UUID gets a new one, and the old id stays in
 * `{users}.source_id`, for the app's own tables.
 */

import type { Attention, Check, Count, MigrationSource, Query, Report, SourceOptions } from "./migrate.ts";
import { MIGRATIONS } from "./db/schema.ts";

export type Provider = "apple" | "google" | "github";

/** One user, as every reader gives it. */
export interface Account {
  /** The id the service had. */
  sourceId: string;
  /** The id here: the service's when it is a UUID, a new one otherwise. */
  id: string;
  createdAt: number;
  lastSignInAt?: number;
  /** Checked addresses, the account's own first. */
  emails: string[];
  /** Checked numbers in E.164, the account's own first. */
  phones: string[];
  name?: string;
  picture?: string;
  guest?: boolean;
  /** The hash as direct-auth keeps it (bcrypt as it is, `$fbscrypt$…`, `$bascrypt$…`). */
  password?: string;
  identities: { provider: Provider; subject: string; email?: string }[];
  /** A second factor at the source: direct-auth doesn't check one, so the move needs `--without-mfa`. */
  mfa?: boolean;
}

export interface Reading {
  accounts: Account[];
  /** The source's own counts: what stays behind and why. */
  counts: Count[];
  notes: string[];
  attention: Attention[];
  /** How many the source has in all, before any is left out. */
  total: number;
}

/** Firebase's password hash parameters (Authentication › Users › ⋮ › Password hash parameters). */
export interface FirebaseHash {
  signerKey: string;
  saltSeparator: string;
  rounds: number;
  memCost: number;
}

/** What a file source reads: the export's text, and the extras each takes. */
export interface SourceInput {
  users?: string;
  /** Auth0: the password hashes file. */
  hashes?: string;
  firebase?: FirebaseHash;
}

export interface Reader {
  id: string;
  label: string;
  /** Where the users are: export files, or tables in the database. */
  kind: "file" | "tables";
  read(q: Query, o: SourceOptions): Promise<Reading>;
}

/** As migrate's: an id with its middle taken out. (Not imported: migrate.ts imports this file.) */
const maskId = (id: string) => (id.length > 10 ? `${id.slice(0, 4)}…${id.slice(-4)}` : "…");

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const idFor = (sourceId: string) => (UUID.test(sourceId) ? sourceId.toLowerCase() : crypto.randomUUID());

export function cleanEmail(v: unknown): string | undefined {
  if (typeof v !== "string") return undefined;
  const e = v.trim().toLowerCase();
  return /^[^\s@]+@[^\s@]+$/.test(e) && e.length <= 320 ? e : undefined;
}

export function cleanPhone(v: unknown): string | undefined {
  if (typeof v !== "string") return undefined;
  const digits = v.replace(/[\s().-]/g, "").replace(/^\+/, "");
  return /^[1-9]\d{6,14}$/.test(digits) ? `+${digits}` : undefined;
}

const time = (v: unknown, fallback: number): number => {
  if (v === null || v === undefined || v === "") return fallback;
  const n = typeof v === "number" ? v : /^\d+$/.test(String(v)) ? Number(v) : Date.parse(String(v));
  return Number.isFinite(n) && n > 0 ? Math.round(n) : fallback;
};

const text = (v: unknown) => (typeof v === "string" && v.trim() ? v.trim().slice(0, 500) : undefined);

/** A count line that only shows when it isn't zero. */
const left = (counts: Count[], label: string, count: number, note: string) => {
  if (count > 0) counts.push({ label, count, note, warn: true });
};

// --- Firebase Auth ---------------------------------------------------------------------------------------------

const FIREBASE_PROVIDERS: Record<string, Provider> = { "apple.com": "apple", "google.com": "google", "github.com": "github" };
const B64 = /^[A-Za-z0-9+/]+={0,2}$/;

/**
 * `firebase auth:export users.json --format=json`: `{ users: [{ localId, email, emailVerified, passwordHash, salt,
 * phoneNumber, displayName, photoUrl, disabled, createdAt, lastSignedInAt, providerUserInfo: [{ providerId, rawId,
 * email }] }] }`. Without the hash parameters the passwords stay behind (an email code still gets those users in).
 */
/**
 * JSON, a byte order mark ahead of it or not. A file that doesn't parse says so by line, never with its text (a
 * parser's message quotes it, and an export holds addresses and hashes).
 */
function parseJson(text: string, what: string): unknown {
  const t = text.replace(/^\uFEFF/, "");
  try {
    return JSON.parse(t);
  } catch {
    let line = 1;
    try {
      // Where it stops: the position a parser gives, as a line number only.
      JSON.parse(t);
    } catch (e) {
      const at = /position (\d+)/.exec(e instanceof Error ? e.message : "")?.[1];
      if (at) line = t.slice(0, Number(at)).split("\n").length;
    }
    throw new Error(`${what} isn't valid JSON (line ${line})`);
  }
}

export function readFirebase(json: string, hash: FirebaseHash | undefined, o: { keepUnprovenPasswords?: boolean; now?: number } = {}): Reading {
  const now = o.now ?? Date.now();
  const data = parseJson(json, "the export") as { users?: Record<string, unknown>[] };
  if (!Array.isArray(data.users)) throw new Error("this isn't a Firebase export: no users list (firebase auth:export users.json --format=json)");
  const accounts: Account[] = [];
  const counts: Count[] = [];
  let disabled = 0, unverified = 0, unreadable = 0, noParams = 0, other = 0;
  const others = new Set<string>();
  for (const u of data.users) {
    const uid = text(u.localId);
    if (!uid) continue;
    if (u.disabled === true) {
      disabled += 1;
      continue;
    }
    const providers = Array.isArray(u.providerUserInfo) ? (u.providerUserInfo as Record<string, unknown>[]) : [];
    const a: Account = { sourceId: uid, id: idFor(uid), createdAt: time(u.createdAt, now), lastSignInAt: time(u.lastSignedInAt ?? u.lastLoginAt, 0) || undefined, emails: [], phones: [], name: text(u.displayName), picture: text(u.photoUrl), identities: [] };
    const email = cleanEmail(u.email);
    const hasPassword = typeof u.passwordHash === "string" && u.passwordHash !== "";
    const verified = u.emailVerified === true;
    if (email && (verified || (hasPassword && o.keepUnprovenPasswords))) a.emails.push(email);
    else if (email && hasPassword) unverified += 1;
    const phone = cleanPhone(u.phoneNumber);
    if (phone) a.phones.push(phone);
    if (hasPassword && a.emails.length) {
      if (!hash) noParams += 1;
      else if (!B64.test(String(u.passwordHash)) || (typeof u.salt === "string" && u.salt !== "" && !B64.test(u.salt))) unreadable += 1;
      else a.password = `$fbscrypt$r=${hash.rounds},m=${hash.memCost}$${hash.signerKey}$${hash.saltSeparator}$${u.salt ?? ""}$${u.passwordHash}`;
    }
    for (const p of providers) {
      const id = String(p.providerId ?? "");
      const provider = FIREBASE_PROVIDERS[id];
      if (provider && text(p.rawId)) a.identities.push({ provider, subject: String(p.rawId), email: cleanEmail(p.email) });
      else if (!["password", "phone", ""].includes(id)) {
        other += 1;
        others.add(id);
      }
    }
    // Anonymous: Firebase keeps nothing to sign in with.
    a.guest = !providers.length && !email && !phone && !hasPassword;
    if (Array.isArray(u.mfaInfo) && u.mfaInfo.length) a.mfa = true;
    accounts.push(a);
  }
  left(counts, "Disabled", disabled, "left out");
  left(counts, "Unverified", unverified, "password users whose address Firebase never verified: they move without it and the password (--keep-unproven-passwords moves both)");
  left(counts, "No hash parameters", noParams, "passwords stay behind: give the project's hash parameters, or those users sign in with an email code");
  left(counts, "Unreadable hashes", unreadable, "passwords that aren't Firebase scrypt hashes stay behind: an email code gets those users in");
  left(counts, "Other providers", other, `ways in direct-auth doesn't have (${[...others].join(", ")}): those users need another one`);
  const notes = ["Guests (anonymous users) move with their ids, but their app's Firebase session doesn't: unlike Supabase there is no claim, so a guest starts over in the new version."];
  return { accounts, counts, notes, attention: [], total: data.users.length };
}

// --- Clerk -----------------------------------------------------------------------------------------------------

/** RFC 4180 CSV: quoted fields, doubled quotes, line breaks inside quotes; a line starting with # is a comment. */
export function parseCsv(input: string): Record<string, string>[] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let quoted = false;
  let start = true;
  const s = input.replace(/^﻿/, "");
  for (let i = 0; i < s.length; i += 1) {
    const c = s[i]!;
    if (quoted) {
      if (c === '"' && s[i + 1] === '"') {
        field += '"';
        i += 1;
      } else if (c === '"') quoted = false;
      else field += c;
      continue;
    }
    if (start && c === "#") {
      while (i < s.length && s[i] !== "\n") i += 1;
      continue;
    }
    start = false;
    if (c === '"' && field === "") quoted = true;
    else if (c === ",") {
      row.push(field);
      field = "";
    } else if (c === "\n" || c === "\r") {
      if (c === "\r" && s[i + 1] === "\n") i += 1;
      row.push(field);
      if (row.some((f) => f !== "")) rows.push(row);
      row = [];
      field = "";
      start = true;
    } else field += c;
  }
  row.push(field);
  if (row.some((f) => f !== "")) rows.push(row);
  const [head, ...body] = rows;
  if (!head) return [];
  const names = head.map((h) => h.trim().toLowerCase());
  return body.map((r) => Object.fromEntries(names.map((n, i) => [n, (r[i] ?? "").trim()])));
}

const many = (v: string | undefined) => (v ?? "").split(/[|;,\s]+/).filter(Boolean);

/**
 * Clerk's dashboard export (Settings › User exports): `id, first_name, last_name, username, primary_email_address,
 * primary_phone_number, verified_email_addresses, unverified_email_addresses, verified_phone_numbers,
 * unverified_phone_numbers, totp_secret, password_digest, password_hasher, created_at`, several values in a cell
 * split by `|`; bcrypt digests `$2a$` (made by Clerk) or `$2b$` (imported). It has no Google, Apple or GitHub
 * accounts: those users get in with that provider again, which joins the account by its verified address. Nor does
 * it say who is banned: a banned user moves like any other.
 */
export function readClerk(csv: string, o: { now?: number } = {}): Reading {
  const now = o.now ?? Date.now();
  const rows = parseCsv(csv);
  if (rows.length && !("id" in rows[0]!)) throw new Error("this isn't Clerk's export: no id column");
  const accounts: Account[] = [];
  const counts: Count[] = [];
  let otherHash = 0, unverifiedOnly = 0;
  const hashers = new Set<string>();
  for (const r of rows) {
    if (!r.id) continue;
    const verified = many(r.verified_email_addresses).map(cleanEmail).filter((e): e is string => !!e);
    const primary = cleanEmail(r.primary_email_address);
    const emails = [...new Set([...(primary && verified.includes(primary) ? [primary] : []), ...verified])];
    const phonesOk = many(r.verified_phone_numbers).map(cleanPhone).filter((p): p is string => !!p);
    const primaryPhone = cleanPhone(r.primary_phone_number);
    const phones = [...new Set([...(primaryPhone && phonesOk.includes(primaryPhone) ? [primaryPhone] : []), ...phonesOk])];
    if (!emails.length && !phones.length && (many(r.unverified_email_addresses).length || many(r.unverified_phone_numbers).length)) unverifiedOnly += 1;
    const name = [r.first_name, r.last_name].filter(Boolean).join(" ") || r.username || undefined;
    const a: Account = { sourceId: r.id, id: idFor(r.id), createdAt: time(r.created_at, now), emails, phones, name, identities: [] };
    if (r.password_digest) {
      const hasher = (r.password_hasher || "bcrypt").toLowerCase();
      if (hasher === "bcrypt" && /^\$2[aby]\$\d\d\$/.test(r.password_digest) && emails.length) a.password = r.password_digest;
      else if (hasher !== "bcrypt") {
        otherHash += 1;
        hashers.add(hasher);
      }
    }
    if (r.totp_secret) a.mfa = true;
    accounts.push(a);
  }
  left(counts, "Other hashes", otherHash, `passwords hashed with ${[...hashers].join(", ")} stay behind: an email code gets those users in`);
  left(counts, "Unverified only", unverifiedOnly, "users with no verified address or number: they move with nothing to sign in with");
  return {
    accounts,
    counts,
    notes: [
      "Clerk's export has no Google, Apple or GitHub accounts: a user who signed in with one gets in with it again, and joins the account by the verified address they share.",
      "Clerk's export doesn't say who is banned: a banned user moves and signs in. Take them out after the move: delete from auth_users where source_id in ('user_…').",
    ],
    attention: [],
    total: rows.length,
  };
}

// --- Auth0 -----------------------------------------------------------------------------------------------------

const AUTH0_PROVIDERS: Record<string, Provider> = { "google-oauth2": "google", apple: "apple", github: "github" };

/** NDJSON, or a JSON array: one object per line or element. */
function records(input: string): Record<string, unknown>[] {
  const t = input.trim();
  if (!t) return [];
  if (t.startsWith("[")) return parseJson(t, "the file") as Record<string, unknown>[];
  return t.split(/\r?\n/).filter((l) => l.trim()).map((l, i) => {
    try {
      return parseJson(l, "the file") as Record<string, unknown>;
    } catch {
      throw new Error(`the file isn't valid JSON (line ${i + 1})`);
    }
  });
}

/**
 * Auth0's bulk export (`POST /api/v2/jobs/users-exports`, format json: NDJSON) with `user_id, email, email_verified,
 * phone_number, phone_verified, name, picture, blocked, created_at, last_login, identities[{ provider, connection,
 * user_id }]`. Auth0 gives no hashes in it: database users move without a password and sign in with an email code
 * (and can set a password then). A hashes file from Auth0's support (one JSON object per line, or an array, each
 * with the user's id or email and a bcrypt `passwordHash` / `password_hash`) moves theirs.
 */
export function readAuth0(ndjson: string, hashes: string | undefined, o: { keepUnprovenPasswords?: boolean; now?: number } = {}): Reading {
  const now = o.now ?? Date.now();
  const users = records(ndjson);
  if (users.length && !("user_id" in users[0]!)) throw new Error("this isn't Auth0's export: no user_id (export with the user_id field)");
  const byId = new Map<string, string>();
  // By address only within the user's connection (a line naming none: any), and for an address both call verified.
  const byEmail = new Map<string, string>();
  const emailKey = (connection: unknown, email: string) => `${typeof connection === "string" ? connection : ""}\n${email}`;
  for (const h of hashes ? records(hashes) : []) {
    const custom = h.custom_password_hash as { algorithm?: string; hash?: { value?: string } } | undefined;
    const value = String(h.passwordHash ?? h.password_hash ?? (custom?.algorithm === "bcrypt" ? custom.hash?.value : "") ?? "");
    if (!/^\$2[aby]\$\d\d\$/.test(value)) continue;
    const oid = (h._id as { $oid?: string } | undefined)?.$oid ?? (typeof h._id === "string" ? h._id : undefined);
    for (const id of [h.user_id, oid].filter((x): x is string => typeof x === "string")) byId.set(id.replace(/^auth0\|/, ""), value);
    const e = cleanEmail(h.email);
    if (e && h.email_verified !== false && h.email_verified !== "false") byEmail.set(emailKey(h.connection, e), value);
  }
  const accounts: Account[] = [];
  const counts: Count[] = [];
  let blocked = 0, unverified = 0, other = 0, withoutHash = 0;
  const others = new Set<string>();
  for (const u of users) {
    const userId = text(u.user_id);
    if (!userId) continue;
    if (u.blocked === true) {
      blocked += 1;
      continue;
    }
    const identities = Array.isArray(u.identities) ? (u.identities as Record<string, unknown>[]) : [];
    const database = identities.find((i) => i.provider === "auth0");
    const email = cleanEmail(u.email);
    const verified = u.email_verified === true || u.email_verified === "true";
    const a: Account = { sourceId: userId, id: idFor(userId), createdAt: time(u.created_at, now), lastSignInAt: time(u.last_login, 0) || undefined, emails: [], phones: [], name: text(u.name), picture: text(u.picture), identities: [] };
    if (email && (verified || (database && o.keepUnprovenPasswords))) a.emails.push(email);
    else if (email && database) unverified += 1;
    const phone = cleanPhone(u.phone_number);
    if (phone && (u.phone_verified === true || u.phone_verified === "true" || identities.some((i) => i.provider === "sms"))) a.phones.push(phone);
    for (const i of identities) {
      const provider = AUTH0_PROVIDERS[String(i.provider)];
      if (provider && i.user_id !== undefined && i.user_id !== null) a.identities.push({ provider, subject: String(i.user_id), email: verified ? email : undefined });
      else if (!["auth0", "sms", "email"].includes(String(i.provider))) {
        other += 1;
        others.add(String(i.provider));
      }
    }
    if (Array.isArray(u.multifactor) && u.multifactor.length) a.mfa = true;
    if (database && a.emails.length) {
      const h =
        byId.get(String(database.user_id ?? "")) ?? byId.get(userId.replace(/^auth0\|/, "")) ?? (verified && email ? (byEmail.get(emailKey(database.connection, email)) ?? byEmail.get(emailKey(undefined, email))) : undefined);
      if (h) a.password = h;
      else withoutHash += 1;
    }
    accounts.push(a);
  }
  left(counts, "Blocked", blocked, "left out");
  left(counts, "Unverified", unverified, "database users whose address Auth0 never verified: they move without it (--keep-unproven-passwords moves it)");
  left(counts, "Other providers", other, `ways in direct-auth doesn't have (${[...others].join(", ")}): those users need another one`);
  if (withoutHash) counts.push({ label: "No password", count: withoutHash, note: "database users sign in with an email code, and can set a password then", warn: false });
  return { accounts, counts, notes: [], attention: [], total: users.length };
}

// --- Auth.js and Better Auth: tables in the same database --------------------------------------------------------

type Columns = Map<string, Set<string>>;

async function columns(q: Query): Promise<Columns> {
  const r = await q(`select table_name, column_name from information_schema.columns where table_schema = 'public'`);
  const m: Columns = new Map();
  for (const row of r.rows) {
    if (!m.has(row.table_name!)) m.set(row.table_name!, new Set());
    m.get(row.table_name!)!.add(row.column_name!);
  }
  return m;
}

const pick = (cols: Set<string> | undefined, ...names: string[]) => names.find((n) => cols?.has(n));
const qi = (name: string) => `"${name.replace(/"/g, '""')}"`;

/** The app's foreign keys on the source's users table: they stay there; the mapping is `source_id`. */
async function keysOn(q: Query, table: string, own: string[], prefix: string): Promise<Attention[]> {
  const r = await q(`select c.conrelid::regclass::text as tbl, a.attname as col from pg_constraint c
    join pg_attribute a on a.attrelid = c.conrelid and a.attnum = c.conkey[1]
    where c.contype = 'f' and c.confrelid = to_regclass('public.${qi(table)}') order by 1, 2`);
  return r.rows
    .filter((x) => !own.includes(String(x.tbl).replace(/^public\./, "").replace(/"/g, "")))
    .map((x) => ({
      name: `${x.tbl}.${x.col}`,
      kind: "foreign key" as const,
      todo: `points at ${table}, which stays. Give it the new ids with public.${prefix}users.source_id (update … set user_id = u.id from public.${prefix}users u where u.source_id = old_id::text), then point it at public.${prefix}users(id)`,
    }));
}

/**
 * Auth.js's database adapters: `users` (or `user`, `User`) with `id, name, email, emailVerified, image`, and
 * `accounts` (`account`, `Account`) with `userId, provider, providerAccountId`, camelCase or snake_case. Verification
 * tokens are ignored. Auth.js keeps no passwords (its credentials provider is the app's own code).
 */
export const authjsReader: Reader = {
  id: "authjs",
  label: "Auth.js",
  kind: "tables",
  async read(q, o) {
    const cols = await columns(q);
    const userTable = ["users", "user", "User"].find((t) => cols.get(t)?.has("emailVerified") || cols.get(t)?.has("email_verified"));
    const accountTable = ["accounts", "account", "Account"].find((t) => pick(cols.get(t), "providerAccountId", "provider_account_id"));
    if (!userTable || !accountTable) throw new Error("no Auth.js tables in public: looked for users (emailVerified) and accounts (providerAccountId)");
    const uc = cols.get(userTable)!;
    const ac = cols.get(accountTable)!;
    const verified = pick(uc, "emailVerified", "email_verified")!;
    const created = pick(uc, "createdAt", "created_at");
    const users = await q(`select u.id::text as id, u.name::text as name, u.email::text as email, (u.${qi(verified)} is not null) as verified,
      ${pick(uc, "image") ? "u.image::text" : "null"} as image, ${created ? `(extract(epoch from u.${qi(created)}::timestamptz) * 1000)::bigint::text` : "null"} as created
      from public.${qi(userTable)} u`);
    const userCol = pick(ac, "userId", "user_id")!;
    const subjectCol = pick(ac, "providerAccountId", "provider_account_id")!;
    const ways = await q(`select a.${qi(userCol)}::text as user_id, a.provider::text as provider, a.${qi(subjectCol)}::text as subject from public.${qi(accountTable)} a`);
    const now = Date.now();
    const byUser = new Map<string, { provider: string; subject: string }[]>();
    for (const w of ways.rows) {
      if (!byUser.has(w.user_id!)) byUser.set(w.user_id!, []);
      byUser.get(w.user_id!)!.push({ provider: w.provider!, subject: w.subject! });
    }
    const accounts: Account[] = [];
    const counts: Count[] = [];
    let unverified = 0, other = 0;
    const others = new Set<string>();
    for (const u of users.rows) {
      const email = cleanEmail(u.email);
      const a: Account = { sourceId: u.id!, id: idFor(u.id!), createdAt: time(u.created, now), emails: [], phones: [], name: text(u.name), picture: text(u.image), identities: [] };
      if (email && u.verified === "t") a.emails.push(email);
      else if (email) unverified += 1;
      for (const w of byUser.get(u.id!) ?? []) {
        const provider = (["apple", "google", "github"] as const).find((p) => p === w.provider);
        if (provider) a.identities.push({ provider, subject: w.subject });
        else if (!["email", "nodemailer", "resend", "sendgrid", "postmark", "http-email", "credentials"].includes(w.provider)) {
          other += 1;
          others.add(w.provider);
        }
      }
      accounts.push(a);
    }
    left(counts, "Unverified", unverified, "addresses Auth.js never verified (an OAuth sign-in's, mostly) stay behind: those users get in with their provider");
    left(counts, "Other providers", other, `ways in direct-auth doesn't have (${[...others].join(", ")}): those users need another one`);
    const own = [accountTable, ...["sessions", "session", "Session"].filter((t) => cols.has(t))];
    return { accounts, counts, notes: ["Auth.js's tables stay as they are: drop them once the new version is the minimum."], attention: await keysOn(q, userTable, own, o.prefix), total: users.rows.length };
  },
};

/**
 * Better Auth: `user` with `id, name, email, emailVerified, image, createdAt` (and `isAnonymous`, `phoneNumber`,
 * `phoneNumberVerified` from its plugins), `account` with `userId, providerId, accountId, password`: providerId
 * `credential` is a password (its scrypt hash, `salt:key`), apple, google and github the providers' accounts.
 */
export const betterAuthReader: Reader = {
  id: "better-auth",
  label: "Better Auth",
  kind: "tables",
  async read(q, o) {
    const cols = await columns(q);
    const userTable = ["user", "users"].find((t) => pick(cols.get(t), "emailVerified", "email_verified"));
    const accountTable = ["account", "accounts"].find((t) => pick(cols.get(t), "providerId", "provider_id"));
    if (!userTable || !accountTable) throw new Error("no Better Auth tables in public: looked for user (emailVerified) and account (providerId)");
    const uc = cols.get(userTable)!;
    const ac = cols.get(accountTable)!;
    const c = (set: Set<string>, ...names: string[]) => pick(set, ...names);
    const col = (alias: string, set: Set<string>, type: string, ...names: string[]) => {
      const n = c(set, ...names);
      return n ? `${alias}.${qi(n)}::${type}` : "null";
    };
    const created = col("u", uc, "timestamptz", "createdAt", "created_at");
    const banEnds = col("u", uc, "timestamptz", "banExpires", "ban_expires");
    const users = await q(`select u.id::text as id, u.name::text as name, u.email::text as email, ${col("u", uc, "boolean", "emailVerified", "email_verified")} as verified,
      ${col("u", uc, "text", "image")} as image, ${created === "null" ? "null" : `(extract(epoch from ${created}) * 1000)::bigint`} as created,
      ${col("u", uc, "boolean", "isAnonymous", "is_anonymous")} as anonymous, ${col("u", uc, "text", "phoneNumber", "phone_number")} as phone,
      ${col("u", uc, "boolean", "phoneNumberVerified", "phone_number_verified")} as phone_verified,
      ${col("u", uc, "boolean", "twoFactorEnabled", "two_factor_enabled")} as two_factor,
      (${col("u", uc, "boolean", "banned")} is true and (${banEnds} is null or ${banEnds} > now())) as banned
      from public.${qi(userTable)} u`);
    // Its two-factor plugin: twoFactorEnabled on the user, a secret in twoFactor.
    const factorTable = ["twoFactor", "two_factor", "twoFactors", "two_factors"].find((t) => pick(cols.get(t), "userId", "user_id"));
    const withFactor = new Set(
      factorTable ? (await q(`select distinct ${col("f", cols.get(factorTable)!, "text", "userId", "user_id")} as user_id from public.${qi(factorTable)} f`)).rows.map((r) => r.user_id) : [],
    );
    const ways = await q(`select ${col("a", ac, "text", "userId", "user_id")} as user_id, ${col("a", ac, "text", "providerId", "provider_id")} as provider,
      ${col("a", ac, "text", "accountId", "account_id")} as subject, ${col("a", ac, "text", "password")} as password from public.${qi(accountTable)} a`);
    const now = Date.now();
    const byUser = new Map<string, Record<string, string | null>[]>();
    for (const w of ways.rows) {
      if (!byUser.has(w.user_id!)) byUser.set(w.user_id!, []);
      byUser.get(w.user_id!)!.push(w);
    }
    const accounts: Account[] = [];
    const counts: Count[] = [];
    let unverified = 0, other = 0, unreadable = 0, banned = 0;
    const others = new Set<string>();
    for (const u of users.rows) {
      // The admin plugin's ban, still running: left out, as Supabase's banned are.
      if (u.banned === "t") {
        banned += 1;
        continue;
      }
      const anonymous = u.anonymous === "t";
      const email = anonymous ? undefined : cleanEmail(u.email);
      const mine = byUser.get(u.id!) ?? [];
      const credential = mine.find((w) => w.provider === "credential" && w.password);
      const a: Account = { sourceId: u.id!, id: idFor(u.id!), createdAt: time(u.created, now), emails: [], phones: [], name: anonymous ? undefined : text(u.name), picture: text(u.image), identities: [], guest: anonymous };
      if (u.two_factor === "t" || withFactor.has(u.id!)) a.mfa = true;
      if (email && (u.verified === "t" || (credential && o.keepUnprovenPasswords))) a.emails.push(email);
      else if (email && credential) unverified += 1;
      const phone = u.phone_verified === "t" ? cleanPhone(u.phone) : undefined;
      if (phone) a.phones.push(phone);
      if (credential && a.emails.length) {
        const m = /^([0-9a-f]{2,128}):([0-9a-f]{128})$/.exec(credential.password!);
        if (m) a.password = `$bascrypt$${m[1]}$${m[2]}`;
        else unreadable += 1;
      }
      for (const w of mine) {
        const provider = (["apple", "google", "github"] as const).find((p) => p === w.provider);
        if (provider && w.subject) a.identities.push({ provider, subject: w.subject });
        else if (w.provider !== "credential" && w.provider !== "anonymous") {
          other += 1;
          others.add(String(w.provider));
        }
      }
      accounts.push(a);
    }
    left(counts, "Banned", banned, "left out (the admin plugin's ban, not over yet)");
    left(counts, "Unverified", unverified, "password users whose address Better Auth never verified: they move without it and the password (--keep-unproven-passwords moves both)");
    left(counts, "Unreadable hashes", unreadable, "passwords that aren't Better Auth's default scrypt (a custom hasher) stay behind: an email code gets those users in");
    left(counts, "Other providers", other, `ways in direct-auth doesn't have (${[...others].join(", ")}): those users need another one`);
    const own = [accountTable, ...["session", "sessions"].filter((t) => cols.has(t))];
    const notes = ["Better Auth's tables stay as they are: drop them once the new version is the minimum."];
    if (accounts.some((a) => a.guest)) notes.push("Guests (anonymous users) move with their ids, but not their sessions: there is no claim, so a guest starts over in the new version.");
    return { accounts, counts, notes, attention: await keysOn(q, userTable, own, o.prefix), total: users.rows.length };
  },
};

export const firebaseReader: Reader = {
  id: "firebase",
  label: "Firebase Auth",
  kind: "file",
  read: async (_q, o) => readFirebase(need(o.input?.users, "the export file"), o.input?.firebase, o),
};

export const clerkReader: Reader = {
  id: "clerk",
  label: "Clerk",
  kind: "file",
  read: async (_q, o) => readClerk(need(o.input?.users, "the CSV export")),
};

export const auth0Reader: Reader = {
  id: "auth0",
  label: "Auth0",
  kind: "file",
  read: async (_q, o) => readAuth0(need(o.input?.users, "the export file"), o.input?.hashes, o),
};

function need(v: string | undefined, what: string): string {
  if (v === undefined) throw new Error(`${what} is needed (--file)`);
  return v;
}

/**
 * Firebase's hash parameters as the console shows them (`hash_config { algorithm: SCRYPT, base64_signer_key: …,
 * base64_salt_separator: …, rounds: 8, mem_cost: 14 }`), or as JSON with those names; null when they aren't there.
 */
export function parseFirebaseHash(t: string): FirebaseHash | null {
  const get = (name: string) => new RegExp(`"?${name}"?\\s*[:=]\\s*"?([A-Za-z0-9+/=]+)"?`).exec(t)?.[1];
  const signerKey = get("base64_signer_key") ?? get("signerKey");
  const saltSeparator = get("base64_salt_separator") ?? get("saltSeparator") ?? "Bw==";
  const rounds = Number(get("rounds") ?? 8);
  const memCost = Number(get("mem_cost") ?? get("memCost") ?? 14);
  if (!signerKey || !B64.test(signerKey) || !B64.test(saltSeparator)) return null;
  // Firebase's own range (rounds 1 to 8, mem_cost 1 to 14): no more memory or time per check than that.
  if (!Number.isInteger(rounds) || rounds < 1 || rounds > 8 || !Number.isInteger(memCost) || memCost < 1 || memCost > 14) return null;
  return { signerKey, saltSeparator, rounds, memCost };
}

/** Whether `text` reads as the export `id` takes: undefined when it does, what's wrong otherwise. */
export function checkExport(id: string, text: string): string | undefined {
  try {
    if (id === "firebase") {
      const d = parseJson(text, "the export") as { users?: unknown };
      return Array.isArray(d.users) ? undefined : "not a Firebase export: no users list (firebase auth:export users.json --format=json)";
    }
    if (id === "clerk") {
      const [first] = parseCsv(text.split(/\r?\n/).filter((l) => !l.startsWith("#")).slice(0, 2).join("\n"));
      return first && "id" in first && "primary_email_address" in first ? undefined : "not Clerk's CSV export: no id and primary_email_address columns";
    }
    if (id === "auth0") {
      const [first] = records(text.trim().startsWith("[") ? text : text.split(/\r?\n/).find((l) => l.trim()) ?? "");
      return first && "user_id" in first ? undefined : "not Auth0's export: no user_id (export as json, with the user_id field)";
    }
    if (id === "auth0-hashes") {
      const all = records(text);
      return all.some((h) => /^\$2[aby]\$/.test(String(h.passwordHash ?? h.password_hash ?? (h.custom_password_hash as { hash?: { value?: string } } | undefined)?.hash?.value ?? "")))
        ? undefined
        : "no bcrypt hashes in it (passwordHash or password_hash, $2a$/$2b$)";
    }
  } catch (error) {
    // Only what this code says: a parser's own message would quote the file.
    return `it doesn't read: ${error instanceof Error && /^the (export|file) isn't valid JSON/.test(error.message) ? error.message : "not the format it should be"}`;
  }
  return undefined;
}

// --- The one writer ------------------------------------------------------------------------------------------------

/**
 * A value as SQL. Text is an E'' string, backslashes and quotes doubled: read the same whatever
 * standard_conforming_strings says (the move sets it on too).
 */
const lit = (v: string | number | boolean | null | undefined): string =>
  v === null || v === undefined
    ? "null"
    : typeof v === "number"
      ? String(Math.round(v))
      : typeof v === "boolean"
        ? String(v)
        : `E'${String(v).replace(/\0/g, "").replace(/\\/g, "\\\\").replace(/'/g, "''")}'`;

const ident = (s: string) => {
  if (!/^[a-z_][a-z0-9_]*$/.test(s)) throw new Error(`${s} is not a plain lowercase name`);
  return s;
};

/** Rows in chunks, each its own insert, so no statement grows without end; each ten a part of their own (`BATCH`). */
function inserts(table: string, cols: string, rows: string[]): string {
  const out: string[] = [];
  for (let i = 0; i < rows.length; i += 500) {
    if (i > 0 && i % 5000 === 0) out.push(BATCH);
    out.push(`insert into ${table} (${cols}) values\n  ${rows.slice(i, i + 500).join(",\n  ")};`);
  }
  return out.join("\n");
}

/**
 * Where the move's script splits into parts migrate sends one at a time, in the one transaction the first part
 * begins: a big export never makes one huge query. As a file it is a comment line, and the script runs as it is.
 */
const BATCH = "-- direct-auth: next part";

/** The move as the parts migrate sends one after another (see `BATCH`). */
export const moveParts = (sql: string): string[] => sql.split(`\n${BATCH}\n`).filter((part) => part.trim());

/** The moving accounts and their ways in, as temporary tables (`pg_temp.da_moving`, `pg_temp.da_ways`). */
function staging(accounts: readonly Account[], onCommitDrop: boolean): string {
  const drop = onCommitDrop ? " on commit drop" : "";
  const users = accounts.map((a) =>
    `(${[a.id, a.sourceId, a.emails[0], a.phones[0], a.name, a.picture, a.createdAt, a.lastSignInAt, !!a.guest, a.password].map(lit).join(", ")})`,
  );
  const ways: string[] = [];
  for (const a of accounts) {
    for (const i of a.identities) ways.push(`(${[a.id, i.provider, i.subject, i.email, a.createdAt].map(lit).join(", ")})`);
    for (const e of a.emails.slice(1)) ways.push(`(${[a.id, "email", e, e, a.createdAt].map(lit).join(", ")})`);
    for (const p of a.phones.slice(1)) ways.push(`(${[a.id, "phone", p, null, a.createdAt].map(lit).join(", ")})`);
  }
  return `drop table if exists pg_temp.da_moving;
drop table if exists pg_temp.da_ways;
create temporary table da_moving (id uuid, source_id text, email text, phone text, name text, picture text, created_at bigint, last_sign_in_at bigint, guest boolean, password text)${drop};
create temporary table da_ways (user_id uuid, provider text, subject text, email text, created_at bigint)${drop};
${BATCH}
${inserts("pg_temp.da_moving", "id, source_id, email, phone, name, picture, created_at, last_sign_in_at, guest, password", users)}
${BATCH}
${inserts("pg_temp.da_ways", "user_id, provider, subject, email, created_at", ways)}
${BATCH}
create index on pg_temp.da_moving (id);
create index on pg_temp.da_moving (source_id);
create index on pg_temp.da_moving (email);
create index on pg_temp.da_moving (phone);
create index on pg_temp.da_ways (user_id);
analyze pg_temp.da_moving;
analyze pg_temp.da_ways;`;
}

/** The move, one transaction, refused a second time (`source_moved` in `{meta}`). */
export function accountsMoveSql(accounts: readonly Account[], o: { prefix: string; source: string; now?: number }): string {
  const prefix = ident(o.prefix);
  const t = (name: string) => `public.${prefix}${name}`;
  const now = o.now ?? Date.now();
  const tables = (sql: string) => sql.replace(/\{uuid\}/g, "uuid").replace(/\{([a-z_]+)\}/g, (_m, name: string) => t(name)).replace(/public\.(\w+)_(\w+) on/g, "$1_$2 on");
  const schema = MIGRATIONS.map((m) => (typeof m === "string" ? m : m.postgres))
    .filter((m): m is string => !!m)
    .map((m) => `${tables(m)};`.replace(/create (unique )?index if not exists public\./g, "create $1index if not exists "))
    .join("\n\n");
  const older = (a: string, b: string) => `(${a}.created_at, ${a}.id) < (${b}.created_at, ${b}.id)`;
  return `-- direct-auth: moving users from ${o.source}, once (read it before running it)
begin;
set local lock_timeout = '30s';
set local search_path = '';
set local standard_conforming_strings = on;

-- 1. Once per database: run the way back first to move again.
do $$
begin
  if to_regclass('${t("meta")}') is not null then
    if exists (select 1 from ${t("meta")} where key in ('source_moved', 'supabase_moved')) then
      raise exception 'direct-auth: users were moved here already: it runs once. To move again, run the way back first';
    end if;
  end if;
end $$;

-- 2. direct-auth's tables.
create table if not exists ${t("meta")} (key text primary key, value text not null);

${schema}

insert into ${t("meta")} (key, value) values ('schema', '${MIGRATIONS.length}')
  on conflict (key) do update set value = excluded.value;

-- 3. The users, then their ways in. An address or number another account has (here already, or an older one moving)
--    stays with it; the newer account moves without it, and with no password (a password goes with an address).
${staging(accounts, true)}

do $$
declare
  taken bigint;
  emails bigint;
  phones bigint;
begin
  with x as (delete from pg_temp.da_moving m where exists (select 1 from ${t("users")} d where d.id = m.id or d.source_id = m.source_id) returning 1)
  select count(*) into taken from x;
  delete from pg_temp.da_ways w where not exists (select 1 from pg_temp.da_moving m where m.id = w.user_id);
  with x as (
    update pg_temp.da_moving m set email = null, password = null
    where m.email is not null and (
      exists (select 1 from ${t("users")} d where d.email = m.email)
      or exists (select 1 from ${t("identities")} i where i.provider = 'email' and i.subject = m.email)
      or exists (select 1 from pg_temp.da_moving o where o.email = m.email and ${older("o", "m")}))
    returning 1)
  select count(*) into emails from x;
  with x as (
    update pg_temp.da_moving m set phone = null
    where m.phone is not null and (
      exists (select 1 from ${t("users")} d where d.phone = m.phone)
      or exists (select 1 from ${t("identities")} i where i.provider = 'phone' and i.subject = m.phone)
      or exists (select 1 from pg_temp.da_moving o where o.phone = m.phone and ${older("o", "m")}))
    returning 1)
  select count(*) into phones from x;
  if taken > 0 then
    raise notice 'here already: % users with an id direct-auth has stay as they are', taken;
  end if;
  if emails + phones > 0 then
    raise notice 'shared: % addresses, % numbers another account has: they stay with it, and these move without them', emails, phones;
  end if;
end $$;

insert into ${t("users")} (id, email, phone, name, picture, created_at, updated_at, last_sign_in_at, is_guest, password_hash, source_id)
select m.id, m.email, m.phone, m.name, m.picture, m.created_at, ${now}, m.last_sign_in_at, case when m.guest then 1 else 0 end, m.password, m.source_id
from pg_temp.da_moving m
order by m.created_at, m.id;

insert into ${t("identities")} (id, user_id, provider, subject, email, created_at, last_used_at)
select pg_catalog.gen_random_uuid()::text, m.id, 'email', m.email, m.email, m.created_at, coalesce(m.last_sign_in_at, m.created_at)
from pg_temp.da_moving m where m.email is not null
on conflict (provider, subject) do nothing;

insert into ${t("identities")} (id, user_id, provider, subject, email, created_at, last_used_at)
select pg_catalog.gen_random_uuid()::text, m.id, 'phone', m.phone, null, m.created_at, coalesce(m.last_sign_in_at, m.created_at)
from pg_temp.da_moving m where m.phone is not null
on conflict (provider, subject) do nothing;

-- Apple, Google and GitHub accounts, and the further addresses and numbers: the older account first.
insert into ${t("identities")} (id, user_id, provider, subject, email, created_at, last_used_at)
select pg_catalog.gen_random_uuid()::text, w.user_id, w.provider, w.subject, w.email, w.created_at, w.created_at
from pg_temp.da_ways w
where not (w.provider = 'email' and exists (select 1 from ${t("users")} d where d.email = w.subject and d.id <> w.user_id))
  and not (w.provider = 'phone' and exists (select 1 from ${t("users")} d where d.phone = w.subject and d.id <> w.user_id))
order by w.created_at, w.user_id
on conflict (provider, subject) do nothing;

insert into ${t("meta")} (key, value) values ('source_moved', ${lit(`${o.source} ${now}`)});
delete from ${t("meta")} where key = 'supabase_pending';

commit;
`;
}

/** The way back: the moved users out (or direct-auth's tables dropped, when the move made them). */
export function accountsRollbackSql(existing: boolean, o: { prefix: string; source: string }): string {
  const t = (name: string) => `public.${ident(o.prefix)}${name}`;
  const lines = [
    `-- direct-auth: the way back from moving users from ${o.source}, written right before it ran. Read it before running it.`,
    existing
      ? "-- direct-auth's tables were there before, so they stay; the users the move brought (those with a source_id) go."
      : "-- direct-auth's tables didn't exist before, so they go, with whatever they got since (sessions, new users).",
    "begin;",
  ];
  if (existing) lines.push(`delete from ${t("users")} where source_id is not null;`, `delete from ${t("meta")} where key = 'source_moved';`);
  else for (const name of ["guest_claims", "refresh", "sessions", "identities", "passkeys", "challenges", "codes", "limits", "users", "meta"]) lines.push(`drop table if exists ${t(name)} cascade;`);
  lines.push("commit;", "");
  return lines.join("\n");
}

const n = (v: string | null | undefined) => Number(v ?? 0);

/** What the dry run says: the reader's reading, counted the same way for every source. */
export function readingReport(r: Reading, existing: boolean, label: string): Report {
  const a = r.accounts;
  const count = (f: (x: Account) => boolean) => a.filter(f).length;
  const ids = (p: Provider) => a.reduce((s, x) => s + x.identities.filter((i) => i.provider === p).length, 0);
  const counts: Count[] = [{ label: "Users", count: a.length, note: `of ${r.total} in ${label}` }];
  for (const [p, l] of [["apple", "Sign in with Apple"], ["google", "Google"], ["github", "GitHub"]] as const) if (ids(p)) counts.push({ label: l, count: ids(p) });
  counts.push({ label: "Email", count: count((x) => x.emails.length > 0), note: "checked addresses" });
  if (count((x) => x.phones.length > 0)) counts.push({ label: "Phone", count: count((x) => x.phones.length > 0) });
  if (count((x) => !!x.guest)) counts.push({ label: "Guests (anonymous)", count: count((x) => !!x.guest), note: "no claim: their sessions don't come over" });
  counts.push({ label: "Password hashes", count: count((x) => !!x.password), note: count((x) => !!x.password) ? "checked as they are, made PBKDF2 at each first sign-in" : undefined });
  const renamed = count((x) => x.id !== x.sourceId.toLowerCase());
  if (renamed) counts.push({ label: "New ids", count: renamed, note: "ids that weren't UUIDs: the old one stays in source_id" });
  // Two moving with one address: the older keeps it.
  const firstBy = new Map<string, Account>();
  let shared = 0;
  for (const x of [...a].sort((p, q) => p.createdAt - q.createdAt || (p.id < q.id ? -1 : 1))) {
    const e = x.emails[0];
    if (!e) continue;
    if (firstBy.has(e)) shared += 1;
    else firstBy.set(e, x);
  }
  if (shared) counts.push({ label: "Shared", count: shared, note: "addresses two accounts have: the older keeps it, the other moves without it", warn: true });
  const noWay = count((x) => !x.guest && !x.emails.length && !x.phones.length && !x.identities.length);
  if (noWay) counts.push({ label: "No way in", count: noWay, note: "nothing checked to sign in with: they move, but can't sign in until they're given one", warn: true });
  const mfa = count((x) => !!x.mfa);
  if (mfa) counts.push({ label: "Second factors", count: mfa, note: "direct-auth doesn't check one: they'd sign in with the first alone. The move stops unless --without-mfa", warn: true });
  counts.push(...r.counts);
  return {
    counts,
    attention: r.attention,
    notes: r.notes,
    existing,
    fks: [],
    has: { guests: a.some((x) => !!x.guest), passwords: a.some((x) => !!x.password), passkeys: false },
    mfa,
    renamed,
  };
}

/** A source made from a reader: the same four steps as Supabase's. */
export function readerSource(reader: Reader): MigrationSource {
  let last: Reading | undefined;
  return {
    id: reader.id,
    label: reader.label,
    kind: reader.kind,
    async inspect(q, o) {
      const t = (name: string) => `public.${o.prefix}${name}`;
      const one = async (sql: string) => (await q(sql)).rows[0] ?? {};
      const ours = await one(`select to_regclass('${t("users")}') is not null as users, to_regclass('${t("meta")}') is not null as meta`);
      const empty: Report = { counts: [], attention: [], notes: [], existing: false, fks: [], has: { guests: false, passwords: false, passkeys: false }, mfa: 0 };
      if (ours.users === "t" && ours.meta !== "t") return { ...empty, blocked: `${t("users")} is there and isn't direct-auth's: give another prefix (--prefix da_)` };
      if (ours.meta === "t" && (await one(`select count(*) as n from ${t("meta")} where key in ('source_moved', 'supabase_moved')`)).n !== "0") {
        return { ...empty, blocked: "users were moved here already: the move runs once. To move again, run the way back (the rollback file) first" };
      }
      try {
        last = await reader.read(q, o);
      } catch (error) {
        return { ...empty, blocked: error instanceof Error ? error.message : String(error) };
      }
      const existing = ours.users === "t";
      const report = readingReport(last, existing, reader.kind === "file" ? "the export" : `${reader.label}'s tables`);
      if (existing && last.accounts.length) {
        // Addresses direct-auth has already: they stay with whoever has them.
        let taken = 0;
        const emails = [...new Set(last.accounts.map((x) => x.emails[0]).filter((e): e is string => !!e))];
        for (let i = 0; i < emails.length; i += 1000) {
          const chunk = emails.slice(i, i + 1000).map(lit).join(", ");
          taken += n((await one(`select count(*) as n from (values ${chunk.split(", ").map((v) => `(${v})`).join(", ")}) v(e)
            where exists (select 1 from ${t("users")} d where d.email = v.e) or exists (select 1 from ${t("identities")} d where d.provider = 'email' and d.subject = v.e)`)).n);
        }
        if (taken) report.counts.push({ label: "Here already", count: taken, note: "addresses a direct-auth account has: they stay with it, and these move without them", warn: true });
      }
      report.notes.push(`A hard stop, in this order: ${reader.label}'s sign-ups off, move, then the app's new version with direct-auth as the minimum. No session comes over: everyone signs in again, as the same user.`);
      return report;
    },
    applySql(o) {
      if (!last) throw new Error("inspect first");
      const mfa = last.accounts.filter((a) => a.mfa).length;
      if (mfa && !o.allowMfaLoss) throw new Error(`${mfa} ${mfa === 1 ? "user has" : "users have"} a second factor, which direct-auth doesn't check: --without-mfa moves them knowing that`);
      return accountsMoveSql(last.accounts, { prefix: o.prefix, source: reader.label });
    },
    rollbackSql: (report, o) => accountsRollbackSql(report.existing, { prefix: o.prefix, source: reader.label }),
    async verify(q, o) {
      if (!last) throw new Error("inspect first");
      const t = (name: string) => `public.${o.prefix}${name}`;
      const one = async (sql: string) => (await q(sql)).rows[0] ?? {};
      // Kept past the transaction (no on commit drop): it only sets standard_conforming_strings for its own while.
      try {
        for (const part of moveParts(`begin;\nset local standard_conforming_strings = on;\n${staging(last.accounts, false)}\ncommit;`)) await q(part);
      } catch (error) {
        await q("rollback").catch(() => {});
        throw error;
      }
      try {
        const c = await one(`select
          (select count(*) from pg_temp.da_moving) as expected,
          (select count(*) from pg_temp.da_moving m where not exists (select 1 from ${t("users")} d where d.source_id = m.source_id)) as missing,
          (select count(*) from pg_temp.da_moving m join ${t("users")} d on d.source_id = m.source_id where d.id <> m.id) as other_id,
          (select count(*) from pg_temp.da_moving m join ${t("users")} d on d.id = m.id where m.guest and d.is_guest <> 1) as guests_missing,
          (select count(*) from pg_temp.da_moving m join ${t("users")} d on d.id = m.id where m.password is not null and d.email = m.email and d.password_hash is null) as passwords_missing,
          (select count(*) from pg_temp.da_moving m join ${t("users")} d on d.id = m.id where m.email is not null and d.email is distinct from m.email) as emails_elsewhere,
          (select count(*) from pg_temp.da_ways w where w.provider in ('apple', 'google', 'github')
             and not exists (select 1 from ${t("identities")} x where x.provider = w.provider and x.subject = w.subject)) as ways_missing,
          (select count(*) from pg_temp.da_ways w where w.provider in ('apple', 'google', 'github')
             and exists (select 1 from ${t("identities")} x where x.provider = w.provider and x.subject = w.subject and x.user_id <> w.user_id)) as ways_elsewhere`);
        const checks: Check[] = [];
        checks.push({ label: "Users", ok: n(c.missing) === 0 && n(c.other_id) === 0, detail: n(c.missing) ? `${n(c.missing)} of ${n(c.expected)} not moved` : n(c.other_id) ? `${n(c.other_id)} under another id` : `all ${n(c.expected)} here` });
        checks.push({ label: "Ways in", ok: n(c.ways_missing) === 0, detail: n(c.ways_missing) ? `${n(c.ways_missing)} Apple, Google or GitHub accounts missing` : "every Apple, Google and GitHub account, every checked address and number" });
        const shared = n(c.emails_elsewhere) + n(c.ways_elsewhere);
        checks.push({
          label: "Shared",
          ok: shared === 0,
          detail: shared
            ? `${shared} moved without an address or account another user has: two accounts of one person. Run the way back, find who made the other (sign-ups on before the move?), then move again`
            : "no address or account split between two users",
        });
        checks.push({ label: "Guests", ok: n(c.guests_missing) === 0, detail: n(c.guests_missing) ? `${n(c.guests_missing)} missing` : "all there" });
        checks.push({ label: "Passwords", ok: n(c.passwords_missing) === 0, detail: n(c.passwords_missing) ? `${n(c.passwords_missing)} hashes missing` : "every one with a checked address" });
        const sample = await q(`select m.id, (d.id is not null) as there, (d.email is not distinct from m.email or m.email is null) as same_email
          from pg_temp.da_moving m left join ${t("users")} d on d.source_id = m.source_id order by random() limit 5`);
        const wrong = sample.rows.filter((r) => r.there !== "t" || r.same_email !== "t");
        checks.push({
          label: "Sample",
          ok: wrong.length === 0,
          detail: sample.rows.length ? `${sample.rows.map((r) => maskId(r.id ?? "")).join(", ")}${wrong.length ? `: ${wrong.map((r) => maskId(r.id ?? "")).join(", ")} differ` : ": the same users"}` : "nobody to sample",
        });
        return checks;
      } finally {
        await q("drop table if exists pg_temp.da_moving; drop table if exists pg_temp.da_ways;").catch(() => {});
      }
    },
  };
}

export const READERS: readonly Reader[] = [firebaseReader, authjsReader, betterAuthReader, clerkReader, auth0Reader];
