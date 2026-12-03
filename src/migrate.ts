/**
 * `direct-auth migrate`: users moved from another auth service into direct-auth's tables, once, in the same
 * database. Each source (Supabase Auth; Firebase Auth, Auth.js, Better Auth, Clerk and Auth0, in sources.ts) says four things:
 *
 *   inspect      what would move and what needs a hand (counts only, never an address)
 *   applySql     the move, one transaction; it refuses to run a second time
 *   rollbackSql  the way back, written before applying
 *   verify       that what should have moved did
 *
 * and the steps after. A new source is one more object in `SOURCES`.
 */

import { READERS, readerSource, type SourceInput } from "./sources.ts";
import { B64URL, CLAIM_DAYS, CONFIRMED_AT_ONCE, ELIGIBLE, EMAIL_OF, GUEST_TOKENS, MOVED_PASSWORD, PHONE_OF, SSO, supabaseMoveSql } from "./supabase.ts";

export type Query = (sql: string) => Promise<{ rows: Record<string, string | null>[]; notices: string[] }>;

export interface Count {
  label: string;
  count: number;
  /** What happens to them, when it isn't "they move". */
  note?: string;
  /** Not moving, or moving with something lost: worth reading. */
  warn?: boolean;
}

export interface Attention {
  /** What it is, by name: `public.handle_new_user()`, `public.profiles.id`. */
  name: string;
  kind: "foreign key" | "trigger" | "function" | "policy" | "view" | "claim";
  /** What to do about it, or that nothing needs doing. */
  todo: string;
  /** Moved by the script itself (a foreign key), rather than by hand. */
  automatic?: boolean;
}

export interface ForeignKey {
  table: string;
  column: string;
  constraint: string;
  onDelete: string;
  /** All it says (`pg_get_constraintdef`): on delete, on update, deferrable, as it is now. */
  definition: string;
  /** On a partitioned table: moved on the table (its partitions follow), and never NOT VALID. */
  partitioned?: boolean;
}

export interface Report {
  counts: Count[];
  attention: Attention[];
  notes: string[];
  /** Why it can't go ahead (moved already, or a table of the same name that isn't direct-auth's, say). */
  blocked?: string;
  /** direct-auth's tables are there already (the server started once): the way back keeps them. */
  existing: boolean;
  fks: ForeignKey[];
  /** What the next steps need to know. */
  has: { guests: boolean; passwords: boolean; passkeys: boolean };
  /** Users moving who have a second factor direct-auth won't check: the move needs `--without-mfa`. */
  mfa: number;
  /** Guests moving with a Supabase refresh token to claim their account with. */
  claimable?: number;
  /** Users given a new id (theirs wasn't a UUID): the old one is in `{users}.source_id`. */
  renamed?: number;
}

export interface Check {
  label: string;
  ok: boolean;
  detail: string;
}

export interface SourceOptions {
  prefix: string;
  /**
   * Unproven addresses' passwords move too (`--keep-unproven-passwords`): Supabase's confirmed the moment they signed
   * up; for the others, a password user's address the service never verified (moved as checked, with the password).
   */
  keepUnprovenPasswords?: boolean;
  /** What a file source reads (the export's text, Auth0's hashes, Firebase's hash parameters). */
  input?: SourceInput;
}

export interface MigrationSource {
  id: string;
  label: string;
  /** Where the users are: the database itself (Supabase, Auth.js, Better Auth), or export files. */
  kind?: "tables" | "file";
  inspect(q: Query, o: SourceOptions): Promise<Report>;
  applySql(o: SourceOptions & { allowMfaLoss?: boolean }): string;
  /** Built from a dry run made right before the move, so it puts back what was there then. */
  rollbackSql(report: Report, o: SourceOptions): string;
  verify(q: Query, o: SourceOptions): Promise<Check[]>;
}

/** An id with its middle taken out: enough to find it again, not to read it off a screen. */
export const maskId = (id: string) => (id.length > 10 ? `${id.slice(0, 4)}…${id.slice(-4)}` : "…");

/** Supabase's own schemas: what isn't the app's. */
const SYSTEM = ["auth", "storage", "realtime", "supabase_functions", "supabase_migrations", "extensions", "graphql", "graphql_public", "vault", "pgsodium", "pgsodium_masks", "net", "cron", "pgbouncer", "pg_catalog", "information_schema", "_realtime", "_analytics", "pgmq", "pgtle"];
const notSystem = (col: string) => `${col} not in (${SYSTEM.map((s) => `'${s}'`).join(", ")}) and ${col} not like 'pg\\_%'`;

const n = (v: string | null | undefined) => Number(v ?? 0);

/** Which identities move: Apple and Google always; an address or number only once confirmed. */
const IDENTITY_MOVES = `coalesce(i.provider_id, '') <> '' and (i.provider in ('apple', 'google', 'github')
  or (i.provider = 'email' and u.email_confirmed_at is not null and not ${SSO("u")})
  or (i.provider = 'phone' and u.phone_confirmed_at is not null and not ${SSO("u")}))`;

const ON_DELETE = `case c.confdeltype when 'c' then 'cascade' when 'n' then 'set null' when 'd' then 'set default' when 'r' then 'restrict' else 'no action' end`;

/** What Postgres prints, with every name in full (a role's search_path with auth in it would leave `auth.` out). */
const FULL_NAMES = "select pg_catalog.set_config('search_path', '', true);";

export const supabaseSource: MigrationSource = {
  id: "supabase",
  label: "Supabase Auth",

  async inspect(q, o) {
    const t = (name: string) => `public.${o.prefix}${name}`;
    const one = async (sql: string) => (await q(sql)).rows[0] ?? {};
    const report: Report = { counts: [], attention: [], notes: [], existing: false, fks: [], has: { guests: false, passwords: false, passkeys: false }, mfa: 0 };

    const ours = await one(`select to_regclass('auth.users') is not null as auth, to_regclass('${t("users")}') is not null as users,
      to_regclass('${t("meta")}') is not null as meta`);
    if (ours.auth !== "t") {
      report.blocked = "there is no auth.users here: this isn't a Supabase database (or not the one with the users)";
      return report;
    }
    if (ours.users === "t" && ours.meta !== "t") {
      report.blocked = `${t("users")} is there and isn't direct-auth's: give another prefix (--prefix da_)`;
      return report;
    }
    if (ours.meta === "t" && (await one(`select count(*) as n from ${t("meta")} where key in ('supabase_moved', 'source_moved')`)).n !== "0") {
      report.blocked = "the users were moved here already: the move runs once. To move again, run the way back (the rollback file) first";
      return report;
    }
    report.existing = ours.users === "t";
    const moving = (u: string) => `${ELIGIBLE(u)}${report.existing ? ` and not exists (select 1 from ${t("users")} d where d.id = ${u}.id)` : ""}`;
    const taken = (kind: "email" | "phone", value: string) =>
      report.existing
        ? `or exists (select 1 from ${t("users")} d where d.${kind} = ${value}) or exists (select 1 from ${t("identities")} d where d.provider = '${kind}' and d.subject = ${value})`
        : "";

    const c = await one(`select
      (select count(*) from auth.users) as total,
      (select count(*) from auth.users u where ${moving("u")}) as moving,
      (select count(*) from auth.users where deleted_at is not null) as deleted,
      (select count(*) from auth.users u where u.deleted_at is null and u.banned_until >= now()) as banned,
      (select count(*) from auth.users u where ${moving("u")} and coalesce(u.is_anonymous, false)) as guests,
      (select count(*) from auth.users u where ${moving("u")} and ${MOVED_PASSWORD("u", o.keepUnprovenPasswords)} is not null) as passwords,
      (select count(*) from auth.users u where ${moving("u")} and u.email_confirmed_at is null and u.encrypted_password like '$2%') as unconfirmed_passwords,
      (select count(*) from auth.users u where ${moving("u")} and ${EMAIL_OF("u")} is not null and (
         exists (select 1 from auth.users o where o.id <> u.id and ${moving("o")} and ${EMAIL_OF("o")} = ${EMAIL_OF("u")}
           and (coalesce(o.created_at, '-infinity'), o.id) < (coalesce(u.created_at, '-infinity'), u.id)) ${taken("email", EMAIL_OF("u"))})) as shared_email,
      (select count(*) from auth.users u where ${moving("u")} and ${PHONE_OF("u")} is not null and (
         exists (select 1 from auth.users o where o.id <> u.id and ${moving("o")} and ${PHONE_OF("o")} = ${PHONE_OF("u")}
           and (coalesce(o.created_at, '-infinity'), o.id) < (coalesce(u.created_at, '-infinity'), u.id)) ${taken("phone", PHONE_OF("u"))})) as shared_phone,
      ${report.existing
        ? `(select count(*) from auth.identities i join auth.users u on u.id = i.user_id where ${moving("u")} and i.provider in ('apple', 'google', 'github') and coalesce(i.provider_id, '') <> ''
            and exists (select 1 from ${t("identities")} d where d.provider = i.provider and d.subject = i.provider_id))`
        : "0"} as shared_identity,
      (select count(*) from auth.users u where ${moving("u")} and ${SSO("u")}) as sso,
      (select count(*) from auth.users u where ${moving("u")} and not ${SSO("u")} and u.encrypted_password like '$2%'
         and exists (select 1 from auth.identities i where i.user_id = u.id and i.provider = 'email')
         and not exists (select 1 from auth.identities i where i.user_id = u.id and i.provider not in ('email', 'phone'))) as email_signups,
      (select count(*) from auth.users u where ${moving("u")} and ${CONFIRMED_AT_ONCE("u")}) as confirmed_at_once,
      (select count(*) from auth.users u where ${moving("u")} and not coalesce(u.is_anonymous, false)
         and ${EMAIL_OF("u")} is null and ${PHONE_OF("u")} is null
         and not exists (select 1 from auth.identities i where i.user_id = u.id and i.provider in ('apple', 'google', 'github'))) as no_way_in`);
    report.counts.push({ label: "Users", count: n(c.moving), note: `of ${n(c.total)} in auth.users` });
    report.has.guests = n(c.guests) > 0;
    report.has.passwords = n(c.passwords) > 0;

    const providers = await q(`select i.provider,
        count(*) filter (where ${IDENTITY_MOVES}) as moving,
        count(*) filter (where not (${IDENTITY_MOVES})) as skipped
      from auth.identities i join auth.users u on u.id = i.user_id
      where ${moving("u")} group by i.provider order by 2 desc, 1`);
    for (const r of providers.rows) {
      const supported = ["apple", "google", "github", "email", "phone"].includes(r.provider ?? "");
      const label = { apple: "Sign in with Apple", google: "Google", github: "GitHub", email: "Email", phone: "Phone" }[r.provider ?? ""] ?? r.provider ?? "?";
      if (!supported) report.counts.push({ label, count: 0, note: `${n(r.moving) + n(r.skipped)} not moved: direct-auth doesn't sign in with ${r.provider}`, warn: true });
      else report.counts.push({ label, count: n(r.moving), note: n(r.skipped) ? `${n(r.skipped)} unconfirmed left out` : undefined, warn: n(r.skipped) > 0 });
    }
    const shared = n(c.shared_email) + n(c.shared_phone) + n(c.shared_identity);
    if (shared) {
      report.counts.push({
        label: "Shared",
        count: shared,
        note: "an address, number, Apple, Google or GitHub account another account has (an older one, or one here already): it stays with that one, and these move without it. Two accounts of one person, to merge or tell apart by hand",
        warn: true,
      });
    }
    if (n(c.sso)) {
      report.counts.push({
        label: "SSO (SAML)",
        count: n(c.sso),
        note: "their address is what their company's identity provider said, which proves nothing here: they move without it, as unconfirmed",
        warn: true,
      });
    }
    if (n(c.confirmed_at_once)) {
      report.counts.push({
        label: "Confirmed at once",
        count: n(c.confirmed_at_once),
        note: `of ${n(c.email_signups)} email sign-ups had their address confirmed within 2 seconds: Supabase's Confirm email looks off (or the admin API made them confirmed), so nobody proved those addresses. Each moves as that address's account here: an email code to it signs in to it. ${o.keepUnprovenPasswords ? "Their passwords move too (--keep-unproven-passwords): whoever set one keeps it" : "Their passwords stay behind (whoever signed up with the address set them): --keep-unproven-passwords to move them"}`,
        warn: true,
      });
    }
    const hasTokens = (await one(`select to_regclass('auth.refresh_tokens') is not null as has`)).has === "t";
    const claimable = hasTokens && n(c.guests)
      ? n((await one(`select count(*) as n from auth.users u where ${moving("u")} and coalesce(u.is_anonymous, false) and exists (${GUEST_TOKENS("u")})`)).n)
      : 0;
    report.claimable = claimable;
    report.counts.push({
      label: "Guests (anonymous)",
      count: n(c.guests),
      note: n(c.guests)
        ? `as guests, same ids and data; ${claimable} of them get back in once with the Supabase refresh token their app kept (claimGuest, within ${CLAIM_DAYS} days)${claimable < n(c.guests) ? `; the other ${n(c.guests) - claimable} have no session left to claim with` : ""}`
        : undefined,
      warn: claimable < n(c.guests),
    });
    report.counts.push({
      label: "Password hashes",
      count: n(c.passwords),
      note: n(c.unconfirmed_passwords)
        ? `${n(c.unconfirmed_passwords)} on unconfirmed addresses left out`
        : n(c.passwords)
          ? "bcrypt, checked as they are and made PBKDF2 at each one's first sign-in; GoTrue gives users made without a password a random one, so each counts as a password once it signs in"
          : undefined,
      warn: n(c.unconfirmed_passwords) > 0,
    });

    const hasPasskeys = (await one(`select to_regclass('auth.webauthn_credentials') is not null as has`)).has === "t";
    if (hasPasskeys) {
      const p = await one(`select count(*) as n from auth.webauthn_credentials w join auth.users u on u.id = w.user_id where ${moving("u")}`);
      report.counts.push({ label: "Passkeys", count: n(p.n), note: n(p.n) ? "same relying party (PASSKEY_RP_ID) needed" : undefined });
      report.has.passkeys = n(p.n) > 0;
    }
    if ((await one(`select to_regclass('auth.sessions') is not null as has`)).has === "t") {
      const ss = await one(`select count(*) as n from auth.sessions s join auth.users u on u.id = s.user_id where ${ELIGIBLE("u")} and (s.not_after is null or s.not_after > now())`);
      if (n(ss.n)) report.counts.push({ label: "Sessions", count: n(ss.n), note: "not moved: everyone signs in again, in the app's new version" });
    }
    report.counts.push({ label: "Banned", count: n(c.banned), note: n(c.banned) ? "left out" : undefined, warn: n(c.banned) > 0 });
    report.counts.push({ label: "Deleted", count: n(c.deleted), note: n(c.deleted) ? "left out" : undefined });
    if (n(c.no_way_in)) {
      report.counts.push({ label: "No way in", count: n(c.no_way_in), note: "nothing confirmed to sign in with: they move, but can't sign in until they're given one", warn: true });
    }
    if ((await one(`select to_regclass('auth.mfa_factors') is not null as has`)).has === "t") {
      const m = await one(`select count(distinct f.user_id) as n from auth.mfa_factors f join auth.users u on u.id = f.user_id where f.status::text = 'verified' and ${moving("u")}`);
      report.mfa = n(m.n);
      if (report.mfa) {
        report.counts.push({
          label: "Second factors",
          count: report.mfa,
          note: "direct-auth doesn't check one: they'd sign in with the first alone. The move stops unless --without-mfa",
          warn: true,
        });
      }
    }

    // Foreign keys on auth.users(id): the script points them at the new table, with all they say.
    const fks = await q(`${FULL_NAMES} select c.conname, c.conrelid::regclass::text as tbl, a.attname as col, ${ON_DELETE} as action, pg_get_constraintdef(c.oid) as def, k.relkind = 'p' as partitioned,
        (array_length(c.conkey, 1) = 1 and c.confkey = array[(select attnum from pg_attribute where attrelid = 'auth.users'::regclass and attname = 'id')]::int2[]) as movable
      from pg_constraint c
      join pg_attribute a on a.attrelid = c.conrelid and a.attnum = c.conkey[1]
      join pg_class k on k.oid = c.conrelid join pg_namespace ns on ns.oid = k.relnamespace
      where c.contype = 'f' and c.confrelid = 'auth.users'::regclass and c.conparentid = 0 and ${notSystem("ns.nspname")}
      order by 2, 3`);
    for (const r of fks.rows) {
      if (r.movable !== "t") {
        report.attention.push({ name: `${r.tbl}.${r.col}`, kind: "foreign key", todo: `${r.def}: not on auth.users(id) alone, so it stays; point it at ${t("users")} by hand` });
        continue;
      }
      const partitioned = r.partitioned === "t";
      report.fks.push({ table: r.tbl!, column: r.col!, constraint: r.conname!, onDelete: r.action!, definition: r.def!, ...(partitioned ? { partitioned } : {}) });
      const left = await one(`select count(*) as n from ${r.tbl} x join auth.users u on u.id = x.${quote(r.col!)} where not (${ELIGIBLE("u")})`);
      if (partitioned && n(left.n)) {
        report.attention.push({
          name: `${r.tbl}.${r.col}`,
          kind: "foreign key",
          todo: `partitioned, and ${n(left.n)} ${n(left.n) === 1 ? "row belongs" : "rows belong"} to users left out (banned or deleted): its key can't be NOT VALID, so the move stops at it. Delete those rows first, or move the key by hand`,
        });
        continue;
      }
      report.attention.push({ name: `${r.tbl}.${r.col}`, kind: "foreign key", todo: `points at ${t("users")} instead (${r.def!.replace(/^FOREIGN KEY \([^)]*\) REFERENCES auth\.users\(id\)\s*/, "") || `on delete ${r.action}`})`, automatic: true });
      if (n(left.n)) {
        report.attention.push({
          name: `${r.tbl}.${r.col}`,
          kind: "foreign key",
          todo: `${n(left.n)} ${n(left.n) === 1 ? "row belongs" : "rows belong"} to users left out (banned or deleted): the key is added NOT VALID, so they stay; delete them, then: alter table ${r.tbl} validate constraint ${quote(r.conname!)}`,
        });
      }
    }

    const triggers = await q(`select tgname, tgfoid::regproc::text as fn from pg_trigger where tgrelid = 'auth.users'::regclass and not tgisinternal order by 1`);
    for (const r of triggers.rows) {
      report.attention.push({
        name: `${r.tgname} → ${r.fn}()`,
        kind: "trigger",
        todo: `runs on auth.users, where nobody is made anymore. After the move, make it a trigger after insert on ${t("users")} (new.id, new.email, new.phone, new.name, new.picture) and drop this one`,
      });
    }

    const fns = await q(`select ns.nspname || '.' || p.proname as name,
        p.prosrc ilike '%auth.users%' as reads_users,
        p.prosrc ~* '(app|user)_metadata' as metadata
      from pg_proc p join pg_namespace ns on ns.oid = p.pronamespace
      where ${notSystem("ns.nspname")} and (p.prosrc ilike '%auth.users%' or p.prosrc ~* '(app|user)_metadata')
      order by 1`);
    for (const r of fns.rows) {
      if (r.reads_users === "t") report.attention.push({ name: `${r.name}()`, kind: "function", todo: `reads auth.users: point it at ${t("users")}` });
      if (r.metadata === "t") report.attention.push({ name: `${r.name}()`, kind: "claim", todo: "reads app_metadata or user_metadata, which direct-auth's tokens don't carry: add what it needs with the claims option" });
    }

    const policies = await q(`select schemaname || '.' || tablename || ': ' || policyname as name,
        coalesce(qual, '') || ' ' || coalesce(with_check, '') as body
      from pg_policies where ${notSystem("schemaname")} order by 1`);
    let usesUid = 0;
    for (const r of policies.rows) {
      const body = r.body ?? "";
      if (/auth\.users/i.test(body)) report.attention.push({ name: r.name!, kind: "policy", todo: `reads auth.users: read ${t("users")} instead` });
      if (/(app|user)_metadata/i.test(body)) report.attention.push({ name: r.name!, kind: "claim", todo: "reads app_metadata or user_metadata: add it with the claims option, or read a table" });
      if (/auth\.(uid|jwt|role|email)\s*\(/i.test(body)) usesUid += 1;
    }
    if (usesUid) report.notes.push(`${usesUid} ${usesUid === 1 ? "policy reads" : "policies read"} auth.uid(), auth.jwt() or auth.role(): they keep working, filled from direct-auth's token (is_anonymous included).`);

    const views = await q(`select schemaname || '.' || viewname as name from pg_views where ${notSystem("schemaname")} and definition ilike '%auth.users%' order by 1`);
    for (const r of views.rows) report.attention.push({ name: r.name!, kind: "view", todo: `reads auth.users: read ${t("users")} instead` });

    if ((await one(`select to_regclass('storage.objects') is not null as has`)).has === "t") {
      const s = await one(`select count(*) filter (where owner_id is not null or owner is not null) as owned from storage.objects`).catch(() => ({ owned: "0" }));
      report.notes.push(`Storage: ${n(s.owned)} objects with an owner keep it (the same ids). Storage and Realtime read direct-auth's token once it is a Third-Party Auth issuer.`);
    }
    report.notes.push(
      "A hard stop, in this order: turn Supabase Auth's sign-ins and sign-ups off, move, then point the app's new version at direct-auth and make it the minimum. No session comes over (but a guest's, claimed once): everyone signs in again, as the same user.",
    );
    return report;
  },

  applySql: (o) => supabaseMoveSql({ prefix: o.prefix, allowMfaLoss: o.allowMfaLoss, keepUnprovenPasswords: o.keepUnprovenPasswords }),

  rollbackSql(report, o) {
    const t = (name: string) => `public.${o.prefix}${name}`;
    const ours = new RegExp(`REFERENCES (?:public\\.)?${o.prefix}users\\(id\\)`);
    const lines = [
      "-- direct-auth: the way back from `direct-auth migrate`, written right before it ran. Read it before running it.",
      "-- The foreign keys go back to auth.users as they were: valid where they were, once no row is of a user only",
      "-- direct-auth has (those stay, and the key with them is left NOT VALID).",
      report.existing
        ? "-- direct-auth's tables were there before, so they stay; the users the move took from Supabase go from them."
        : "-- direct-auth's tables didn't exist before, so they go, with whatever they got since (sessions, new users).",
      "begin;",
      "",
    ];
    for (const fk of report.fks) {
      const wasValid = !/\sNOT VALID$/.test(fk.definition);
      const back = fk.definition.replace(/\s+NOT VALID$/, "").replace(ours, "REFERENCES auth.users(id)");
      const name = quote(fk.constraint);
      lines.push(`alter table ${fk.table} drop constraint if exists ${name};`);
      if (fk.partitioned) {
        // A partitioned table takes no NOT VALID key: it goes back valid, or the way back stops here.
        lines.push(`alter table ${fk.table} add constraint ${name} ${back};`);
        continue;
      }
      lines.push(`alter table ${fk.table} add constraint ${name} ${back} not valid;`);
      if (wasValid) {
        const col = quote(fk.column);
        lines.push(
          `do $$ begin`,
          `  if not exists (select 1 from ${fk.table} x where x.${col} is not null and not exists (select 1 from auth.users u where u.id = x.${col})) then`,
          `    alter table ${fk.table} validate constraint ${name};`,
          `  else`,
          `    raise notice '${fk.table.replace(/'/g, "''")}.${fk.column.replace(/'/g, "''")}: rows of users only direct-auth has; the key stays NOT VALID';`,
          `  end if;`,
          `end $$;`,
        );
      }
    }
    lines.push("");
    if (report.existing) {
      // Their guest claims and everything else of theirs go with them (on delete cascade).
      lines.push(`delete from ${t("users")} where id in (select id from auth.users);`);
      lines.push(`delete from ${t("meta")} where key = 'supabase_moved';`);
      // Its users wait in Supabase Auth again: nobody is made here until the next move.
      lines.push(`insert into ${t("meta")} (key, value) values ('supabase_pending', 'back') on conflict (key) do nothing;`);
    } else {
      for (const name of ["guest_claims", "refresh", "sessions", "identities", "passkeys", "challenges", "codes", "limits", "users", "meta"]) {
        lines.push(`drop table if exists ${t(name)} cascade;`);
      }
    }
    lines.push("", "commit;", "");
    return lines.join("\n");
  },

  async verify(q, o) {
    const t = (name: string) => `public.${o.prefix}${name}`;
    const one = async (sql: string) => (await q(sql)).rows[0] ?? {};
    const checks: Check[] = [];
    const here = (u: string) => `exists (select 1 from ${t("users")} d where d.id = ${u}.id)`;
    // Ways in another account has here stayed with it: missing from this one isn't missing.
    const elsewhere = (provider: string, subject: string) => `exists (select 1 from ${t("identities")} x where x.provider = ${provider} and x.subject = ${subject})`;
    const c = await one(`select
      (select count(*) from auth.users u where ${ELIGIBLE("u")}) as eligible,
      (select count(*) from auth.users u where ${ELIGIBLE("u")} and not ${here("u")}) as missing,
      (select count(*) from auth.users u where ${ELIGIBLE("u")} and coalesce(u.is_anonymous, false)
         and not exists (select 1 from ${t("users")} d where d.id = u.id and d.is_guest = 1)) as guests_missing,
      (select count(*) from auth.users u join ${t("users")} d on d.id = u.id
         where ${ELIGIBLE("u")} and d.email is not null and d.email = ${EMAIL_OF("u")} and ${MOVED_PASSWORD("u", o.keepUnprovenPasswords)} is not null and d.password_hash is null) as passwords_missing,
      (select count(*) from auth.users u join ${t("users")} d on d.id = u.id
         where ${ELIGIBLE("u")} and ((${EMAIL_OF("u")} is not null and d.email is distinct from ${EMAIL_OF("u")})
           or (${PHONE_OF("u")} is not null and d.phone is distinct from ${PHONE_OF("u")})
           or exists (select 1 from auth.identities i join ${t("identities")} x on x.provider = i.provider and x.subject = i.provider_id
             where i.user_id = u.id and i.provider in ('apple', 'google', 'github') and x.user_id <> u.id))) as shared,
      (select count(*) from auth.identities i join auth.users u on u.id = i.user_id
         where ${ELIGIBLE("u")} and ${here("u")} and i.provider in ('apple', 'google', 'github') and coalesce(i.provider_id, '') <> ''
           and not ${elsewhere("i.provider", "i.provider_id")}) as identities_missing,
      (select count(*) from auth.users u join ${t("users")} d on d.id = u.id
         where ${ELIGIBLE("u")} and ((${EMAIL_OF("u")} is not null and not ${elsewhere("'email'", EMAIL_OF("u"))})
           or (${PHONE_OF("u")} is not null and not ${elsewhere("'phone'", PHONE_OF("u"))}))) as addresses_missing`);
    checks.push({ label: "Users", ok: n(c.missing) === 0, detail: n(c.missing) ? `${n(c.missing)} of ${n(c.eligible)} not moved` : `all ${n(c.eligible)} here` });
    checks.push({
      label: "Ways in",
      ok: n(c.identities_missing) === 0 && n(c.addresses_missing) === 0,
      detail: n(c.identities_missing) || n(c.addresses_missing)
        ? `${n(c.identities_missing) + n(c.addresses_missing)} identities missing`
        : "every Apple, Google and GitHub identity, every confirmed address and number",
    });
    // A way in that stayed with another account (one made here before the move, most likely: sign-ins weren't off)
    // is two accounts of one person, the data on one and the address on the other: not a move to go on from.
    checks.push({
      label: "Shared",
      ok: n(c.shared) === 0,
      detail: n(c.shared)
        ? `${n(c.shared)} moved without an address, number, Apple, Google or GitHub account another account has: two accounts of one person. Run the way back, find who made the other (sign-ins on before the move?), then move again`
        : "no address, number or account split between two users",
    });
    checks.push({ label: "Guests", ok: n(c.guests_missing) === 0, detail: n(c.guests_missing) ? `${n(c.guests_missing)} missing` : "all there" });
    if ((await one(`select to_regclass('auth.refresh_tokens') is not null as has`)).has === "t") {
      const g = await one(`select
        (select count(*) from auth.users u where ${ELIGIBLE("u")} and coalesce(u.is_anonymous, false) and exists (${GUEST_TOKENS("u")})) as claimable,
        (select count(*) from auth.users u where ${ELIGIBLE("u")} and coalesce(u.is_anonymous, false) and exists (${GUEST_TOKENS("u")})
           and not exists (select 1 from ${t("guest_claims")} gc where gc.user_id = u.id)) as unclaimable`);
      checks.push({
        label: "Guest claims",
        ok: n(g.unclaimable) === 0,
        detail: n(g.unclaimable) ? `${n(g.unclaimable)} of ${n(g.claimable)} guests with a Supabase session have no claim` : `${n(g.claimable)} guests can get back in with their app's Supabase session`,
      });
    }
    checks.push({ label: "Passwords", ok: n(c.passwords_missing) === 0, detail: n(c.passwords_missing) ? `${n(c.passwords_missing)} hashes missing` : "every confirmed one" });

    if ((await one(`select to_regclass('auth.webauthn_credentials') is not null as has`)).has === "t") {
      const p = await one(`select count(*) as missing from auth.webauthn_credentials w join auth.users u on u.id = w.user_id
        where ${ELIGIBLE("u")} and not exists (select 1 from ${t("passkeys")} d where d.id = ${B64URL("w.credential_id")})`);
      checks.push({ label: "Passkeys", ok: n(p.missing) === 0, detail: n(p.missing) ? `${n(p.missing)} missing` : "all there" });
    }

    // A few users, at random, as themselves: same id, same confirmed address, a guest still a guest.
    const sample = await q(`select u.id,
        (d.id is not null) as there,
        (d.email is null or d.email = ${EMAIL_OF("u")}) as same_email,
        (d.is_guest = case when coalesce(u.is_anonymous, false) then 1 else 0 end) as same_guest
      from auth.users u left join ${t("users")} d on d.id = u.id
      where ${ELIGIBLE("u")} order by random() limit 5`);
    const wrong = sample.rows.filter((r) => r.there !== "t" || r.same_email !== "t" || r.same_guest !== "t");
    checks.push({
      label: "Sample",
      ok: wrong.length === 0,
      detail: sample.rows.length
        ? `${sample.rows.map((r) => maskId(r.id ?? "")).join(", ")}${wrong.length ? `: ${wrong.map((r) => maskId(r.id ?? "")).join(", ")} differ` : ": the same users"}`
        : "nobody to sample",
    });

    const f = await one(`select
      (select count(*) from pg_constraint c join pg_class k on k.oid = c.conrelid join pg_namespace ns on ns.oid = k.relnamespace
        where c.contype = 'f' and c.confrelid = 'auth.users'::regclass and c.conparentid = 0 and ${notSystem("ns.nspname")}
          and array_length(c.conkey, 1) = 1
          and c.confkey = array[(select attnum from pg_attribute where attrelid = 'auth.users'::regclass and attname = 'id')]::int2[]) as left_on_auth,
      (select count(*) from pg_constraint c where c.contype = 'f' and c.confrelid = '${t("users")}'::regclass
        and c.conrelid not in (select to_regclass(x) from unnest(array['${t("identities")}', '${t("sessions")}', '${t("passkeys")}', '${t("guest_claims")}']) x)) as on_ours`);
    checks.push({
      label: "Foreign keys",
      ok: n(f.left_on_auth) === 0,
      detail: n(f.left_on_auth) ? `${n(f.left_on_auth)} still on auth.users` : `${n(f.on_ours)} on ${t("users")}, none left on auth.users`,
    });
    return checks;
  },
};

const quote = (name: string) => (/^[a-z_][a-z0-9_]*$/.test(name) ? name : `"${name.replace(/"/g, '""')}"`);

export const SOURCES: readonly MigrationSource[] = [supabaseSource, ...READERS.map(readerSource)];

/** The Supabase project's ref, from its database URL (db.<ref>.supabase.co, or the pooler's postgres.<ref> user). */
export function supabaseRef(url: string): string | undefined {
  try {
    const u = new URL(url);
    return /^db\.([a-z0-9]{20})\.supabase\.co$/.exec(u.hostname)?.[1] ?? /^postgres\.([a-z0-9]{20})$/.exec(decodeURIComponent(u.username))?.[1];
  } catch {
    return undefined;
  }
}
