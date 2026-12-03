/**
 * `direct-auth migrate`: the four steps on the command line, for a person. Connect (the database URL asked with
 * its password hidden), a dry run (what moves, what needs a hand), the move after a typed yes (the way back written
 * first), and a check that it all arrived; then the next steps for the source. Only counts and masked ids are ever
 * shown: no address, no hash, no URL with its password.
 */

import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { gunzipSync } from "node:zlib";
import { SOURCES, maskId, supabaseRef, type Check, type MigrationSource, type Query, type Report } from "./migrate.ts";
import type { InitIO, Spinner } from "./init.ts";
import { supabasePendingSql } from "./supabase.ts";
import { checkExport, moveParts, parseFirebaseHash, type FirebaseHash, type SourceInput } from "./sources.ts";

export interface MigrateOptions {
  /** The source; asked from a list when not given. */
  from?: string;
  /** A file source's export (Firebase's JSON, Clerk's CSV, Auth0's NDJSON, gzipped or not); asked when not given. */
  file?: string;
  /** Auth0: the password hashes file from its support, if there is one. */
  hashes?: string;
  /** Firebase: a file with the project's password hash parameters, as the console shows them. */
  hashConfig?: string;
  /** The database URL; asked (hidden) when not given. */
  db?: string;
  prefix: string;
  dryRun: boolean;
  /** No typed confirmation: for a script that read the dry run already. */
  yes: boolean;
  /** Where the way back is written (`direct-auth-rollback-<time>.sql`). */
  rollbackFile?: string;
  /** The sign-in's issuer, for the next steps. */
  issuer?: string;
  /** Move users who have a second factor anyway (direct-auth doesn't check one). */
  withoutMfa?: boolean;
  /** Move the passwords of addresses confirmed the moment they signed up, which nobody proved. */
  keepUnprovenPasswords?: boolean;
  /** Opens the database: the query function, what to say it is (the URL, password hidden), and how to close it. */
  connect(url: string): Promise<{ query: Query; shown: string; close(): Promise<void>; security?: string }>;
  now?: () => Date;
  /** Reads a file (a test gives its own). */
  readFile?: (path: string) => string;
}

/** A file as text, gunzipped first when it is gzip (Auth0's export downloads as `.json.gz`). */
export function readExport(path: string): string {
  const b = readFileSync(path);
  return (b[0] === 0x1f && b[1] === 0x8b ? gunzipSync(b) : b).toString("utf8");
}

/** Where each source's sign-ins and sign-ups go off. */
const OFF: Record<string, string> = {
  supabase: "Authentication › Sign In / Providers",
  firebase: "Authentication › Settings › User actions, and each provider in Sign-in method",
  clerk: "Configure › Restrictions › Sign-up mode: Restricted",
  auth0: "the connections' Disable Sign Ups",
  authjs: "in the app: the old version's sign-in routes",
  "better-auth": "in the app: disableSignUp, and the old version's routes",
};

/** The list of sources, by number. */
async function pickSource(io: InitIO): Promise<string> {
  io.say("");
  io.say("Where are the users now?");
  const w = Math.max(...SOURCES.map((s) => s.label.length)) + 3;
  SOURCES.forEach((s, i) => io.say(`  ${i + 1}  ${s.label.padEnd(w)}${FROM[s.id]?.what ?? ""}`));
  for (;;) {
    const a = (await io.ask("  Number: ")).trim();
    const n = Number(a);
    if (Number.isInteger(n) && n >= 1 && n <= SOURCES.length) return SOURCES[n - 1]!.id;
    const byId = SOURCES.find((s) => s.id === a.toLowerCase());
    if (byId) return byId.id;
  }
}

/** A path asked until it is a file that reads as `check` wants; "" when optional and skipped. */
async function askFile(io: InitIO, question: string, read: (p: string) => string, check: (text: string) => string | undefined, optional = false): Promise<{ path: string; text: string } | undefined> {
  for (;;) {
    const path = (await io.ask(`  ${question}${optional ? " [Enter: none]" : ""}: `)).trim().replace(/^(['"])(.*)\1$/, "$2");
    if (!path) {
      if (optional) return undefined;
      continue;
    }
    if (!existsSync(path)) {
      io.say("  No such file.", "bad");
      continue;
    }
    const text = read(path);
    const problem = check(text);
    if (!problem) return { path, text };
    io.say(`  ${problem}`, "bad");
  }
}

/** A file source's inputs: from the flags, or asked (the export checked, a secret hidden). */
async function askInputs(io: InitIO, id: string, o: MigrateOptions, read: (p: string) => string): Promise<SourceInput | undefined> {
  const input: SourceInput = {};
  const given = (path: string, what: string, check: (t: string) => string | undefined): string | undefined => {
    let text: string;
    try {
      text = read(path);
    } catch {
      io.say(`${what}: no such file (${path}).`, "bad");
      return undefined;
    }
    const problem = check(text);
    if (problem) {
      io.say(`${what}: ${problem}`, "bad");
      return undefined;
    }
    return text;
  };
  const check = (t: string) => checkExport(id, t);
  if (o.file) {
    input.users = given(o.file, "The export", check);
    if (input.users === undefined) return undefined;
  } else if (o.yes) {
    io.say("--file is needed with --yes: the export.", "bad");
    return undefined;
  } else {
    const f = await askFile(io, id === "clerk" ? "The CSV export" : "The export file", read, check);
    input.users = f!.text;
  }
  if (id === "auth0") {
    if (o.hashes) {
      input.hashes = given(o.hashes, "The hashes file", (t) => checkExport("auth0-hashes", t));
      if (input.hashes === undefined) return undefined;
    } else if (!o.yes) {
      io.say("  Auth0 gives the password hashes only through its support. Without them, database users sign in with an email code, and can set a password then.", "dim");
      input.hashes = (await askFile(io, "The hashes file", read, (t) => checkExport("auth0-hashes", t), true))?.text;
    }
  }
  if (id === "firebase") {
    if (o.hashConfig) {
      const text = given(o.hashConfig, "The hash parameters", (t) => (parseFirebaseHash(t) ? undefined : "no base64_signer_key, base64_salt_separator, rounds and mem_cost in it"));
      if (text === undefined) return undefined;
      input.firebase = parseFirebaseHash(text)!;
    } else if (!o.yes) {
      io.say("  The project's password hash parameters (Authentication › Users › ⋮ › Password hash parameters). Without them the passwords stay behind, and those users sign in with an email code.", "dim");
      const key = (await (io.askSecret ?? io.ask)("  base64_signer_key (hidden) [Enter: no passwords]: ")).trim();
      if (key) {
        const firebase: FirebaseHash = { signerKey: key, saltSeparator: "Bw==", rounds: 8, memCost: 14 };
        firebase.saltSeparator = (await io.ask("  base64_salt_separator [Bw==]: ")).trim() || "Bw==";
        firebase.rounds = Number((await io.ask("  rounds [8]: ")).trim() || 8);
        firebase.memCost = Number((await io.ask("  mem_cost [14]: ")).trim() || 14);
        const ok = parseFirebaseHash(`base64_signer_key: ${firebase.signerKey}\nbase64_salt_separator: ${firebase.saltSeparator}\nrounds: ${firebase.rounds}\nmem_cost: ${firebase.memCost}`);
        if (!ok) {
          io.say("  Those aren't Firebase's parameters (base64 key and separator, rounds 1 to 8, mem_cost 1 to 14).", "bad");
          return undefined;
        }
        input.firebase = ok;
      }
    }
  }
  return input;
}

/** What each source is, as the list shows it, and where its users come from. */
export const FROM: Record<string, { what: string; where: string; db: string }> = {
  supabase: {
    what: "the same database: auth.users",
    where: "Supabase: Project Settings › Database › Connection string (the session pooler, or the direct one).",
    db: "The database where Supabase Auth keeps its users: the direct-auth tables go beside them.",
  },
  firebase: {
    what: "an export file (firebase auth:export)",
    where: "firebase auth:export users.json --format=json --project <id>; the hash parameters: Authentication › Users › ⋮ › Password hash parameters.",
    db: "The Postgres database your server will use: direct-auth's tables are made there.",
  },
  authjs: {
    what: "its tables in your Postgres",
    where: "Auth.js's database adapter tables (users, accounts) in the public schema.",
    db: "The database with Auth.js's tables: direct-auth's go beside them.",
  },
  "better-auth": {
    what: "its tables in your Postgres",
    where: "Better Auth's tables (user, account) in the public schema.",
    db: "The database with Better Auth's tables: direct-auth's go beside them.",
  },
  clerk: {
    what: "the dashboard's CSV export",
    where: "Clerk Dashboard › Settings › User exports (a CSV with the password digests).",
    db: "The Postgres database your server will use: direct-auth's tables are made there.",
  },
  auth0: {
    what: "a bulk export (NDJSON)",
    where: "Auth0: a users export job (format json) with the fields user_id, email, email_verified, name, identities, phone_number, phone_verified, blocked, multifactor, created_at, last_login. Its .json.gz reads as it is. The hashes only through Auth0's support.",
    db: "The Postgres database your server will use: direct-auth's tables are made there.",
  },
};

export async function migrate(io: InitIO, o: MigrateOptions): Promise<number> {
  let from = o.from;
  if (!from) {
    if (o.yes) {
      io.say(`--from is needed with --yes: ${SOURCES.map((s) => s.id).join(", ")}.`, "bad");
      return 1;
    }
    from = await pickSource(io);
  }
  const source = SOURCES.find((s) => s.id === from);
  if (!source) {
    io.say(`--from is ${SOURCES.map((s) => s.id).join(", ")}; not ${from}.`, "bad");
    return 1;
  }
  const read = o.readFile ?? readExport;
  const step = (n: number, title: string) => {
    io.say("");
    io.say(`${bar(n, 4)}  ${title}`);
  };

  // 1. Connect
  step(1, source.kind === "file" ? "The export, and the database" : "Connect");
  const about = FROM[source.id];
  if (about) io.say(`  ${about.where}`, "dim");
  let input: SourceInput | undefined;
  if (source.kind === "file") {
    input = await askInputs(io, source.id, o, read);
    if (!input) return 1;
  }
  if (about) io.say(`  ${about.db}`, "dim");
  const url = o.db || (await askUrl(io));
  if (!url) return 1;
  const spin = spinner(io, "Connecting");
  let conn: Awaited<ReturnType<MigrateOptions["connect"]>>;
  try {
    conn = await o.connect(url);
  } catch (error) {
    spin.done(`Couldn't connect: ${clean(error, url)}`, "bad");
    return 1;
  }
  spin.done(`✓ Connected to ${conn.shown}`, "ok");
  if (conn.security) io.say(`  ${conn.security}`, "dim");

  try {
    // 2. Dry run
    step(2, "Dry run: no user moves yet");
    const so = { prefix: o.prefix, keepUnprovenPasswords: o.keepUnprovenPasswords, input };
    let report: Report;
    try {
      report = await source.inspect(conn.query, so);
    } catch (error) {
      io.say(`Couldn't read the database: ${clean(error, url)}`, "bad");
      return 1;
    }
    for (const line of reportLines(report)) io.say(line.text, line.tone);
    if (report.blocked) {
      io.say("");
      io.say(`Can't go ahead: ${report.blocked}`, "bad");
      return 1;
    }
    if (source.id === "supabase") {
      // From here until the move, the server makes nobody: a sign-in now would make a second, empty account.
      try {
        await conn.query(supabasePendingSql({ prefix: o.prefix }));
        io.say("Until the move, direct-auth makes nobody here (503 migration_pending): a note in its meta table, taken out by the move.", "dim");
      } catch (error) {
        io.say(`Couldn't leave the note that holds sign-ins until the move: ${clean(error, url)}`, "bad");
        return 1;
      }
    }
    const mfaStop = report.mfa > 0 && !o.withoutMfa;
    if (o.dryRun) {
      io.say("");
      io.say("A dry run (--dry-run): no user was moved. Without it, the move comes next, after a yes.", "note");
      if (mfaStop) io.say(`The move will stop at the ${report.mfa} ${report.mfa === 1 ? "user" : "users"} with a second factor unless --without-mfa.`, "note");
      return 0;
    }
    if (mfaStop) {
      io.say("");
      io.say(
        `Can't go ahead: ${report.mfa} ${report.mfa === 1 ? "user has" : "users have"} a second factor${source.id === "supabase" ? " (auth.mfa_factors)" : ""}, which direct-auth doesn't check: they'd sign in with the first alone. Run again with --without-mfa to move them knowing that.`,
        "bad",
      );
      return 1;
    }

    // 3. Apply
    step(3, "Move");
    io.say(`  First, if it isn't yet: ${source.label}'s sign-ins and sign-ups off${OFF[source.id] ? ` (${OFF[source.id]})` : ""}. A user made there after ${source.kind === "file" ? "the export" : "the move"} is one direct-auth never gets. The app's new version goes to direct-auth after it.`, "note");
    io.say(`  One transaction: all of it moves, or nothing does, and it runs once. ${source.label} keeps its users as they are.`);
    if (!o.yes) {
      const typed = (await io.ask("  Type move to go ahead (anything else stops): ")).trim().toLowerCase();
      if (typed !== "move") {
        io.say("  Stopped: nothing changed.", "note");
        return 0;
      }
    }
    // The way back is built from the database as it is now, right before the move, and never over a file there.
    let now: Report;
    try {
      now = await source.inspect(conn.query, so);
    } catch (error) {
      io.say(`  Couldn't read the database: ${clean(error, url)}`, "bad");
      return 1;
    }
    if (now.blocked) {
      io.say(`  Can't go ahead: ${now.blocked}`, "bad");
      return 1;
    }
    const file = o.rollbackFile ?? `direct-auth-rollback-${(o.now?.() ?? new Date()).toISOString().replace(/[:.]/g, "-")}.sql`;
    try {
      writeFileSync(file, source.rollbackSql(now, so), { mode: 0o600, flag: "wx" });
    } catch (error) {
      const there = (error as { code?: string }).code === "EEXIST";
      io.say(`  ${there ? `${file} is there already: give another with --rollback (it is never overwritten)` : `Couldn't write ${file}: ${clean(error, url)}`}. Nothing changed.`, "bad");
      return 1;
    }
    io.say(`  The way back, written first: ${file}`, "ok");
    const keys = now.fks.length ? `the ${now.fks.length === 1 ? "foreign key" : `${now.fks.length} foreign keys`} back on auth.users, ` : "";
    io.say(`  (${keys}${now.existing ? "the moved users taken out of direct-auth's tables" : "direct-auth's tables dropped"}; psql -f it${source.id === "supabase" ? ", or the SQL editor" : ""})`, "dim");
    const moving = spinner(io, "Moving");
    try {
      // In parts, one transaction: the first begins it, the last commits; a part that fails rolls it all back.
      const notices: string[] = [];
      try {
        for (const part of moveParts(source.applySql({ ...so, allowMfaLoss: o.withoutMfa }))) notices.push(...(await conn.query(part)).notices);
      } catch (error) {
        await conn.query("rollback").catch(() => {});
        throw error;
      }
      const said = notices.filter((n) => !/already exists|does not exist, skipping/i.test(n));
      moving.done("✓ Moved, in one transaction.", "ok");
      for (const n of said) io.say(`    ${n}`, "dim");
    } catch (error) {
      moving.done(`It failed and nothing changed (the transaction rolled back): ${clean(error, url)}`, "bad");
      return 1;
    }

    // 4. Verify
    step(4, "Check");
    let checks: Check[];
    try {
      checks = await source.verify(conn.query, so);
    } catch (error) {
      io.say(`Couldn't check: ${clean(error, url)}. The move is done; ${file} goes back.`, "bad");
      return 1;
    }
    for (const line of checkLines(checks)) io.say(line.text, line.tone);
    const failed = checks.filter((c) => !c.ok);
    if (failed.length) {
      io.say("");
      io.say(`${failed.length === 1 ? "One check" : `${failed.length} checks`} failed: read them before going on. ${file} goes back.`, "bad");
      return 1;
    }

    // Next
    for (const line of nextSteps(source, report, { issuer: o.issuer, ref: source.id === "supabase" ? supabaseRef(url) : undefined, prefix: o.prefix })) io.say(line.text, line.tone);
    return 0;
  } finally {
    await conn.close().catch(() => {});
  }
}

type Line = { text: string; tone?: "ok" | "note" | "bad" | "dim" | "code" };

/** Progress across the steps: done ones filled. */
export function bar(at: number, of: number): string {
  return `${"━━━━ ".repeat(at).trimEnd()}${at < of ? " " : ""}${"──── ".repeat(of - at).trimEnd()}  ${at} of ${of}`;
}

/** The dry run as aligned lines: the counts, then what needs a hand (each by name, with what to do), then notes. */
export function reportLines(r: Report): Line[] {
  const lines: Line[] = [];
  const width = Math.max(...r.counts.map((c) => c.label.length)) + 2;
  const num = Math.max(...r.counts.map((c) => String(c.count).length));
  for (const c of r.counts) {
    const text = `  ${c.label.padEnd(width)}${String(c.count).padStart(num)}${c.note ? `   ${c.note}` : ""}`;
    lines.push({ text, tone: c.warn && c.count > 0 ? "note" : undefined });
  }
  if (r.existing) lines.push({ text: "  direct-auth's tables are there already (the server started once): the users go in beside whoever is there.", tone: "dim" });
  const kinds = ["foreign key", "trigger", "function", "policy", "view", "claim"] as const;
  const auto = r.attention.filter((a) => a.automatic);
  const hand = r.attention.filter((a) => !a.automatic);
  if (auto.length) {
    lines.push({ text: "" }, { text: "Done by the move itself:" });
    const w = Math.max(...auto.map((a) => a.name.length)) + 2;
    for (const a of auto) lines.push({ text: `  ✓ ${a.name.padEnd(w)}${a.todo}`, tone: "dim" });
  }
  if (hand.length) {
    lines.push({ text: "" }, { text: "Needs a hand, by you, with the move:", tone: "note" });
    for (const kind of kinds) {
      const of = hand.filter((a) => a.kind === kind);
      if (!of.length) continue;
      lines.push({ text: `  ${kind === "policy" ? "policies" : `${kind}s`}`, tone: "dim" });
      for (const a of of) {
        lines.push({ text: `    ! ${a.name}`, tone: "note" });
        lines.push({ text: `      ${a.todo}` });
      }
    }
  }
  if (r.notes.length) {
    lines.push({ text: "" });
    for (const n of r.notes) lines.push({ text: `  i ${n}`, tone: "dim" });
  }
  return lines;
}

export function checkLines(checks: readonly Check[]): Line[] {
  const width = Math.max(...checks.map((c) => c.label.length)) + 2;
  return checks.map((c) => ({ text: `  ${c.ok ? "✓" : "✗"} ${c.label.padEnd(width)}${c.detail}`, tone: c.ok ? "ok" : "bad" }));
}

/**
 * What comes after the move, for Supabase: trusting the issuer (the Management API, as the dashboard has no
 * generic OIDC field), the server's env, and each client swapped, with the snippet.
 */
export function nextSteps(source: MigrationSource, r: Report, o: { issuer?: string; ref?: string; prefix: string }): Line[] {
  const issuer = o.issuer ?? "https://auth.example.com/auth";
  const ref = o.ref ?? "<project-ref>";
  const lines: Line[] = [{ text: "" }, { text: "Next" }];
  const say = (text: string, tone?: Line["tone"]) => lines.push({ text, tone });
  if (source.id !== "supabase") return readerNextSteps(source, r, { issuer, prefix: o.prefix });
  say("");
  say("1. The project trusts direct-auth's tokens (Third-Party Auth): auth.uid(), Storage and Realtime read them.");
  say(`   npx direct-auth supabase-trust --project ${ref} --issuer ${issuer}`, "code");
  say("   It needs SUPABASE_ACCESS_TOKEN (Account › Access Tokens), and shows what it sends before it does. By hand:", "dim");
  say(`   curl -X POST https://api.supabase.com/v1/projects/${ref}/config/auth/third-party-auth \\`, "code");
  say('     -H "Authorization: Bearer $SUPABASE_ACCESS_TOKEN" -H "content-type: application/json" \\', "code");
  say(`     -d '{"oidc_issuer_url":"${issuer}"}'`, "code");
  say("");
  say("2. The server's env (npx direct-auth init writes it):");
  const env: [string, string][] = [["DIRECT_AUTH_ISSUER", issuer]];
  if (o.prefix !== "auth_") env.push(["DIRECT_AUTH_TABLE_PREFIX", o.prefix]);
  if (r.has.passwords) env.push(["PASSWORDS", "1   the moved bcrypt hashes sign in, and turn into PBKDF2 then"]);
  if (r.has.guests) env.push(["GUESTS", "1   the moved anonymous users keep their ids"]);
  if (r.has.passkeys) env.push(["PASSKEY_RP_ID", "the rp id Supabase's passkeys used (your site's domain), or they won't sign in"]);
  const w = Math.max(...env.map(([k]) => k.length)) + 2;
  for (const [k, v] of env) say(`   ${k.padEnd(w)}${v}`, "code");
  say("");
  say("3. The apps' new version: direct-auth's client signs in, and Supabase's client sends its token. Point it at");
  say("   direct-auth only now, after the move.", "dim");
  say("   iOS and macOS (Swift)", "dim");
  say(`   let auth = DirectAuth(url: URL(string: "${issuer}")!)`, "code");
  say("   let supabase = SupabaseClient(supabaseURL: url, supabaseKey: anonKey,", "code");
  say("     options: .init(auth: .init(accessToken: { try await auth.accessToken() })))", "code");
  say("   Android (Kotlin)", "dim");
  say(`   val auth = DirectAuth(context, "${issuer}")`, "code");
  say("   val supabase = createSupabaseClient(url, anonKey) { accessToken = { auth.accessToken() } }", "code");
  say("   The web", "dim");
  say(`   const auth = createAuthClient({ url: "${issuer}" });`, "code");
  say("   const supabase = createClient(url, anonKey, { accessToken: () => auth.accessToken() });", "code");
  if (r.has.guests) {
    say("   Guests: at its first start, before anything else, an app holding Supabase's anonymous session calls", "dim");
    say("   auth.claimGuest(supabaseRefreshToken) once, then forgets the Supabase session: same id, same data.", "dim");
  }
  say("");
  say("4. The hard stop: nobody's Supabase session comes over, so everyone signs in again, as the same user.");
  say("   Release the new version and make it the minimum (older ones are told to update).", "dim");
  say("   Then revoke Supabase's JWT signing key (Project Settings › JWT Keys), or rotate the legacy JWT secret (which", "dim");
  say("   changes the anon and service_role keys: move the apps to the publishable and secret keys first), so the", "dim");
  say("   access tokens it signed stop working at once rather than within the hour.", "dim");
  return lines;
}

/** After a move from a service on its own (Firebase, Clerk, Auth0) or tables of the app's (Auth.js, Better Auth). */
function readerNextSteps(source: MigrationSource, r: Report, o: { issuer: string; prefix: string }): Line[] {
  const lines: Line[] = [{ text: "" }, { text: "Next" }];
  const say = (text: string, tone?: Line["tone"]) => lines.push({ text, tone });
  say("");
  say("1. The server's env (npx direct-auth init writes it), on this database:");
  const env: [string, string][] = [["DIRECT_AUTH_ISSUER", o.issuer]];
  if (o.prefix !== "auth_") env.push(["DIRECT_AUTH_TABLE_PREFIX", o.prefix]);
  if (r.has.passwords) env.push(["PASSWORDS", "1   the moved hashes sign in, and turn into PBKDF2 then"]);
  if (r.has.guests) env.push(["GUESTS", "1   new guests (the moved ones keep their ids and data)"]);
  env.push(["MAIL_SENDER", "email codes: how users without a password get in"]);
  const w = Math.max(...env.map(([k]) => k.length)) + 2;
  for (const [k, v] of env) say(`   ${k.padEnd(w)}${v}`, "code");
  say("   Sign in with Apple, Google and GitHub with the same app IDs as before: the accounts are matched by them.", "dim");
  if (r.renamed) {
    say("");
    say(`2. ${r.renamed} users have a new id (theirs wasn't a UUID). The old one is in public.${o.prefix}users.source_id:`);
    say(`   select id, source_id from public.${o.prefix}users where source_id is not null;`, "code");
    say("   Give the app's own tables the new ids with it before the new version reads them.", "dim");
  }
  say("");
  say(`${r.renamed ? 3 : 2}. The apps' new version: direct-auth's client signs in, and your API checks its tokens.`);
  say(`   iOS and Android: DirectAuth(url: "${o.issuer}"); the web: createAuthClient({ url: "${o.issuer}" }).`, "dim");
  say("");
  say(`${r.renamed ? 4 : 3}. The hard stop: nobody's ${source.label} session comes over, so everyone signs in again, as the same user.`);
  say("   Release the new version and make it the minimum (older ones are told to update).", "dim");
  if (r.has.guests) say(`   Guests have no claim: ${source.label}'s anonymous session doesn't come over, so a guest starts over.`, "dim");
  say(`   Keep ${source.label} until then; turn it off after.`, "dim");
  return lines;
}

async function askUrl(io: InitIO): Promise<string> {
  for (;;) {
    const v = (await (io.askSecret ?? io.ask)("  Database URL (postgres://…, hidden as you type): ")).trim();
    if (!v) return "";
    try {
      const u = new URL(v);
      if (u.protocol === "postgres:" || u.protocol === "postgresql:") return v;
    } catch {
      /* asked again */
    }
    io.say("  A postgres://user:password@host:5432/postgres URL.", "bad");
  }
}

/** An error's message without the URL, its password or a whole id in it (Postgres puts the row's key in its detail). */
function clean(error: unknown, url: string): string {
  let m = error instanceof Error ? error.message : String(error);
  try {
    const u = new URL(url);
    for (const secret of [url, decodeURIComponent(u.password), u.password]) if (secret.length >= 4) m = m.split(secret).join("•••••");
  } catch {
    /* not a URL */
  }
  return m
    .replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, (id) => maskId(id))
    .replace(/[^\s()'"=]+@[^\s()'"=]+\.[a-z]{2,}/gi, "…@…");
}

function spinner(io: InitIO, text: string): Spinner {
  if (io.spin) return io.spin(text);
  io.say(`  ${text}…`, "dim");
  return { update: () => {}, done: (line, tone) => io.say(`  ${line}`, tone) };
}

/**
 * `direct-auth supabase-trust`: the project takes direct-auth's tokens, as a Third-Party Auth issuer, through
 * Supabase's Management API (the dashboard lists only Firebase, Auth0, Cognito and Clerk). What is there is read
 * first; the change is shown, and made after a yes. The access token is never printed.
 */
export async function trustIssuer(io: InitIO, o: { project: string; issuer: string; token?: string; yes: boolean; f?: typeof fetch }): Promise<number> {
  const f = o.f ?? fetch;
  const token = o.token || (await (io.askSecret ?? io.ask)("  Supabase access token (Account › Access Tokens; hidden): ")).trim();
  if (!token) return 1;
  const api = `https://api.supabase.com/v1/projects/${encodeURIComponent(o.project)}/config/auth/third-party-auth`;
  const headers = { authorization: `Bearer ${token}`, "content-type": "application/json" };
  const listed = await f(api, { headers });
  if (!listed.ok) {
    io.say(`Supabase answered ${listed.status} for project ${o.project}: ${listed.status === 401 ? "the access token isn't valid" : listed.status === 404 ? "no such project for this token" : "try again"}.`, "bad");
    return 1;
  }
  const there = (await listed.json()) as { id: string; oidc_issuer_url?: string | null; resolved_at?: string | null }[];
  if (there.some((t) => t.oidc_issuer_url?.replace(/\/+$/, "") === o.issuer)) {
    io.say(`✓ Project ${o.project} already trusts ${o.issuer}.`, "ok");
    return 0;
  }
  io.say(`Project ${o.project} will trust tokens from ${o.issuer}:`);
  io.say(`  POST ${api}`, "dim");
  io.say(`  {"oidc_issuer_url":"${o.issuer}"}`, "code");
  io.say("  Supabase reads the issuer's /.well-known/openid-configuration and keys: the server must be up there.", "dim");
  if (!o.yes && !(await yesNo(io, "  Go ahead?"))) {
    io.say("  Nothing changed.", "note");
    return 0;
  }
  const r = await f(api, { method: "POST", headers, body: JSON.stringify({ oidc_issuer_url: o.issuer }) });
  if (!r.ok) {
    const text = (await r.text()).split(token).join("…").slice(0, 300);
    io.say(`  Supabase said ${r.status}: ${text}`, "bad");
    return 1;
  }
  io.say(`  ✓ Done: auth.uid() is the user's id in direct-auth's tokens.`, "ok");
  return 0;
}

async function yesNo(io: InitIO, q: string): Promise<boolean> {
  for (;;) {
    const a = (await io.ask(`${q} [y/N] `)).trim().toLowerCase();
    if (a === "" || a === "n" || a === "no") return false;
    if (a === "y" || a === "yes") return true;
  }
}
