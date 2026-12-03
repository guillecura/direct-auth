#!/usr/bin/env node
/**
 *   direct-auth init [--env .env] [--no-check]   what the server needs, asked step by step and checked, and taken to
 *                                                where the server runs
 *   direct-auth app [--url URL]                  the client added to the apps in this folder
 *   direct-auth skill [--dir DIR]                the coding agents' skill copied into this project
 *   direct-auth keys [--json] [--add FILE]       a new signing key; --add puts it at the front of FILE's list
 *   direct-auth dns <domain> [--sender NAME]     the mail domain's SPF, DMARC and DKIM
 *   direct-auth supabase-sql [--prefix auth_]    the SQL that moves a Supabase project's users over
 *   direct-auth migrate [--from SOURCE]          the users moved: a dry run, the move, a check, the next steps
 *   direct-auth issuer <url>                     whether the sign-in answers at its address
 *   direct-auth supabase-trust                   the Supabase project trusts the issuer (Third-Party Auth)
 *
 * What is for a person (questions, advice, what was written) goes to stderr; stdout has only what a command makes
 * (a key, the SQL, the DNS report), so `>> .env` and `> move.sql` take that and nothing else.
 */
import { parseArgs } from "node:util";
import { createInterface } from "node:readline";
import { Stopped, addSigningKey, configured, init, type InitIO } from "./init.ts";
import { app, type AppIO } from "./apps.ts";
import { installSkill } from "./skill.ts";
import { checkMailDns, dnsText, MAIL_SERVICES, type MailService } from "./dns.ts";
import { generateSigningKey } from "./keys.ts";
import { supabaseMoveSql } from "./supabase.ts";
import { Terminal, appsHeader, banner, chooseApps, chooseHost, chooseProviders, spin, stepScreen, style, summaryScreen, wrap } from "./tui.ts";
import { migrate, trustIssuer } from "./migrate-cli.ts";
import { issuerProblem } from "./records.ts";
import { issuerOf } from "./init.ts";

const HELP = `direct-auth init [--env PATH] [--no-check]
  Asks where the server runs and the address of your sign-in (auth.example.com, or a URL), then the ways to sign
  in: Sign in with Apple, Google, email codes, passwords, SMS codes, passkeys, guests. Takes each one's settings,
  checks the Apple key with Apple, offers a test code by email or SMS, shows the DNS records it all needs (the
  address, the mail sender's SPF, DKIM, DMARC) and checks them, makes them at Cloudflare with a token if you like,
  makes the signing key, and writes it all to PATH (.env by default). On Supabase, a name of your own gets a small
  Cloudflare Worker in front (auth-proxy/). For Supabase or Workers it offers to upload PATH as secrets. No value is
  printed.

direct-auth app [--url URL] [--env PATH]
  Run in an app's folder: finds the web, Android and iOS/macOS projects under it, and adds the client to those
  checked (the npm package, JitPack and the Gradle dependency, the Swift package), once; the rest is printed as
  steps. URL is the issuer (https://api.example.com/auth), read from PATH (.env) when it is there, or asked.
  Without a terminal, every app found and the flags given, nothing is asked.

direct-auth skill [--dir DIR]
  Copies the skill for coding agents (how to set direct-auth up, and the rules that keep keys out of code) into
  .claude/skills/direct-auth, where Claude Code reads it; --dir for another agent's folder (.agents/skills). A copy
  there that differs is replaced only after a yes. app and init offer it too. Or: npx skills add guillecura/direct-auth

direct-auth keys [--json] [--add FILE]
  A new signing key, as a DIRECT_AUTH_SIGNING_KEYS= line (--json: the JSON array alone). With --add, the new key
  goes at the front of FILE's DIRECT_AUTH_SIGNING_KEYS, the others kept: it signs from the next start, and the old
  ones still verify. Take the last one out once an access token's lifetime (an hour) has passed.

direct-auth dns <domain> [--sender resend|postmark|mailgun|sendgrid|ses|smtp]
  Checks the domain's mail records over DNS-over-HTTPS: SPF, DMARC, and DKIM at the sender's selectors. Prints
  what is there and what is missing; exits 1 when SPF or DMARC is missing.

direct-auth supabase-sql [--prefix auth_] [--without-mfa] [--keep-unproven-passwords]
  Prints the SQL that moves a Supabase project's users from Supabase Auth to direct-auth's tables (same ids), once,
  for you to read and run: npx direct-auth supabase-sql > move.sql. No session comes over: everyone signs in again
  (a guest gets back in once with the Supabase session its app kept). It stops if users have a second factor, which
  direct-auth doesn't check, unless --without-mfa, and on a database it moved before. An address confirmed the
  moment it signed up proves nothing, so its password stays behind unless --keep-unproven-passwords.

direct-auth migrate [--from SOURCE] [--file EXPORT] [--hashes FILE] [--hash-config FILE] [--db URL] [--prefix auth_] [--dry-run] [--yes] [--rollback FILE] [--issuer URL] [--without-mfa] [--keep-unproven-passwords]
  Moves the users into direct-auth's tables. SOURCE is supabase, firebase, authjs, better-auth, clerk or auth0
  (asked from a list without it). Supabase, Auth.js and Better Auth: their users' database, same ids. Firebase
  (EXPORT: auth:export's JSON; --hash-config: the password hash parameters), Clerk (EXPORT: the dashboard's CSV)
  and Auth0 (EXPORT: the NDJSON export; --hashes: its support's hashes file): the Postgres database the server
  uses; an id that isn't a UUID gets one, the old in source_id. The URL from --db, DATABASE_URL, or asked (hidden). 1 connects; 2 is a dry run: users by provider, guests, passwords, passkeys, the banned left out,
  the foreign keys it repoints, and each trigger, function, policy and view that needs a hand, by name; 3 writes
  the way back (FILE, never over one there) and moves, in one transaction, after you type move (--yes: no
  question); 4 checks the counts, a sample of users and the foreign keys. Then the next steps. Only counts and
  masked ids are shown. It runs once, with Supabase Auth's sign-ins off before it; then the app's new version goes
  to direct-auth, and everyone signs in again (a guest's app claims its account with its Supabase session).
  A database elsewhere is reached over TLS with its certificate checked (sslrootcert=FILE, Supabase's CA, from
  Database Settings › SSL Configuration), or with channel binding (SCRAM-SHA-256-PLUS), which proves nobody
  is in between; a local one may go without.

direct-auth issuer <url>
  Whether the sign-in answers at its address: its name in the DNS, and its openid-configuration naming it.

direct-auth supabase-trust --project REF --issuer URL [--yes]
  The project trusts direct-auth's tokens as a Third-Party Auth issuer, through Supabase's Management API
  (SUPABASE_ACCESS_TOKEN, or asked). Shows the change before making it.`;

const COMMANDS = ["init", "app", "skill", "keys", "dns", "supabase-sql", "migrate", "issuer", "supabase-trust"];

const { positionals, values } = (() => {
  try {
    return parseArgs({
      allowPositionals: true,
      options: {
        help: { type: "boolean", short: "h" },
        json: { type: "boolean" },
        env: { type: "string" },
        // Node reads --env-file anywhere on the command line, after the script too, and stops when the file isn't
        // there: so it's --env here, and --env-file stays for the files that exist.
        "env-file": { type: "string" },
        "no-check": { type: "boolean" },
        add: { type: "string" },
        sender: { type: "string" },
        prefix: { type: "string" },
        url: { type: "string" },
        dir: { type: "string" },
        from: { type: "string" },
        file: { type: "string" },
        hashes: { type: "string" },
        "hash-config": { type: "string" },
        db: { type: "string" },
        "dry-run": { type: "boolean" },
        "without-mfa": { type: "boolean" },
        "keep-unproven-passwords": { type: "boolean" },
        yes: { type: "boolean", short: "y" },
        rollback: { type: "string" },
        issuer: { type: "string" },
        project: { type: "string" },
      },
    });
  } catch (error) {
    console.error(`${error instanceof Error ? error.message : String(error)}\n\n${HELP}`);
    process.exit(1);
  }
})();
const command = positionals[0];

if (values.help || !command || !COMMANDS.includes(command)) {
  if (command && !values.help) console.error(`Unknown command: ${command}\n`);
  console.log(HELP);
  process.exit(values.help ? 0 : 1);
}

try {
  process.exitCode = await run(command);
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
} finally {
  // Done with the keyboard. A terminal's stdin, once read in raw mode and by readline, can keep the process open after
  // the last screen; so an interactive run ends here, once what it wrote has gone out.
  if (process.stdin.isTTY) {
    process.stdin.setRawMode?.(false);
    process.stdout.write("", () => process.stderr.write("", () => process.exit()));
  }
}

async function run(command: string): Promise<number> {
  switch (command) {
    case "init":
      return initCommand();
    case "app":
      return appCommand();
    case "skill":
      return skillCommand();
    case "keys":
      return keysCommand();
    case "dns":
      return dnsCommand();
    case "migrate":
      return migrateCommand();
    case "issuer":
      return issuerCommand();
    case "supabase-trust":
      return trustCommand();
    default: {
      const prefix = values.prefix ?? "auth_";
      if (!/^[a-z_][a-z0-9_]*$/.test(prefix)) {
        console.error("--prefix is a plain lowercase name, like auth_.");
        return 1;
      }
      process.stdout.write(supabaseMoveSql({ prefix, allowMfaLoss: Boolean(values["without-mfa"]), keepUnprovenPasswords: Boolean(values["keep-unproven-passwords"]) }));
      console.error("Read it before running it: the SQL editor, or psql -f. It runs once.");
      return 0;
    }
  }
}

/** `direct-auth skill`: the package's skill copied into this project (a yes before replacing a copy that differs). */
async function skillCommand(): Promise<number> {
  const paint = style(!process.env.NO_COLOR && Boolean(process.stderr.isTTY));
  const reader = lineReader(undefined, { endIsEnter: true });
  try {
    return await installSkill({ ask: reader.ask, say: (line, tone) => console.error(tone ? paint[tone](line) : line) }, { cwd: process.cwd(), dir: values.dir });
  } finally {
    reader.pause();
  }
}

async function keysCommand(): Promise<number> {
  if (values.add !== undefined) {
    const { count } = await addSigningKey(values.add);
    console.error(
      `A new signing key at the front of DIRECT_AUTH_SIGNING_KEYS in ${values.add} (${count} now). It signs once the server starts with it;\n` +
        "the others still verify. Take the last one out after an hour, when the tokens it signed have expired.",
    );
    return 0;
  }
  const keys = JSON.stringify([await generateSigningKey()]);
  console.log(values.json ? keys : `DIRECT_AUTH_SIGNING_KEYS=${keys}`);
  // On stderr, so `direct-auth keys >> .env` appends the key and nothing else.
  console.error("A private key: it stays on the server. A new one in place of the old signs everyone out; to rotate, use --add.");
  return 0;
}

async function dnsCommand(): Promise<number> {
  const domain = positionals[1];
  if (!domain || !/^[a-z0-9-]+(\.[a-z0-9-]+)+\.?$/i.test(domain)) {
    console.error(`dns takes a domain: direct-auth dns example.com [--sender resend]\n\n${HELP}`);
    return 1;
  }
  const sender = values.sender?.toLowerCase();
  if (sender !== undefined && !MAIL_SERVICES.includes(sender as MailService)) {
    console.error(`--sender is one of ${MAIL_SERVICES.join(", ")}, not ${values.sender}.`);
    return 1;
  }
  const r = await checkMailDns(domain, { sender: sender as MailService | undefined });
  console.log(dnsText(r).join("\n"));
  if (!r.spf || !r.dmarc) {
    console.error(`\nMissing ${[!r.spf && "SPF", !r.dmarc && "DMARC"].filter(Boolean).join(" and ")}: without them Gmail and others send the codes to spam, or refuse them.`);
    return 1;
  }
  return 0;
}

/**
 * The questions as lines. On a terminal readline draws the prompt, so editing the answer (a backspace) redraws the
 * question too; piped answers (a script, a test) are read line by line, since readline's question() drops the ones
 * that came early. The reader is made at the first question and closed before a screen with keys (`pause`), so a key
 * goes to one or the other, never both; the next question makes another.
 */
function lineReader(term: Terminal | undefined, o: { endIsEnter: boolean }) {
  let rl: ReturnType<typeof createInterface> | undefined;
  let lines: AsyncIterator<string> | undefined;
  const pause = () => {
    rl?.close();
    rl = undefined;
  };
  let muted = false;
  const ask = async (q: string) => {
    if (!rl) {
      rl = createInterface({ input: process.stdin, output: process.stderr, terminal: process.stdin.isTTY });
      // Ctrl-C at a question: the terminal back, and out as an interrupt would be.
      rl.on("SIGINT", () => {
        pause();
        term?.close();
        process.stderr.write("\ndirect-auth: stopped, nothing written.\n");
        process.exit(130);
      });
      lines = rl[Symbol.asyncIterator]();
      // A secret's characters echo as dots: readline writes each through here.
      const terminal = rl as unknown as { _writeToOutput(s: string): void; line: string };
      const write = terminal._writeToOutput.bind(rl);
      terminal._writeToOutput = (out: string) => {
        if (!muted) return write(out);
        if (out.startsWith(q0)) return write(q0 + "•".repeat(terminal.line.length));
        if (out === "\r\n" || out === "\n") return write(out);
        write("•".repeat(Math.min(out.length, 1)));
      };
    }
    q0 = q;
    if (rl.terminal) {
      rl.setPrompt(q);
      rl.prompt();
      // What was typed ahead of the questions answers the first, after it like any typed answer.
      term?.replay();
    } else process.stderr.write(q);
    const next = await lines!.next();
    if (next.done) {
      // `app` without a terminal or answers: every default (each app found, the flags given).
      if (o.endIsEnter) {
        process.stderr.write("\n");
        return "";
      }
      throw new Error("init: no more answers");
    }
    // An answer from a pipe isn't echoed: the line ends here, so what is said next starts on its own.
    if (rl && !rl.terminal) process.stderr.write("\n");
    return next.value;
  };
  let q0 = "";
  const askSecret = async (q: string) => {
    muted = !!process.stdin.isTTY;
    try {
      return await ask(q);
    } finally {
      muted = false;
    }
  };
  return { ask, askSecret, pause };
}

/**
 * On a terminal (stdin and stderr both), a wizard: the welcome and the checklist with keys, then a screen for the
 * server's questions and each provider's, where the server runs, and one for the end. Otherwise (a pipe, a script, a
 * test) the same questions as lines, each provider a yes or no.
 */
async function initCommand(): Promise<number> {
  const envFile = values.env ?? values["env-file"] ?? ".env";
  const check = !values["no-check"];
  const color = !process.env.NO_COLOR;
  const wizard = Boolean(process.stdin.isTTY && process.stderr.isTTY);
  const term = wizard ? new Terminal(process.stdin, process.stderr) : undefined;
  // Coloured only on a terminal: a pipe or a log file gets the words alone.
  const paint = style(color && Boolean(process.stderr.isTTY));
  const stopped = (code: number) => {
    term?.clear("");
    console.error("direct-auth init: stopped, nothing written.");
    return code;
  };
  const reader = lineReader(term, { endIsEnter: false });
  try {
    let providers: Awaited<ReturnType<typeof chooseProviders>> | undefined;
    if (term) {
      // The screens with keys come before the line reader exists: no key goes to both.
      providers = await chooseProviders(term, { color, envFile, configured: configured(envFile) });
      if (providers === "quit" || providers === "interrupt") return stopped(providers === "quit" ? 0 : 130);
    } else if (process.stderr.isTTY) {
      process.stderr.write(banner(color));
    }

    const io = lineIO(reader, paint, color);
    if (term) {
      io.section = (p, n, of) => term.clear(stepScreen(p, n, of, color));
      io.summary = (set, left, details) => term.clear(summaryScreen(set, left, color, details));
      io.host = async (here) => {
        reader.pause();
        const host = await chooseHost(term, { color, envFile, here });
        if (host === "quit" || host === "interrupt") throw new Stopped(host === "quit" ? 0 : 130);
        return host;
      };
    }
    try {
      return await init(io, { envFile, check, providers: Array.isArray(providers) ? providers : undefined });
    } catch (error) {
      if (error instanceof Stopped) return stopped(error.code);
      throw error;
    }
  } finally {
    reader.pause();
    term?.close();
  }
}

/** Questions and lines on stderr, coloured on a terminal, with a spinner there for what takes a while. */
function lineIO(reader: ReturnType<typeof lineReader>, paint: ReturnType<typeof style>, color: boolean): InitIO {
  // On a terminal a long line is wrapped at a word, under its own indent, rather than cut by the terminal anywhere.
  const fit = (line: string) => (process.stderr.isTTY ? line.split("\n").flatMap((l) => wrap(l, (process.stderr.columns ?? 80) - 1)) : [line]);
  const io: InitIO = {
    ask: reader.ask,
    askSecret: reader.askSecret,
    say: (line, tone) => console.error(fit(line).map((l) => (tone ? paint[tone](l) : l)).join("\n")),
  };
  if (process.stderr.isTTY) io.spin = (text) => spin(process.stderr, text, color);
  return io;
}

/** `direct-auth migrate`: the four steps, with the questions on a terminal (the URL hidden) or none with flags. */
async function migrateCommand(): Promise<number> {
  const color = !process.env.NO_COLOR;
  const paint = style(color && Boolean(process.stderr.isTTY));
  const reader = lineReader(undefined, { endIsEnter: false });
  const prefix = values.prefix ?? "auth_";
  if (!/^[a-z_][a-z0-9_]*$/.test(prefix)) {
    console.error("--prefix is a plain lowercase name, like auth_.");
    return 1;
  }
  const { pgConnect, parseDatabaseUrl } = await import("./pgwire.ts");
  const io = lineIO(reader, paint, color);
  io.say(paint.bold(paint.accent("direct-auth migrate")) + paint.dim(`   ${values.from ? `from ${values.from}, ` : ""}into direct-auth's tables`));
  try {
    return await migrate(io, {
      from: values.from,
      file: values.file,
      hashes: values.hashes,
      hashConfig: values["hash-config"],
      db: values.db ?? process.env.DATABASE_URL ?? process.env.SUPABASE_DB_URL,
      prefix,
      dryRun: Boolean(values["dry-run"]),
      yes: Boolean(values.yes),
      rollbackFile: values.rollback,
      issuer: values.issuer ?? process.env.DIRECT_AUTH_ISSUER,
      withoutMfa: Boolean(values["without-mfa"]),
      keepUnprovenPasswords: Boolean(values["keep-unproven-passwords"]),
      connect: async (url) => {
        const c = await pgConnect(url);
        return { query: c.query, shown: parseDatabaseUrl(url).shown, close: c.close, security: c.security.summary };
      },
    });
  } finally {
    reader.pause();
  }
}

async function issuerCommand(): Promise<number> {
  const issuer = positionals[1] && issuerOf(positionals[1]);
  if (!issuer) {
    console.error(`issuer takes the sign-in's address: direct-auth issuer https://auth.example.com/auth\n\n${HELP}`);
    return 1;
  }
  const problem = await issuerProblem(issuer);
  if (problem) {
    console.error(`✗ ${problem}`);
    return 1;
  }
  console.error(`✓ ${new URL(issuer).host} answers as ${issuer}.`);
  return 0;
}

async function trustCommand(): Promise<number> {
  const issuer = values.issuer ?? process.env.DIRECT_AUTH_ISSUER;
  if (!values.project || !/^[a-z0-9]{20}$/.test(values.project) || !issuer || !issuerOf(issuer)) {
    console.error(`supabase-trust takes the project's ref and the issuer: --project abcdefghijklmnopqrst --issuer https://auth.example.com/auth\n\n${HELP}`);
    return 1;
  }
  const color = !process.env.NO_COLOR;
  const reader = lineReader(undefined, { endIsEnter: false });
  try {
    return await trustIssuer(lineIO(reader, style(color && Boolean(process.stderr.isTTY)), color), {
      project: values.project,
      issuer: issuerOf(issuer)!,
      token: process.env.SUPABASE_ACCESS_TOKEN,
      yes: Boolean(values.yes),
    });
  } finally {
    reader.pause();
  }
}

/** `direct-auth app`: the apps checklist with keys on a terminal, plain questions otherwise; works with no keys at all. */
async function appCommand(): Promise<number> {
  const color = !process.env.NO_COLOR;
  const wizard = Boolean(process.stdin.isTTY && process.stderr.isTTY);
  const term = wizard ? new Terminal(process.stdin, process.stderr) : undefined;
  const paint = style(color && Boolean(process.stderr.isTTY));
  const reader = lineReader(term, { endIsEnter: true });
  const io: AppIO = { ask: reader.ask, say: (line, tone) => console.error(tone ? paint[tone](line) : line) };
  if (term) {
    io.apps = async (found) => {
      const apps = await chooseApps(term, found, { color });
      if (apps === "quit" || apps === "interrupt") throw new Stopped(apps === "quit" ? 0 : 130);
      return apps;
    };
    io.chosen = (apps) => term.clear(appsHeader(apps, color));
  }
  try {
    return await app(io, { cwd: process.cwd(), url: values.url, envFile: values.env ?? values["env-file"] });
  } catch (error) {
    if (!(error instanceof Stopped)) throw error;
    term?.clear("");
    console.error("direct-auth app: stopped, nothing changed.");
    return error.code;
  } finally {
    reader.pause();
    term?.close();
  }
}
