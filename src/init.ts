/**
 * `direct-auth init`: what a new project's server needs, asked one way of signing in at a time, checked, and written
 * to an env file (`.env` unless told otherwise) under the names `authFromEnv` reads. What is there already is kept
 * unless the person says otherwise; nothing secret is ever printed, only the names.
 *
 * Checked as it comes: the Apple `.p8` must load, and (unless `--no-check`) Apple is asked once whether it takes the
 * key for each client ID; the mail and SMS settings must make a sender, which can send a test code to an address or
 * number typed here; the mail domain's DNS is looked at for SPF, DMARC and DKIM.
 *
 * Every value goes in on one line, unquoted: the `.p8` as its PEM with the line breaks taken out (the server reads it
 * either way), the signing keys as a JSON array. Every env-file reader (Node, Deno, `supabase secrets set
 * --env-file`, `wrangler secret bulk`) takes that.
 */

import { chmodSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { homedir } from "node:os";
import { spawn, spawnSync } from "node:child_process";
import { fromBase64, fromUtf8 } from "./base64.ts";
import { generateSigningKey, type PrivateJwk } from "./keys.ts";
import { appleRevoker } from "./providers/apple-revoke.ts";
import { mailFromEnv, smsFromEnv, type Env } from "./env.ts";
import { renderCode } from "./messages.ts";
import { normalizePhone, allowedPrefix } from "./phone.ts";
import { randomCode } from "./crypto.ts";
import { domainOf } from "./dns.ts";
import { b64url } from "./base64.ts";
import { cloudflare, issuerProblem, mailRecords, missing, onCloudflare, planCloudflare, recordLines, serverRecords, waitFor, type DnsRecord } from "./records.ts";
import { proxyFiles } from "./proxy.ts";
import { offerSkill } from "./skill.ts";
import type { Sender } from "./senders/types.ts";

export type Provider = "apple" | "google" | "github" | "email" | "passwords" | "sms" | "passkeys" | "guests";

export const PROVIDER_IDS: readonly Provider[] = ["apple", "google", "github", "email", "passwords", "sms", "passkeys", "guests"];

/** How a line the setup says reads: plain unless it is good news, worth a look, or a failure. */
export type Tone = "ok" | "note" | "bad" | "dim" | "code";

export interface InitIO {
  /** One question; the answer as typed (empty for the default). */
  ask(question: string): Promise<string>;
  /** The same for a key or a password: on a terminal, what is typed shows as dots. */
  askSecret?(question: string): Promise<string>;
  /** A line; `tone` says whether it is good news, worth a look or a failure, for a terminal to colour. */
  say(line: string, tone?: Tone): void;
  /** Before a step's questions (the server's, then each provider's, the nth of so many): where a wizard clears its screen and heads it. */
  section?(step: Provider | "server", n: number, of: number): void;
  /** Before the end (what was written, what next): the providers set up (a word on each) and those left out. */
  summary?(set: Provider[], left: Provider[], details: Partial<Record<Provider | "server", string>>): void;
  /** Something that takes a while (a deploy, the DNS): a spinner on a terminal, until `done` says how it went. */
  spin?(text: string): Spinner;
  /** Where the server runs, on a screen of its own (`here`, what the folder looks like, chosen); without it, a numbered question. */
  host?(here: Host | undefined): Promise<Host>;
}

export interface Spinner {
  update(text: string): void;
  done(line: string, tone?: Tone): void;
}

/** Where the server runs, which says how the env file gets to it. */
export type Host = "server" | "supabase" | "workers" | "later";

export const HOSTS: readonly { id: Host; label: string; detail: string }[] = [
  { id: "server", label: "My own server or VPS", detail: "it reads the env file: nothing to upload" },
  { id: "supabase", label: "Supabase Edge Functions", detail: "supabase secrets set" },
  { id: "workers", label: "Cloudflare Workers", detail: "wrangler secret bulk" },
  { id: "later", label: "Later / other", detail: "the ways to do it, printed" },
];

/** Thrown by a screen left with q (code 0) or Ctrl-C (130): nothing is written. */
export class Stopped extends Error {
  readonly code: number;
  constructor(code: number) {
    super("stopped");
    this.code = code;
  }
}

/** How commands are found and run; a test gives its own. */
export interface System {
  /** Whether the command is installed. */
  has(command: string): boolean;
  /** Runs it in `cwd` with nothing on the terminal: the exit code, and what it said (for a summary, never shown whole). */
  run(command: string, args: readonly string[], cwd: string): Promise<{ code: number | null; output: string }>;
}

export const system: System = {
  has: (command) => !spawnSync(command, ["--version"], { stdio: "ignore", shell: process.platform === "win32" }).error,
  run: (command, args, cwd) =>
    new Promise((resolve) => {
      const child = spawn(command, args, { cwd, stdio: ["ignore", "pipe", "pipe"], shell: process.platform === "win32" });
      let output = "";
      child.stdout.on("data", (c: Buffer) => (output += c.toString()));
      child.stderr.on("data", (c: Buffer) => (output += c.toString()));
      child.on("error", (e) => resolve({ code: null, output: e.message }));
      child.on("close", (code) => resolve({ code, output }));
    }),
};

export interface InitOptions {
  envFile: string;
  /** Ask Apple about the key and the DNS about the mail domain. On unless `--no-check`. */
  check: boolean;
  /**
   * The providers to set up, chosen beforehand (a wizard's checklist): those are asked for, a configured one
   * replaced, and the rest left as they are. Without it, each provider is a yes or no question.
   */
  providers?: Provider[];
  /** The folder the server's project is in: where supabase/ or a wrangler file is looked for, and the commands run. */
  cwd?: string;
  system?: System;
  /** For Apple, the DNS and the test sends; a test gives its own. */
  fetch?: typeof fetch;
}

/** The variable that says a provider is on. */
const MARK: Record<Provider, string> = {
  apple: "APPLE_CLIENT_IDS",
  google: "GOOGLE_CLIENT_IDS",
  github: "GITHUB_CLIENT_ID",
  email: "MAIL_SENDER",
  passwords: "PASSWORDS",
  sms: "SMS_SENDER",
  passkeys: "PASSKEY_RP_ID",
  guests: "GUESTS",
};

const NAMES: Record<Provider, string> = {
  apple: "Sign in with Apple",
  google: "Google",
  github: "GitHub",
  email: "Email codes",
  passwords: "Passwords",
  sms: "SMS codes",
  passkeys: "Passkeys",
  guests: "Guests",
};

/** One setting a sender takes: the variable, the question, and what a right answer looks like. */
interface Field {
  name: string;
  question: string;
  /** Typed, never shown: an existing one is kept with Enter, and isn't printed as the default. */
  secret?: boolean;
  optional?: boolean;
  fallback?: string;
  wrong?: (v: string) => string | undefined;
}

const AWS: Field[] = [
  { name: "AWS_REGION", question: "AWS region", fallback: "us-east-1", wrong: (v) => (/^[a-z]{2}(-[a-z]+)+-\d$/.test(v) ? undefined : "like us-east-1") },
  { name: "AWS_ACCESS_KEY_ID", question: "AWS access key ID (IAM › Users › Security credentials)", secret: true },
  { name: "AWS_SECRET_ACCESS_KEY", question: "AWS secret access key", secret: true },
];

export const MAIL_SENDERS: readonly { id: string; label: string; fields: Field[] }[] = [
  { id: "resend", label: "Resend", fields: [{ name: "RESEND_API_KEY", question: "Resend API key (API Keys, sending access)", secret: true, wrong: (v) => (v.startsWith("re_") ? undefined : "it starts with re_") }] },
  { id: "postmark", label: "Postmark", fields: [{ name: "POSTMARK_SERVER_TOKEN", question: "Postmark server API token (the server › API Tokens)", secret: true }] },
  {
    id: "mailgun",
    label: "Mailgun",
    fields: [
      { name: "MAILGUN_API_KEY", question: "Mailgun API key (API Security › Mailgun API keys)", secret: true },
      { name: "MAILGUN_DOMAIN", question: "The domain it sends from, as Mailgun lists it", wrong: (v) => (/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(v) ? undefined : "a domain, like mg.example.com") },
      { name: "MAILGUN_REGION", question: "Region, us or eu", fallback: "us", wrong: (v) => (v === "us" || v === "eu" ? undefined : "us or eu") },
    ],
  },
  { id: "sendgrid", label: "SendGrid", fields: [{ name: "SENDGRID_API_KEY", question: "SendGrid API key (Settings › API Keys, Mail Send)", secret: true, wrong: (v) => (v.startsWith("SG.") ? undefined : "it starts with SG.") }] },
  { id: "ses", label: "Amazon SES", fields: AWS },
  {
    id: "smtp",
    label: "SMTP (any mail server or relay; not on Workers)",
    fields: [
      { name: "SMTP_HOST", question: "SMTP host", wrong: (v) => (/^[a-z0-9.-]+$/i.test(v) ? undefined : "a host name, like smtp.example.com") },
      { name: "SMTP_PORT", question: "Port, 465 (TLS) or 587 (STARTTLS)", fallback: "587", wrong: (v) => (/^\d{2,5}$/.test(v) ? undefined : "a port number") },
      { name: "SMTP_USER", question: "User", optional: true },
      { name: "SMTP_PASS", question: "Password", secret: true, optional: true },
    ],
  },
  { id: "dev", label: "Development: the code in the server's log, nothing sent", fields: [] },
];

export const SMS_SENDERS: readonly { id: string; label: string; fields: Field[] }[] = [
  {
    id: "twilio",
    label: "Twilio",
    fields: [
      { name: "TWILIO_ACCOUNT_SID", question: "Account SID (the console's home page)", wrong: (v) => (/^AC[0-9a-f]{32}$/i.test(v) ? undefined : "AC and 32 characters") },
      { name: "TWILIO_AUTH_TOKEN", question: "Auth token", secret: true },
      { name: "TWILIO_FROM", question: "The sender: your Twilio number (+1…) or a Messaging Service SID (MG…)", wrong: (v) => (/^(\+\d{6,15}|MG[0-9a-f]{32})$/i.test(v) ? undefined : "+ and the number, or MG and 32 characters") },
    ],
  },
  {
    id: "vonage",
    label: "Vonage",
    fields: [
      { name: "VONAGE_API_KEY", question: "API key (the dashboard's home page)" },
      { name: "VONAGE_API_SECRET", question: "API secret", secret: true },
      { name: "VONAGE_FROM", question: "The sender: a number, or a name of up to 11 letters" },
    ],
  },
  { id: "sns", label: "Amazon SNS", fields: [...AWS, { name: "SNS_SENDER_ID", question: "Sender ID, where the country allows one", optional: true }] },
  {
    id: "sms-gateway",
    label: "SMS Gateway for Android (your own phone sends them)",
    fields: [
      { name: "SMS_GATEWAY_URL", question: "The gateway's URL", fallback: "https://api.sms-gate.app/3rdparty/v1", wrong: (v) => (/^https?:\/\/\S+$/.test(v) ? undefined : "an http(s) address") },
      { name: "SMS_GATEWAY_USERNAME", question: "Username" },
      { name: "SMS_GATEWAY_PASSWORD", question: "Password", secret: true },
    ],
  },
  { id: "dev", label: "Development: the code in the server's log, nothing sent", fields: [] },
];

/** The providers the env file has turned on. */
export function configured(envFile: string): Provider[] {
  const env = readEnvFile(envFile);
  return PROVIDER_IDS.filter((p) => env[MARK[p]]);
}

export async function init(io: InitIO, o: InitOptions): Promise<number> {
  const env = readEnvFile(o.envFile);
  const out: Record<string, string> = {};
  const cwd = o.cwd ?? process.cwd();
  const f = o.fetch ?? fetch;
  const sys = o.system ?? system;
  const steps = o.providers && PROVIDER_IDS.filter((p) => o.providers!.includes(p));
  const set: Provider[] = [];
  /** A line for each step done, for the summary: "Resend, from hello@acme.dev". */
  const details: Partial<Record<Provider | "server", string>> = {};
  /** What the server will read: the file as it is, with this run's answers over it. */
  const vars = (): Env => ({ ...env, ...out });
  const records = (what: string, rs: DnsRecord[], zoneName: string) => dnsRecords(io, what, rs, { zoneName, check: o.check, f, env });

  // Where the server runs comes first: it says what an address of your own takes.
  const where = await whereRuns(io, hostHere(cwd));

  // The server: the sign-in's address (the issuer) and the name the codes' messages say.
  io.section?.("server", 0, steps?.length ?? 0);
  if (!steps) io.say(`The settings go to ${o.envFile}${Object.keys(env).length ? " (what it has stays unless you replace it)" : ""}.`);
  if (!steps) io.say("The address of your sign-in: where the apps sign in, and the issuer every token names.");
  io.say("  On a name of your own (auth.example.com), moving the server later is pointing that name elsewhere: nobody signs in again.", "dim");
  const fnUrl = supabaseIssuer(cwd) ?? (env.DIRECT_AUTH_ISSUER && /\.supabase\.co\//.test(env.DIRECT_AUTH_ISSUER) ? env.DIRECT_AUTH_ISSUER : undefined);
  if (where === "supabase") io.say(`  Or Enter for the Edge Function's own: ${fnUrl ?? "https://<ref>.supabase.co/functions/v1/auth"}`, "dim");
  const address = await answer(io, "The address of your sign-in", {
    fallback: env.DIRECT_AUTH_ISSUER ?? (where === "supabase" ? fnUrl : undefined),
    wrong: (v) => (issuerOf(v) ? undefined : "a name like auth.example.com, or a URL like https://api.example.com/auth (http only for localhost)"),
  });
  out.DIRECT_AUTH_ISSUER = issuerOf(address)!;
  const issuerUrl = new URL(out.DIRECT_AUTH_ISSUER);
  const host = issuerUrl.hostname;
  const own = ownName(host);
  io.say(`  The issuer: ${out.DIRECT_AUTH_ISSUER}`, "dim");
  out.DIRECT_AUTH_APP_NAME = await answer(io, "Your app's name, as the codes' messages say it", { fallback: env.DIRECT_AUTH_APP_NAME ?? appName(host) });
  details.server = out.DIRECT_AUTH_ISSUER;

  // The address of your own, as where the server runs needs it.
  if (own) {
    io.say("");
    if (where === "server") {
      const ip = await answer(io, `The server's public IP, for ${host} (empty: later)`, {
        optional: true,
        fallback: env.DIRECT_AUTH_SERVER_IP,
        wrong: (v) => (/^(\d{1,3}\.){3}\d{1,3}$|^[0-9a-f:]+:[0-9a-f:]*$/i.test(v) ? undefined : "an IPv4 or IPv6 address, like 203.0.113.4"),
      });
      if (ip) await records(`${host}, at your server`, serverRecords(host, ip), host);
      else io.say(`  Once it runs: an A record for ${host} to its IP (or a CNAME to its host name).`, "note");
    } else if (where === "supabase") {
      await supabaseProxy(io, { host, issuer: out.DIRECT_AUTH_ISSUER, fnUrl, env, out, cwd, sys, f });
    } else if (where === "workers") {
      io.say(`  In the Worker's wrangler.toml, so Cloudflare serves it at ${host} (and makes its DNS record and certificate):`);
      io.say(`    routes = [{ pattern = "${host}", custom_domain = true }]`, "code");
    } else io.say(`  Once the server runs: ${host} pointed at it (an A record to its IP, or a CNAME to its host name).`, "note");
  }

  /** Whether to set this one up: as chosen beforehand (its section opened), or asked. */
  const wants = async (p: Provider) => {
    if (!steps) {
      io.say("");
      return env[MARK[p]] ? yes(io, `${NAMES[p]}: configured. Change it?`, false) : yes(io, `${NAMES[p]}?`, false);
    }
    if (!steps.includes(p)) return false;
    io.section?.(p, steps.indexOf(p) + 1, steps.length);
    return true;
  };

  // Sign in with Apple. Tried again after a refusal, the answers just given are the defaults.
  let appleIds = env.APPLE_CLIENT_IDS;
  let pem = env.APPLE_PRIVATE_KEY;
  let keyId = env.APPLE_KEY_ID;
  let teamId = env.APPLE_TEAM_ID;
  apple: if (await wants("apple")) for (;;) {
    appleIds = list(
      await answer(io, "Bundle IDs and Services IDs that sign in, comma separated", {
        fallback: appleIds,
        wrong: (v) => (list(v).every((id) => /^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$/.test(id)) ? undefined : "like com.example.app, com.example.web"),
      }),
    ).join(",");
    io.say("  Deleting an account revokes Sign in with Apple (App Store guideline 5.1.1(v)): that takes a key.");
    io.say("  Certificates, Identifiers & Profiles › Keys › +, with Sign in with Apple on; download the .p8.", "dim");
    const path = await answer(io, "The .p8 key file", {
      optional: Boolean(pem),
      hint: pem ? "Enter keeps the key you have" : undefined,
      wrong: (p) => (existsSync(p) ? undefined : "no such file"),
    });
    const key = path ? oneLinePem(readFileSync(path, "utf8")) : pem!;
    if (!(await loads(key))) {
      io.say("  That is not a Sign in with Apple key (a .p8 with a PRIVATE KEY inside).", "bad");
      if (await again(io, "Apple")) continue;
      break apple;
    }
    pem = key;
    const guess = path ? /^AuthKey_([A-Z0-9]{10})\.p8$/.exec(basename(path))?.[1] : undefined;
    const id10 = (v: string) => (/^[A-Z0-9]{10}$/.test(v) ? undefined : "10 letters and digits");
    keyId = await answer(io, "Key ID", { fallback: guess ?? keyId, wrong: id10 });
    teamId = await answer(io, "Team ID (Membership details)", { fallback: teamId, wrong: id10 });
    if (o.check && !(await appleTakes(io, { teamId, keyId, privateKey: pem, fetch: f }, list(appleIds)))) {
      if (await again(io, "Apple")) continue;
      break apple;
    }
    Object.assign(out, { APPLE_CLIENT_IDS: appleIds, APPLE_KEY_ID: keyId, APPLE_TEAM_ID: teamId, APPLE_PRIVATE_KEY: pem });
    set.push("apple");
    details.apple = list(appleIds).join(", ");
    break;
  }

  // Google
  if (await wants("google")) {
    io.say("  Google Cloud › APIs & Services › Credentials: the OAuth client IDs of your apps (iOS, Android, web).");
    io.say("  Android's Credential Manager signs in with the web client's ID: list that one too.", "dim");
    const ids = await answer(io, "Client IDs, comma separated", {
      fallback: env.GOOGLE_CLIENT_IDS,
      wrong: (v) => (list(v).every((id) => /^[\w-]+\.apps\.googleusercontent\.com$/.test(id)) ? undefined : "each ends in .apps.googleusercontent.com"),
    });
    out.GOOGLE_CLIENT_IDS = list(ids).join(",");
    set.push("google");
    details.google = `${list(ids).length} client ID${list(ids).length === 1 ? "" : "s"}`;
  }

  // GitHub
  if (await wants("github")) {
    io.say("  GitHub › Settings › Developer settings › OAuth Apps › New OAuth App (or the organization's own).");
    io.say("  Homepage URL: your site. Authorization callback URL: where your app takes the way back, a page of the", "dim");
    io.say("  web app (https://app.example.com/auth/github) or the mobile app's link (myapp://github, an App Link).", "dim");
    io.say("  Then Generate a new client secret: GitHub shows it once.", "dim");
    await ask(io, { name: "GITHUB_CLIENT_ID", question: "Client ID", wrong: (v) => (/^[\w.-]{10,40}$/.test(v) ? undefined : "the Client ID the app's page shows (Ov23li…)") }, env, out);
    await ask(io, { name: "GITHUB_CLIENT_SECRET", question: "Client secret", secret: true, wrong: (v) => (/^[0-9a-f]{40}$/i.test(v) ? undefined : "40 hexadecimal characters") }, env, out);
    set.push("github");
    details.github = out.GITHUB_CLIENT_ID ?? "";
  }

  // Email codes
  if (await wants("email")) {
    const sender = await pickOne(io, "Which sends the email?", MAIL_SENDERS, env.MAIL_SENDER);
    out.MAIL_SENDER = sender.id;
    if (sender.id === "dev") {
      devNote(io, out);
      details.email = "development: codes in the server's log";
    } else {
      out.MAIL_FROM = await answer(io, "From, like Acme <hello@acme.com>", { fallback: env.MAIL_FROM, wrong: (v) => (domainOf(v) ? undefined : "an address, with a name before it if you like") });
      const from = domainOf(out.MAIL_FROM)!;
      for (const field of sender.fields) {
        const fallback = field.name === "MAILGUN_DOMAIN" ? (env.MAILGUN_DOMAIN ?? from) : undefined;
        await ask(io, { ...field, fallback: fallback ?? field.fallback }, env, out);
      }
      const made = senderOf(io, () => mailFromEnv(vars()));
      if (made) {
        const to = await answer(io, "Send a test code to (an email address; empty skips)", { optional: true, wrong: (v) => (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v) ? undefined : "an email address") });
        if (to) await testSend(io, made, "email", to, out.DIRECT_AUTH_APP_NAME!, secretsOf(vars()));
        const domain = sender.id === "mailgun" ? (out.MAILGUN_DOMAIN ?? from) : from;
        if (o.check) {
          // The sender is asked for its own records (its DKIM key, its bounce domain), then the DNS for each.
          const r = await mailRecords(sender.id, domain, vars(), f);
          if (r.note) io.say(`  ${r.note}`, "note");
          await records(`mail from ${domain}`, r.records, domain);
        } else io.say(`  The DNS mail from ${domain} needs: npx direct-auth dns ${domain} --sender ${sender.id}`, "dim");
      }
      details.email = `${sender.label.replace(/ \(.*$/, "")}, from ${domainOf(out.MAIL_FROM) ?? ""}`;
    }
    set.push("email");
  }

  // Passwords: on top of email codes, which prove the address at sign-up and reset.
  if (await wants("passwords")) {
    if (!vars().MAIL_SENDER) io.say("  Passwords need email codes (sign-up and reset prove the address with one): set up email codes, then this.", "bad");
    else {
      io.say("  Email and password, on top of the codes. Stored as PBKDF2-SHA256; Supabase's bcrypt hashes are taken as they are.");
      io.say("  An address must take a code before its password works: nobody can claim someone else's email with one.", "dim");
      out.PASSWORDS = "1";
      out.PASSWORD_MIN_LENGTH = await answer(io, "Shortest password allowed", { fallback: env.PASSWORD_MIN_LENGTH ?? "8", wrong: (v) => (/^\d+$/.test(v) && Number(v) >= 6 && Number(v) <= 64 ? undefined : "a number from 6 to 64") });
      set.push("passwords");
      details.passwords = `${out.PASSWORD_MIN_LENGTH} characters or more`;
    }
  }

  // SMS codes
  if (await wants("sms")) {
    const sender = await pickOne(io, "Which sends the SMS?", SMS_SENDERS, env.SMS_SENDER);
    out.SMS_SENDER = sender.id;
    io.say("  SMS goes only to the countries you list: bots that ask codes for premium numbers (SMS pumping) can't run up your bill.");
    out.SMS_COUNTRIES = list(
      await answer(io, "Calling codes it may send to, comma separated (+598, +54)", {
        fallback: env.SMS_COUNTRIES,
        wrong: (v) => (list(v).length && list(v).every((c) => /^\+[1-9]\d{0,3}$/.test(c)) ? undefined : "+ and the country's calling code, like +598, +1"),
      }),
    ).join(",");
    if (sender.id === "dev") devNote(io, out);
    else {
      for (const field of sender.fields) {
        const fallback = field.name === "TWILIO_FROM" ? (env.TWILIO_FROM ?? env.TWILIO_MESSAGING_SERVICE_SID) : undefined;
        await ask(io, { ...field, fallback: fallback ?? field.fallback }, env, out);
      }
      // One question for Twilio's sender: a Messaging Service SID goes under its own name, and the other is emptied.
      if (sender.id === "twilio" && out.TWILIO_FROM?.startsWith("MG")) {
        out.TWILIO_MESSAGING_SERVICE_SID = out.TWILIO_FROM;
        if (env.TWILIO_FROM) out.TWILIO_FROM = "";
        else delete out.TWILIO_FROM;
      } else if (sender.id === "twilio" && env.TWILIO_MESSAGING_SERVICE_SID) out.TWILIO_MESSAGING_SERVICE_SID = "";
      const made = senderOf(io, () => smsFromEnv(vars()));
      if (made) {
        const countries = list(out.SMS_COUNTRIES);
        const to = await answer(io, "Send a test SMS to (a number with its country code; empty skips)", {
          optional: true,
          wrong: (v) => {
            const n = normalizePhone(v);
            if (!n) return "a number like +598 99 123 456";
            return allowedPrefix(n, countries) ? undefined : `not in ${countries.join(", ")}`;
          },
        });
        if (to) await testSend(io, made, "sms", normalizePhone(to)!, out.DIRECT_AUTH_APP_NAME!, secretsOf(vars()));
      }
    }
    set.push("sms");
    details.sms = `${sender.label.replace(/ \(.*$/, "")}, to ${list(out.SMS_COUNTRIES).join(" ")}`;
  }

  // Passkeys
  if (await wants("passkeys")) {
    io.say("  The relying party is the domain passkeys belong to: your site's, which the apps link to (webcredentials, assetlinks.json).");
    out.PASSKEY_RP_ID = await answer(io, "Domain (rp id)", {
      fallback: env.PASSKEY_RP_ID ?? siteDomain(host),
      wrong: (v) => (/^[a-z0-9-]+(\.[a-z0-9-]+)+$|^localhost$/.test(v) ? undefined : "a domain, like example.com"),
    });
    out.PASSKEY_RP_NAME = await answer(io, "Name the passkey prompts show", { fallback: env.PASSKEY_RP_NAME ?? out.DIRECT_AUTH_APP_NAME });
    io.say("  Origins: the web pages that use passkeys (https://example.com), and each Android app as android:apk-key-hash:<its signing certificate's SHA-256, base64url>.", "dim");
    out.PASSKEY_ORIGINS = list(
      await answer(io, "Origins, comma separated", {
        fallback: env.PASSKEY_ORIGINS ?? `https://${out.PASSKEY_RP_ID}`,
        wrong: (v) => (list(v).every((x) => /^https:\/\/[^\s/]+$|^http:\/\/localhost(:\d+)?$|^android:apk-key-hash:[\w-]{43}$/.test(x)) ? undefined : "https://example.com or android:apk-key-hash:…"),
      }),
    ).join(",");
    set.push("passkeys");
    details.passkeys = `for ${out.PASSKEY_RP_ID}`;
  }

  // Guests
  if (await wants("guests")) {
    io.say("  People start without signing in (POST /guest); linking Apple, Google, an email or a passkey later keeps their id and data.");
    io.say("  The access token says is_anonymous, as Supabase's did: policies can tell guests apart.", "dim");
    out.GUESTS = "1";
    out.GUEST_DAYS = await answer(io, "Delete guests unused for how many days (0 keeps them)", { fallback: env.GUEST_DAYS ?? "30", wrong: (v) => (/^\d{1,4}$/.test(v) ? undefined : "a number of days") });
    if (out.GUEST_DAYS === "0") out.GUEST_DAYS = "";
    set.push("guests");
    details.guests = out.GUEST_DAYS ? `deleted after ${out.GUEST_DAYS} days unused` : "kept";
  }

  // The signing keys: made once, never replaced here (a new one signs everyone out); `direct-auth keys --add` rotates.
  const newKey = !env.DIRECT_AUTH_SIGNING_KEYS;
  if (newKey) out.DIRECT_AUTH_SIGNING_KEYS = JSON.stringify([await generateSigningKey()]);

  io.summary?.(set, (steps ?? []).filter((p) => !set.includes(p)), details);
  io.say("");
  if (newKey) io.say("DIRECT_AUTH_SIGNING_KEYS: a new signing key (it signs the access tokens).", "ok");

  // What changed: an answer the same as the file's isn't a change.
  for (const [k, v] of Object.entries(out)) if (env[k] === v || (v === "" && !env[k])) delete out[k];
  if (Object.keys(out).length === 0) io.say("Nothing to change.");
  else {
    writeEnvFile(o.envFile, out);
    io.say(`Written to ${o.envFile}:`, "ok");
    for (const line of columns(Object.keys(out), 3)) io.say(`  ${line}`, "dim");
    if (!gitignored(o.envFile)) io.say(`Keep ${o.envFile} out of the repository (.gitignore): it holds the keys.`, "note");
  }
  const after = readEnvFile(o.envFile);
  io.say("");
  await deliver(io, where, { envFile: o.envFile, cwd, system: sys });

  if (where === "workers" && after.MAIL_SENDER === "smtp") io.say("Workers can't open SMTP connections: pick an HTTP sender (Resend, Postmark, Mailgun, SendGrid, SES) there.", "note");

  // The sign-in at its own address: asked for its issuer, the way an app will.
  if (own && o.check) {
    io.say("");
    const spin = spinner(io, `Asking ${after.DIRECT_AUTH_ISSUER}/.well-known/openid-configuration`);
    const problem = await issuerProblem(after.DIRECT_AUTH_ISSUER!, f).catch((e: unknown) => (e instanceof Error ? e.message : String(e)));
    if (!problem) spin.done(`✓ ${host} answers as ${after.DIRECT_AUTH_ISSUER}.`, "ok");
    else {
      spin.done(`Not yet: ${problem}.`, "note");
      io.say(`  Once the server is up there: npx direct-auth issuer ${after.DIRECT_AUTH_ISSUER}`, "dim");
    }
  }

  if (where === "supabase") {
    const ref = /^https:\/\/([a-z0-9]{20})\.supabase\.co\//.exec(fnUrl ?? after.DIRECT_AUTH_ISSUER ?? "")?.[1] ?? "<project-ref>";
    io.say(
      [
        "",
        "Supabase trusts direct-auth's tokens as a Third-Party Auth issuer (auth.uid() is the user's id):",
        `  npx direct-auth supabase-trust --project ${ref} --issuer ${after.DIRECT_AUTH_ISSUER}`,
        "  It needs SUPABASE_ACCESS_TOKEN (Account, Access Tokens), and asks before changing anything.",
        "Moving users from Supabase Auth: npx direct-auth migrate (a dry run first; no user moves until you say so).",
      ].join("\n"),
    );
  }
  io.say(
    [
      "",
      "In each app's folder: npx direct-auth app",
      `  It adds the client, with the server at ${after.DIRECT_AUTH_ISSUER}.`,
      "A web app on another origin: list it in DIRECT_AUTH_ORIGINS (comma separated) for CORS.",
    ].join("\n"),
  );
  await offerSkill(io, { cwd });
  return 0;
}

/** `direct-auth keys --add FILE`: a new key at the front of the file's list, the others kept after it. */
export async function addSigningKey(envFile: string): Promise<{ count: number }> {
  const text = readEnvFile(envFile).DIRECT_AUTH_SIGNING_KEYS;
  let keys: PrivateJwk[] = [];
  if (text) {
    try {
      const trimmed = text.trim();
      keys = JSON.parse(trimmed.startsWith("[") ? trimmed : fromUtf8(fromBase64(trimmed))) as PrivateJwk[];
    } catch {
      keys = [];
    }
    if (!Array.isArray(keys) || !keys.length || !keys.every((k) => k && typeof k === "object" && typeof k.kid === "string")) {
      throw new Error(`DIRECT_AUTH_SIGNING_KEYS in ${envFile} is not a JSON array of keys (nor base64 of one): fix it or take the line out.`);
    }
  }
  const all = [await generateSigningKey(), ...keys];
  writeEnvFile(envFile, { DIRECT_AUTH_SIGNING_KEYS: JSON.stringify(all) });
  return { count: all.length };
}

const list = (v: string | undefined) => (v ?? "").split(",").map((s) => s.trim()).filter(Boolean);

function issuerOk(v: string): boolean {
  try {
    const u = new URL(v);
    return u.protocol === "https:" || (u.protocol === "http:" && ["localhost", "127.0.0.1"].includes(u.hostname));
  } catch {
    return false;
  }
}

/** A linked Supabase project's issuer, from the CLI's own note of the project's ref. */
function supabaseIssuer(cwd: string): string | undefined {
  const file = join(cwd, "supabase", ".temp", "project-ref");
  const ref = existsSync(file) ? readFileSync(file, "utf8").trim() : "";
  return /^[a-z0-9]{20}$/.test(ref) ? `https://${ref}.supabase.co/functions/v1/auth` : undefined;
}

/** The site's domain, from the server's: api.example.com is example.com; a supabase.co or workers.dev one says nothing. */
function siteDomain(host: string): string | undefined {
  if (/(^|\.)(supabase\.co|workers\.dev|localhost)$/.test(host) || /^[\d.]+$/.test(host)) return undefined;
  const parts = host.split(".");
  return parts.length > 2 ? parts.slice(1).join(".") : host;
}

/** A first guess at the app's name: the site's domain without its ending, capitalised (example.com: Example). */
function appName(host: string): string | undefined {
  const name = siteDomain(host)?.split(".")[0];
  return name ? name[0]!.toUpperCase() + name.slice(1) : undefined;
}

/** The PEM on one line: the header, the base64 and the footer with no line breaks in between. */
export function oneLinePem(pem: string): string {
  return pem.replace(/\\n/g, "\n").split(/\r?\n/).map((l) => l.trim()).join("");
}

/** Whether the key loads as an ES256 private key, as Apple's client secret is signed with. */
async function loads(pem: string): Promise<boolean> {
  try {
    const body = pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
    await crypto.subtle.importKey("pkcs8", fromBase64(body), { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
    return true;
  } catch {
    return false;
  }
}

/** Apple asked once per client ID with a code that can't be one: `invalid_grant` means it took the key. */
async function appleTakes(io: InitIO, key: { teamId: string; keyId: string; privateKey: string; fetch: typeof fetch }, ids: string[]): Promise<boolean> {
  const revoker = appleRevoker(key);
  for (const id of ids) {
    const r = await revoker.check(id);
    if (r.ok) {
      io.say(`  Apple took the key for ${id}.`, "ok");
      continue;
    }
    if (r.reason === "apple_network" || /^apple_http_5/.test(r.reason)) {
      io.say(`  Apple couldn't be asked (${r.reason}); the key is kept unchecked.`, "note");
      return true;
    }
    const hint =
      r.reason === "apple_invalid_client"
        ? `Check the Key ID, the Team ID, that the key has Sign in with Apple on, and that ${id} is this team's with Sign in with Apple on.`
        : "Check the Key ID and the Team ID.";
    io.say(`  Apple refused it for ${id}: ${r.reason.replace(/^apple_/, "")}. ${hint}`, "bad");
    return false;
  }
  return true;
}

/** The dev sender: written with the switch it needs, and said for what it is. */
function devNote(io: InitIO, out: Record<string, string>) {
  out.DIRECT_AUTH_DEV = "1";
  io.say("  Codes go to the server's log, not to anyone: only with DIRECT_AUTH_DEV=1 and outside production. Pick a real sender before going live.", "note");
}

/** The sender the settings make, or undefined after saying what is missing (the names, never a value). */
function senderOf(io: InitIO, make: () => Sender | undefined): Sender | undefined {
  try {
    return make();
  } catch (error) {
    io.say(`  The sender can't be made: ${error instanceof Error ? error.message : String(error)}.`, "bad");
    return undefined;
  }
}

/** One code sent as the server would send it; the answer's reason with the settings' values blanked. */
async function testSend(io: InitIO, send: Sender, channel: "email" | "sms", to: string, app: string, secrets: string[]) {
  const code = randomCode(6);
  const m = renderCode({ channel, code, app, minutes: 10 });
  const r = await send({ channel, to, code, subject: m.subject, text: m.text, html: m.html, locale: "en" });
  if (r.ok) io.say(`  Sent: ${to} should have a code from ${app} now.`, "ok");
  else io.say(`  Not sent: ${gist(r.reason, secrets)}`, "bad");
}

/**
 * The issuer an answer stands for: a URL as it is (its last slash dropped), or a name of your own with `/auth` after
 * it, the same path on every host (an Edge Function's proxy, a VPS), so moving keeps it. Undefined when it's neither.
 */
export function issuerOf(answer: string): string | undefined {
  const v = answer.trim();
  if (v.includes("://")) return issuerOk(v) ? v.replace(/\/+$/, "") : undefined;
  const name = v.replace(/\/+$/, "").toLowerCase();
  if (/^localhost(:\d+)?$/.test(name)) return `http://${name}/auth`;
  return /^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$/.test(name) ? `https://${name}/auth` : undefined;
}

/** The host when it is a name of your own: not Supabase's, a workers.dev one, localhost or an IP. */
function ownName(host: string): string | undefined {
  return /(^|\.)(supabase\.co|workers\.dev|localhost)$/.test(host) || /^[\d.]+$|:/.test(host) ? undefined : host;
}

/** Words in columns, as many to a line as `n`, each column as wide as its longest. */
export function columns(words: readonly string[], n: number): string[] {
  const rows: string[][] = [];
  for (let i = 0; i < words.length; i += n) rows.push(words.slice(i, i + n));
  const widths = Array.from({ length: n }, (_, c) => Math.max(0, ...rows.map((r) => r[c]?.length ?? 0)));
  return rows.map((r) => r.map((w, c) => (c === r.length - 1 ? w : w.padEnd(widths[c]! + 2))).join(""));
}

/** A spinner where the terminal has one, a line where it doesn't. */
function spinner(io: InitIO, text: string): Spinner {
  if (io.spin) return io.spin(text);
  io.say(`  ${text}…`, "dim");
  return { update: () => {}, done: (line, tone) => io.say(`  ${line}`, tone) };
}

/**
 * DNS records the setup needs: shown to copy, aligned; with checks on, asked about over DNS-over-HTTPS, offered to be
 * made at Cloudflare when the domain is there (with a token the person gives, never shown, kept only where they
 * say), and waited for with a spinner, saying what is still missing.
 */
async function dnsRecords(
  io: InitIO,
  what: string,
  rs: DnsRecord[],
  o: { zoneName: string; check: boolean; f: typeof fetch; env: Record<string, string> },
) {
  if (!rs.length) return;
  io.say("");
  io.say(`DNS records for ${what}, to copy:`);
  recordLines(rs).forEach((line, i) => io.say(`  ${line}`, i === 0 || i % 2 === 0 ? "dim" : undefined));
  if (!o.check) return;
  let left = await missing(rs, o.f);
  if (!left.length) {
    io.say(`  ✓ ${rs.length === 1 ? "It answers" : `All ${rs.length} answer`} already.`, "ok");
    return;
  }
  if (await onCloudflare(o.zoneName, o.f)) {
    io.say(`  ${o.zoneName}'s DNS is at Cloudflare: they can be made from here, with an API token (Zone, DNS, Edit).`);
    if (await yes(io, "  Make them at Cloudflare?", false)) await atCloudflare(io, left, o);
    left = await missing(left, o.f);
  }
  if (!left.length) {
    io.say("  ✓ They all answer.", "ok");
    return;
  }
  io.say(`  Not there yet: ${left.map((r) => `${r.type} ${r.name}`).join(", ")}.`, "note");
  if (!(await yes(io, "  Wait for them to answer (up to 10 minutes)?", false))) {
    io.say("  Check again later: they're asked about once more at the end of the next npx direct-auth init.", "dim");
    return;
  }
  const spin = spinner(io, `Waiting for ${left.length}: ${left.map((r) => r.name).join(", ")}`);
  left = await waitFor(left, { f: o.f, timeoutMs: 10 * 60_000, tick: (l) => spin.update(`Waiting for ${l.length}: ${l.map((r) => `${r.type} ${r.name}`).join(", ")}`) });
  if (!left.length) spin.done("✓ They all answer.", "ok");
  else spin.done(`Still missing after 10 minutes: ${left.map((r) => `${r.type} ${r.name}`).join(", ")}. Check the values at your DNS host.`, "bad");
}

/** The records made (or fixed) at Cloudflare: the plan shown, done after a yes. The token is never printed. */
async function atCloudflare(io: InitIO, rs: DnsRecord[], o: { zoneName: string; f: typeof fetch; env: Record<string, string> }) {
  const given = process.env.CLOUDFLARE_API_TOKEN || o.env.CLOUDFLARE_API_TOKEN;
  if (given) io.say("  With the CLOUDFLARE_API_TOKEN you have.", "dim");
  else io.say("  dash.cloudflare.com › My Profile › API Tokens › Create Token › Edit zone DNS, for this zone only.", "dim");
  const token = given || (await answer({ ...io, ask: io.askSecret ?? io.ask }, "Cloudflare API token", {}));
  const cf = cloudflare(token, o.f);
  try {
    const zone = await cf.zoneOf(o.zoneName);
    if (!zone) {
      io.say(`  The token can't see ${o.zoneName}'s zone: give it Zone, DNS, Edit on that zone.`, "bad");
      return;
    }
    const plan = await planCloudflare(cf, zone.id, rs);
    const mark = { create: "+", update: "~", keep: "=" } as const;
    for (const p of plan) io.say(`    ${mark[p.action]} ${p.action.padEnd(7)}${p.record.type.padEnd(7)}${p.record.name}`, p.action === "keep" ? "dim" : undefined);
    const todo = plan.filter((p) => p.action !== "keep");
    if (todo.length && (await yes(io, `  ${todo.length === 1 ? "Do it" : `Do these ${todo.length}`}?`, true))) {
      for (const p of todo) {
        if (p.action === "create") await cf.create(zone.id, p.record);
        else await cf.update(zone.id, p.id!, p.record);
      }
      io.say(`  ✓ Done at Cloudflare.`, "ok");
    }
  } catch (error) {
    io.say(`  Cloudflare said: ${gist(error instanceof Error ? error.message : String(error), [token])}`, "bad");
    return;
  }
  if (!given) {
    const keep = await answer(io, "Keep the token in an env file, for next time (a path; empty: don't keep it)", { optional: true });
    if (keep) {
      writeEnvFile(keep, { CLOUDFLARE_API_TOKEN: token });
      io.say(`  Kept in ${keep} as CLOUDFLARE_API_TOKEN.`, "dim");
    }
  }
}

/**
 * The sign-in at an address of your own while the server is an Edge Function: a Cloudflare Worker on that address
 * passing `/auth/…` on (`auth-proxy/`), deployed with wrangler when it is there and signed in; it makes its DNS record
 * and certificate itself. The secret it shares with the server, for the callers' IPs, goes in the env file.
 */
async function supabaseProxy(
  io: InitIO,
  o: { host: string; issuer: string; fnUrl: string | undefined; env: Record<string, string>; out: Record<string, string>; cwd: string; sys: System; f: typeof fetch },
) {
  let target = o.fnUrl;
  if (!target) {
    const ref = await answer(io, "Your Supabase project's ref (the 20 letters in its URL)", { wrong: (v) => (/^[a-z0-9]{20}$/.test(v) ? undefined : "20 lowercase letters and digits") });
    target = `https://${ref}.supabase.co/functions/v1/auth`;
  }
  o.out.DIRECT_AUTH_PROXY_SECRET = o.env.DIRECT_AUTH_PROXY_SECRET ?? b64url(crypto.getRandomValues(new Uint8Array(32)));
  const dir = join(o.cwd, "auth-proxy");
  for (const [name, text] of Object.entries(proxyFiles({ domain: o.host, target }))) {
    mkdirSync(dirname(join(dir, name)), { recursive: true });
    writeFileSync(join(dir, name), text);
  }
  io.say(`  ${o.host} goes to the Edge Function through a small Cloudflare Worker: written to auth-proxy/.`);
  io.say(`    ${o.issuer}/...  >  ${target}/...`, "dim");
  if (!(await onCloudflare(o.host, o.f).catch(() => false))) {
    io.say(`  A Worker answers on a name whose DNS is at Cloudflare: move ${o.host.split(".").slice(-2).join(".")}'s DNS there (free), or run the server on a VPS.`, "note");
  }
  const loggedIn = (await o.sys.run("npx", ["--no-install", "wrangler", "whoami"], dir)).code === 0;
  if (!loggedIn) {
    io.say("  Deploy it with wrangler (npx wrangler login first), from auth-proxy/:", "note");
    io.say("    npx wrangler deploy", "code");
    io.say("    npx wrangler secret put DIRECT_AUTH_PROXY_SECRET   (the value in your env file)", "code");
    return;
  }
  if (!(await yes(io, "  wrangler is signed in. Deploy the proxy now?", true))) return;
  const spin = spinner(io, "Deploying auth-proxy");
  const deployed = await o.sys.run("npx", ["wrangler", "deploy"], dir);
  if (deployed.code !== 0) {
    spin.done(`It failed: ${gist(deployed.output, [o.out.DIRECT_AUTH_PROXY_SECRET])}`, "bad");
    return;
  }
  const file = join(dir, ".secret.json");
  writeFileSync(file, JSON.stringify({ DIRECT_AUTH_PROXY_SECRET: o.out.DIRECT_AUTH_PROXY_SECRET }), { mode: 0o600 });
  try {
    const secret = await o.sys.run("npx", ["wrangler", "secret", "bulk", ".secret.json"], dir);
    if (secret.code === 0) spin.done(`✓ The proxy is up at ${o.host}, with its secret.`, "ok");
    else spin.done(`Deployed, but its secret wasn't set: ${gist(secret.output, [o.out.DIRECT_AUTH_PROXY_SECRET])}`, "bad");
  } finally {
    rmSync(file, { force: true });
  }
}

/** The values to keep out of anything printed: the keys, tokens, secrets and passwords. */
const secretsOf = (env: Env) =>
  Object.entries(env)
    .filter(([k, v]) => /KEY|TOKEN|SECRET|PASS|SID/.test(k) && typeof v === "string" && v.length >= 6)
    .map(([, v]) => v!);

/** One of a few, by number; Enter takes what the file has, or the first. */
async function pickOne<T extends { id: string; label: string }>(io: InitIO, title: string, options: readonly T[], current?: string): Promise<T> {
  const fallback = Math.max(0, options.findIndex((x) => x.id === current)) + 1;
  io.say(`  ${title}`);
  options.forEach((x, i) => io.say(`    ${i + 1}  ${x.label}`));
  for (;;) {
    const a = (await io.ask(`  Number [${fallback}]: `)).trim();
    const n = a === "" ? fallback : Number(a);
    if (Number.isInteger(n) && n >= 1 && n <= options.length) return options[n - 1]!;
  }
}

/** A sender's setting, asked and put in `out`: a secret the file has is kept with Enter, and never shown. */
async function ask(base: InitIO, field: Field, env: Record<string, string>, out: Record<string, string>) {
  const io = field.secret && base.askSecret ? { ...base, ask: base.askSecret } : base;
  const had = out[field.name] ?? env[field.name];
  if (field.secret && had) {
    const v = await answer(io, field.question, { optional: true, hint: "Enter keeps the one you have", wrong: field.wrong });
    out[field.name] = v || had;
    return;
  }
  const v = await answer(io, field.question, { fallback: had ?? field.fallback, optional: field.optional, wrong: field.wrong });
  if (v || had) out[field.name] = v;
}

/** Where the server runs, as this folder suggests: a Supabase project, a Worker. */
export function hostHere(cwd: string): Host | undefined {
  if (existsSync(join(cwd, "supabase", "config.toml"))) return "supabase";
  if (WRANGLER.some((f) => existsSync(join(cwd, f)))) return "workers";
  return undefined;
}

const WRANGLER = ["wrangler.toml", "wrangler.jsonc", "wrangler.json"];

/** The wizard's screen, or a numbered question; Enter takes what the folder suggests, or Later. */
async function whereRuns(io: InitIO, here: Host | undefined): Promise<Host> {
  if (io.host) return io.host(here);
  io.say("");
  const h = await pickOne(io, "Where does your server run?", HOSTS, here ?? "later");
  return h.id;
}

/**
 * The env file taken to where the server runs: said how for a server of one's own; for Supabase and Workers, the
 * command shown, and run when its CLI and project are there and the person says yes. What the command prints is
 * never shown whole (it could echo a value): only whether it worked, and a line of why not, with the values blanked.
 */
export async function deliver(io: InitIO, host: Host, o: { envFile: string; cwd: string; system: System }) {
  const file = o.envFile;
  if (host === "server") {
    io.say(
      [
        "Your own server reads " + file + "; nothing to upload.",
        `  Copy ${file} next to the server and start it with node --env-file=${file} server.js`,
        `  (deno run --env-file=${file} …, bun --env-file=${file} …). Keep it out of git.`,
      ].join("\n"),
    );
    return;
  }
  if (host === "later") {
    io.say(
      [
        "Then, where the server runs:",
        `  Node, Deno or Bun on your own machine   it reads ${file} (node --env-file=${file}, deno --env-file=${file})`,
        `  Supabase                                supabase secrets set --env-file ${file}`,
        `  Cloudflare Workers                      npx wrangler secret bulk ${file}`,
      ].join("\n"),
    );
    return;
  }
  const [command, ...args] = host === "supabase" ? ["supabase", "secrets", "set", "--env-file", file] : ["npx", "wrangler", "secret", "bulk", file];
  const line = [command, ...args].join(" ");
  const name = host === "supabase" ? "Supabase" : "Cloudflare";
  let missing: string | undefined;
  if (host === "supabase") {
    if (!o.system.has("supabase")) missing = "the Supabase CLI isn't installed (supabase.com/docs/guides/cli)";
    else if (!existsSync(join(o.cwd, "supabase", "config.toml")) && (await o.system.run("supabase", ["projects", "list"], o.cwd)).code !== 0) {
      missing = "this folder isn't a Supabase project (supabase init, supabase link) and the CLI isn't signed in";
    }
  } else if (!WRANGLER.some((f) => existsSync(join(o.cwd, f)))) missing = "there is no wrangler.toml here: run it in the Worker's folder";
  io.say(`${name}: ${line}`);
  if (missing) {
    io.say(`  Not run: ${missing}. Run it once it is.`, "note");
    return;
  }
  io.say(`  It sends every line of ${file} as a secret (the values aren't shown).`);
  if (!(await yes(io, "  Run it now?", true))) {
    io.say("  Not run: it's above, for when you want it.");
    return;
  }
  const r = await o.system.run(command!, args, o.cwd);
  if (r.code === 0) io.say(`  Done: ${name} has the secrets.`, "ok");
  else io.say(`  It failed${r.code === null ? "" : ` (exit ${r.code})`}: ${gist(r.output, Object.values(readEnvFile(file)))}`, "bad");
}

/**
 * One line of what a command (or a provider) said, for a failure: the one that says error, or the last; the values
 * in the env file, and anything that looks like a key, blanked; cut short.
 */
export function gist(output: string, values: readonly string[]): string {
  const lines = plainText(output).split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  let line = lines.find((l) => /error|failed|not|invalid|unauthori[sz]ed/i.test(l)) ?? lines.at(-1) ?? "no output";
  for (const v of values) if (v.length >= 6) line = line.split(v).join("…");
  line = line.replace(/[A-Za-z0-9+/_=-]{32,}/g, "…");
  return line.length > 200 ? `${line.slice(0, 199)}…` : line;
}

const plainText = (text: string) => text.replace(/\x1b\[[0-9;?]*[A-Za-z]/g, "");

/** After settings that didn't work: try others, or leave this provider out (nothing of it is written). */
const again = (io: InitIO, name: string) => yes(io, `  Enter them again? (no leaves ${name} out)`, true);

export async function yes(io: Pick<InitIO, "ask">, question: string, fallback: boolean): Promise<boolean> {
  for (;;) {
    const a = (await io.ask(`${question} ${fallback ? "[Y/n]" : "[y/N]"} `)).trim().toLowerCase();
    if (a === "") return fallback;
    if (["y", "yes", "s", "si", "sí"].includes(a)) return true;
    if (["n", "no"].includes(a)) return false;
  }
}

/**
 * Asked until it is right; `fallback` for an empty answer, shown in brackets (`hint` instead, for what isn't to be
 * shown). Optional: empty is "". A file's path may come with quotes (a drag and drop), and ~ for the home folder.
 */
async function answer(
  io: InitIO,
  question: string,
  o: { fallback?: string; hint?: string; optional?: boolean; wrong?: (v: string) => string | undefined } = {},
): Promise<string> {
  const shown = o.hint ?? o.fallback ?? (o.optional ? "optional" : undefined);
  for (;;) {
    const raw = (await io.ask(`  ${question}${shown ? ` [${shown}]` : ""}: `))
      .trim()
      .replace(/^(['"])(.*)\1$/, "$2")
      .replace(/^~(?=\/|$)/, homedir());
    const v = raw || o.fallback || "";
    if (!v && o.optional) return "";
    const why = v ? o.wrong?.(v) : "required";
    if (!why) return v;
    io.say(`  ${why}.`, "bad");
  }
}

/** KEY=value lines, enough to tell what is set and keep what is. */
export function readEnvFile(path: string): Record<string, string> {
  if (!existsSync(path)) return {};
  const env: Record<string, string> = {};
  for (const m of readFileSync(path, "utf8").matchAll(/^[ \t]*(?:export[ \t]+)?([\w.-]+)[ \t]*=[ \t]*(?:"([^"\n]*)"[ \t]*$|'([^'\n]*)'|([^\n#]*))/gm)) {
    const value = (m[2] ?? m[3] ?? m[4] ?? "").trim();
    if (value) env[m[1]!] = value;
  }
  return env;
}

/** Replaces the lines of the names given and appends the rest; every other line stays as it was. */
export function writeEnvFile(path: string, vars: Record<string, string>) {
  const lines = existsSync(path) ? readFileSync(path, "utf8").replace(/\n$/, "").split("\n") : [];
  const left = new Map(Object.entries(vars));
  const kept = lines.map((line) => {
    const name = /^[ \t]*(?:export[ \t]+)?([\w.-]+)[ \t]*=/.exec(line)?.[1];
    if (!name || !left.has(name)) return line;
    const value = left.get(name)!;
    left.delete(name);
    return `${name}=${value}`;
  });
  for (const [name, value] of left) kept.push(`${name}=${value}`);
  writeFileSync(path, `${kept.join("\n")}\n`, { mode: 0o600 });
  // `mode` only applies to a new file: one that was there, readable by others, holds keys now.
  chmodSync(path, 0o600);
}

/** Whether git leaves the file out; outside a repository there is nothing to leave it out of. */
function gitignored(path: string): boolean {
  const r = spawnSync("git", ["check-ignore", "-q", path], { stdio: "ignore" });
  if (r.error) return true;
  // 0: ignored. 1: not ignored. 128: not a repository.
  return r.status !== 1;
}
