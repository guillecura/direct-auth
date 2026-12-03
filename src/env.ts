/**
 * The server's options from environment variables, the names `npx direct-auth init` writes. Everything but the
 * database comes from here, so a deployment is the env file and one line:
 *
 *   const server = await createAuthServer({ sql, ...authFromEnv(process.env) });
 *
 *   DIRECT_AUTH_ISSUER         the server's public URL with its base path (https://api.example.com/auth)
 *   DIRECT_AUTH_SIGNING_KEYS   the signing keys (a JSON array of private JWKs, or base64 of it)
 *   DIRECT_AUTH_APP_NAME       the name the codes' messages say
 *   DIRECT_AUTH_ORIGINS        browser origins allowed (comma separated)
 *   DIRECT_AUTH_BASE_PATH      where the routes answer, when not the issuer's path (on Supabase, /functions/v1 is left out)
 *   DIRECT_AUTH_TABLE_PREFIX   the tables' prefix (auth_), as `direct-auth migrate --prefix` made them
 *   DIRECT_AUTH_PROXY_SECRET   the secret of the proxy in front (the Worker on your own address), when there is one
 *   APPLE_CLIENT_IDS           bundle IDs and Services IDs (comma separated)
 *   APPLE_TEAM_ID APPLE_KEY_ID APPLE_PRIVATE_KEY   the Sign in with Apple key, for revoking at deletion
 *   GOOGLE_CLIENT_IDS          OAuth client IDs (comma separated)
 *   GITHUB_CLIENT_ID GITHUB_CLIENT_SECRET   a GitHub OAuth app, for POST /github
 *   PASSKEY_RP_ID PASSKEY_RP_NAME PASSKEY_ORIGINS
 *   MAIL_SENDER                resend | postmark | mailgun | sendgrid | ses | smtp | dev, with MAIL_FROM and its keys
 *   SMS_SENDER                 twilio | vonage | sns | sms-gateway | dev, with SMS_COUNTRIES and its keys
 *   GUESTS                     1 to allow guests; GUEST_DAYS deletes those unused that long
 *   PASSWORDS                  1 to allow email and password (needs MAIL_SENDER); PASSWORD_ITERATIONS, PASSWORD_MIN_LENGTH
 */

import type { AuthServerOptions } from "./server.ts";
import { mailgun, postmark, resend, sendgrid, ses } from "./senders/mail.ts";
import { smsGateway, sns, twilio, vonage } from "./senders/sms.ts";
import { smtp } from "./senders/smtp.ts";
import { devSender } from "./senders/dev.ts";
import type { Sender } from "./senders/types.ts";

export type Env = Record<string, string | undefined>;

export class EnvError extends Error {
  override name = "EnvError";
}

const list = (v: string | undefined) => (v ?? "").split(",").map((s) => s.trim()).filter(Boolean);

function need(env: Env, ...names: string[]): string[] {
  const missing = names.filter((n) => !env[n]?.trim());
  if (missing.length) throw new EnvError(`missing ${missing.join(", ")}`);
  return names.map((n) => env[n]!.trim());
}

/** The mail sender `MAIL_SENDER` names, or undefined when none is set. */
export function mailFromEnv(env: Env, http: { fetch?: typeof fetch } = {}): Sender | undefined {
  const kind = env.MAIL_SENDER?.trim().toLowerCase();
  if (!kind) return undefined;
  if (kind === "dev") return devSender(env);
  const [from] = need(env, "MAIL_FROM");
  switch (kind) {
    case "resend":
      return resend({ ...http, from: from!, apiKey: need(env, "RESEND_API_KEY")[0]! });
    case "postmark":
      return postmark({ ...http, from: from!, serverToken: need(env, "POSTMARK_SERVER_TOKEN")[0]! });
    case "mailgun": {
      const [apiKey, domain] = need(env, "MAILGUN_API_KEY", "MAILGUN_DOMAIN");
      return mailgun({ ...http, from: from!, apiKey: apiKey!, domain: domain!, region: env.MAILGUN_REGION === "eu" ? "eu" : "us" });
    }
    case "sendgrid":
      return sendgrid({ ...http, from: from!, apiKey: need(env, "SENDGRID_API_KEY")[0]! });
    case "ses": {
      const [region, accessKeyId, secretAccessKey] = need(env, "AWS_REGION", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY");
      return ses({ ...http, from: from!, region: region!, accessKeyId: accessKeyId!, secretAccessKey: secretAccessKey!, sessionToken: env.AWS_SESSION_TOKEN });
    }
    case "smtp": {
      const [host] = need(env, "SMTP_HOST");
      return smtp({ from: from!, host: host!, port: env.SMTP_PORT ? Number(env.SMTP_PORT) : undefined, user: env.SMTP_USER, pass: env.SMTP_PASS });
    }
    default:
      throw new EnvError(`MAIL_SENDER: ${kind} is not one of resend, postmark, mailgun, sendgrid, ses, smtp, dev`);
  }
}

/** The SMS sender `SMS_SENDER` names, or undefined when none is set. */
export function smsFromEnv(env: Env, http: { fetch?: typeof fetch } = {}): Sender | undefined {
  const kind = env.SMS_SENDER?.trim().toLowerCase();
  if (!kind) return undefined;
  switch (kind) {
    case "dev":
      return devSender(env);
    case "twilio": {
      const [accountSid, authToken] = need(env, "TWILIO_ACCOUNT_SID", "TWILIO_AUTH_TOKEN");
      if (!env.TWILIO_FROM && !env.TWILIO_MESSAGING_SERVICE_SID) throw new EnvError("missing TWILIO_FROM or TWILIO_MESSAGING_SERVICE_SID");
      return twilio({ ...http, accountSid: accountSid!, authToken: authToken!, from: env.TWILIO_FROM, messagingServiceSid: env.TWILIO_MESSAGING_SERVICE_SID });
    }
    case "vonage": {
      const [apiKey, apiSecret, from] = need(env, "VONAGE_API_KEY", "VONAGE_API_SECRET", "VONAGE_FROM");
      return vonage({ ...http, apiKey: apiKey!, apiSecret: apiSecret!, from: from! });
    }
    case "sns": {
      const [region, accessKeyId, secretAccessKey] = need(env, "AWS_REGION", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY");
      return sns({ ...http, region: region!, accessKeyId: accessKeyId!, secretAccessKey: secretAccessKey!, sessionToken: env.AWS_SESSION_TOKEN, senderId: env.SNS_SENDER_ID });
    }
    case "sms-gateway": {
      const [url, username, password] = need(env, "SMS_GATEWAY_URL", "SMS_GATEWAY_USERNAME", "SMS_GATEWAY_PASSWORD");
      return smsGateway({ ...http, url: url!, username: username!, password: password! });
    }
    default:
      throw new EnvError(`SMS_SENDER: ${kind} is not one of twilio, vonage, sns, sms-gateway, dev`);
  }
}

function positive(env: Env, name: string): number {
  const n = Number(env[name]);
  if (!Number.isInteger(n) || n < 1) throw new EnvError(`${name} is not a whole number above 0`);
  return n;
}

/**
 * Where the routes answer, from the issuer's path: an Edge Function's requests come without Supabase's
 * `/functions/v1` (the function sees `/auth/…`), so it is left out; DIRECT_AUTH_BASE_PATH says it outright.
 */
function basePathOf(url: URL, given: string | undefined): string {
  if (given?.trim()) return given.trim();
  const path = url.pathname.replace(/\/+$/, "") || "/";
  return url.hostname.endsWith(".supabase.co") ? path.replace(/^\/functions\/v1(?=\/)/, "") : path;
}

/** Everything `createAuthServer` takes but the database. Throws `EnvError` naming what is missing, never a value. */
export function authFromEnv(env: Env): Omit<AuthServerOptions, "sql"> {
  const [issuer, keys] = need(env, "DIRECT_AUTH_ISSUER", "DIRECT_AUTH_SIGNING_KEYS");
  const url = new URL(issuer!);
  const o: Omit<AuthServerOptions, "sql"> = {
    issuer: issuer!,
    keys,
    app: env.DIRECT_AUTH_APP_NAME?.trim() || url.hostname,
    basePath: basePathOf(url, env.DIRECT_AUTH_BASE_PATH),
    origins: list(env.DIRECT_AUTH_ORIGINS),
    proxySecret: env.DIRECT_AUTH_PROXY_SECRET?.trim() || undefined,
  };
  const prefix = env.DIRECT_AUTH_TABLE_PREFIX?.trim();
  if (prefix) {
    if (!/^[a-z_][a-z0-9_]*$/.test(prefix)) throw new EnvError("DIRECT_AUTH_TABLE_PREFIX is a plain lowercase name, like auth_");
    o.tablePrefix = prefix;
  }
  const appleIds = list(env.APPLE_CLIENT_IDS);
  if (appleIds.length) {
    o.apple = { clientIds: appleIds };
    if (env.APPLE_PRIVATE_KEY?.trim()) {
      const [teamId, keyId, privateKey] = need(env, "APPLE_TEAM_ID", "APPLE_KEY_ID", "APPLE_PRIVATE_KEY");
      o.apple.revoke = { teamId: teamId!, keyId: keyId!, privateKey: privateKey!, previousPrivateKeys: env.APPLE_PREVIOUS_PRIVATE_KEY ? [env.APPLE_PREVIOUS_PRIVATE_KEY] : undefined };
    }
  }
  const googleIds = list(env.GOOGLE_CLIENT_IDS);
  if (googleIds.length) o.google = { clientIds: googleIds, domains: list(env.GOOGLE_DOMAINS) };
  if (env.GITHUB_CLIENT_ID?.trim() || env.GITHUB_CLIENT_SECRET?.trim()) {
    const [clientId, clientSecret] = need(env, "GITHUB_CLIENT_ID", "GITHUB_CLIENT_SECRET");
    o.github = { clientId: clientId!.trim(), clientSecret: clientSecret!.trim() };
  }
  if (env.PASSKEY_RP_ID?.trim()) {
    o.passkeys = { rpId: env.PASSKEY_RP_ID.trim(), rpName: env.PASSKEY_RP_NAME?.trim() || o.app, origins: list(env.PASSKEY_ORIGINS) };
  }
  const mail = mailFromEnv(env);
  if (mail) o.email = { send: mail };
  const on = (v: string | undefined) => /^(1|true|yes|on)$/i.test(v?.trim() ?? "");
  if (on(env.GUESTS) || env.GUEST_DAYS?.trim()) o.guests = { days: env.GUEST_DAYS ? positive(env, "GUEST_DAYS") : undefined };
  if (on(env.PASSWORDS)) {
    if (!o.email) throw new EnvError("PASSWORDS needs MAIL_SENDER: sign-up and reset prove the address with a code");
    o.passwords = {
      iterations: env.PASSWORD_ITERATIONS ? positive(env, "PASSWORD_ITERATIONS") : undefined,
      minLength: env.PASSWORD_MIN_LENGTH ? positive(env, "PASSWORD_MIN_LENGTH") : undefined,
    };
  }
  const sms = smsFromEnv(env);
  if (sms) o.sms = { send: sms, countries: list(env.SMS_COUNTRIES), domain: env.SMS_DOMAIN?.trim() || undefined };
  return o;
}
