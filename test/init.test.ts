import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { addSigningKey, init, oneLinePem, readEnvFile, writeEnvFile, type InitIO } from "../src/init.ts";
import { authFromEnv } from "../src/env.ts";
import { appleRevoker } from "../src/providers/apple-revoke.ts";
import { loadSigningKeys } from "../src/keys.ts";
import { doh, p8 } from "./wizard.ts";

function temp(t: { after(fn: () => void): void }) {
  const dir = mkdtempSync(join(tmpdir(), "direct-auth-init-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

/** An io that answers from a list (and fails when it runs out), keeping what it said and asked. */
function io(answers: string[]) {
  const said: string[] = [];
  const asked: string[] = [];
  const it: InitIO = {
    ask: async (q) => {
      asked.push(q);
      const a = answers.shift();
      if (a === undefined) throw new Error(`no answer for: ${q}`);
      return a;
    },
    say: (line) => said.push(line),
  };
  return { it, said, asked, left: answers };
}

test("the env file: lines replaced in place, new ones appended, comments and the rest kept", (t) => {
  const file = join(temp(t), ".env");
  writeFileSync(file, "# the database\nDATABASE_URL=postgres://x\nexport MAIL_FROM='Old <a@b.co>'\nEMPTY=\n");
  assert.deepEqual(readEnvFile(file), { DATABASE_URL: "postgres://x", MAIL_FROM: "Old <a@b.co>" });
  writeEnvFile(file, { MAIL_FROM: "Acme <hello@acme.dev>", DIRECT_AUTH_SIGNING_KEYS: '[{"kid":"a"}]' });
  assert.equal(readFileSync(file, "utf8"), '# the database\nDATABASE_URL=postgres://x\nMAIL_FROM=Acme <hello@acme.dev>\nEMPTY=\nDIRECT_AUTH_SIGNING_KEYS=[{"kid":"a"}]\n');
  assert.deepEqual(readEnvFile(file).DIRECT_AUTH_SIGNING_KEYS, '[{"kid":"a"}]', "a JSON value reads back whole, quotes and all");
  if (process.platform !== "win32") assert.equal(statSync(file).mode & 0o777, 0o600, "a file that was there, readable by others, is made private");
  // Node reads it the same way.
  assert.equal(process.loadEnvFile ? (process.loadEnvFile(file), process.env.DIRECT_AUTH_SIGNING_KEYS) : '[{"kid":"a"}]', '[{"kid":"a"}]');
  delete process.env.DIRECT_AUTH_SIGNING_KEYS;
  delete process.env.DATABASE_URL;
  delete process.env.MAIL_FROM;
  delete process.env.EMPTY;
});

test("keys --add: a new key at the front, the old ones after it, the other lines kept", async (t) => {
  const file = join(temp(t), ".env");
  const first = await addSigningKey(file);
  assert.equal(first.count, 1, "no file: a list of one");
  writeFileSync(file, `PORT=8080\n${readFileSync(file, "utf8")}`);
  const before = JSON.parse(readEnvFile(file).DIRECT_AUTH_SIGNING_KEYS!) as { kid: string }[];
  const second = await addSigningKey(file);
  assert.equal(second.count, 2);
  const text = readFileSync(file, "utf8");
  assert.ok(text.startsWith("PORT=8080\nDIRECT_AUTH_SIGNING_KEYS=["));
  const after = JSON.parse(readEnvFile(file).DIRECT_AUTH_SIGNING_KEYS!) as { kid: string }[];
  assert.equal(after.length, 2);
  assert.equal(after[1]!.kid, before[0]!.kid, "the old key moves to second");
  const loaded = await loadSigningKeys(readEnvFile(file).DIRECT_AUTH_SIGNING_KEYS!);
  assert.equal(loaded.signer.kid, after[0]!.kid, "the new one signs");
  assert.equal(loaded.public.length, 2, "both verify");

  // base64 of the list is read too, and written back as JSON.
  writeFileSync(file, `DIRECT_AUTH_SIGNING_KEYS=${Buffer.from(JSON.stringify(after)).toString("base64")}\n`);
  assert.equal((await addSigningKey(file)).count, 3);
  writeFileSync(file, "DIRECT_AUTH_SIGNING_KEYS=nonsense\n");
  await assert.rejects(addSigningKey(file), /is not a JSON array of keys/);
  assert.equal(readFileSync(file, "utf8"), "DIRECT_AUTH_SIGNING_KEYS=nonsense\n", "left as it was");
});

test("the .p8 goes in on one line, and Apple's client secret signs with it", async () => {
  const pem = await p8();
  const line = oneLinePem(pem);
  assert.match(line, /^-----BEGIN PRIVATE KEY-----[A-Za-z0-9+/=]+-----END PRIVATE KEY-----$/);
  let body = "";
  const f = (async (_url: string, init: RequestInit) => {
    body = String(init.body);
    return Response.json({ error: "invalid_grant" }, { status: 400 });
  }) as unknown as typeof fetch;
  assert.deepEqual(await appleRevoker({ teamId: "TEAM123456", keyId: "ABC123DEFG", privateKey: line, fetch: f }).check("com.acme.app"), { ok: true });
  assert.match(body, /client_secret=ey/);
});

/** Apple, Resend and the DNS, as fetch sees them. */
function services(o: { apple: (clientId: string) => { status: number; error?: string } }) {
  const dns = doh({
    "acme.dev TXT": ['"v=spf1 include:amazonses.com ~all"'],
    "_dmarc.acme.dev TXT": ['"v=DMARC1; p=none"'],
    "resend._domainkey.acme.dev TXT": ['"p=MIGf"'],
  });
  const mail: { to: string; text: string; auth: string }[] = [];
  const f = (async (input: string | URL, init?: RequestInit) => {
    const url = new URL(String(input));
    if (url.host === "appleid.apple.com") {
      const r = o.apple(new URLSearchParams(String(init!.body)).get("client_id")!);
      return Response.json(r.error ? { error: r.error } : {}, { status: r.status });
    }
    if (url.host === "api.resend.com" && url.pathname === "/domains") return Response.json({ data: [{ id: "d1", name: "acme.dev" }] });
    if (url.host === "api.resend.com" && url.pathname === "/domains/d1") {
      return Response.json({
        records: [
          { record: "SPF", name: "@", type: "TXT", value: "v=spf1 include:amazonses.com ~all" },
          { record: "DKIM", name: "resend._domainkey", type: "TXT", value: "p=MIGf" },
        ],
      });
    }
    if (url.host === "api.resend.com") {
      const m = JSON.parse(String(init!.body)) as { to: string | string[]; text: string };
      mail.push({ to: String(m.to), text: m.text, auth: new Headers(init!.headers).get("authorization")! });
      return Response.json({ id: "1" });
    }
    return dns.fetch(input, init);
  }) as typeof fetch;
  return { fetch: f, mail };
}

test("init: the issuer, Apple checked with Apple, email with a test code and the DNS, written for authFromEnv", async (t) => {
  const dir = temp(t);
  const envFile = join(dir, ".env");
  writeFileSync(join(dir, "AuthKey_ABC123DEFG.p8"), await p8());
  writeFileSync(envFile, "DATABASE_URL=postgres://x\n");
  let refuse = true;
  const s = services({ apple: (id) => (refuse && id === "com.acme.web" ? { status: 400, error: "invalid_client" } : { status: 400, error: "invalid_grant" }) });
  const answers = [
    "1",                                                               // my own server
    "https://api.acme.dev/auth/", "", "",                              // the issuer (its slash dropped), the name guessed: Acme, no IP yet
    "y", "com.acme.app, com.acme.web", join(dir, "AuthKey_ABC123DEFG.p8"), "", "team", "TEAM123456", // Apple: refused for the web ID
    "y", "com.acme.app", "", "", "",                                   // again: the IDs, Enter keeps the key, the Key ID, the Team ID
    "n",                                                               // Google
    "n",                                                               // GitHub
    "y", "", "Acme <hello@acme.dev>", "nope", "re_test_secret_value", "ana@example.com", // email: Resend, a test code
    "y", "10",                                                         // passwords, 10 characters or more
    "n", "n",                                                          // SMS, passkeys
    "y", "",                                                           // guests, deleted after 30 days
    "y",                                                               // the skill for coding agents
  ];
  const a = io(answers);
  // The senders mailFromEnv makes take the global fetch: this test's, for as long as it runs.
  const realFetch = globalThis.fetch;
  globalThis.fetch = s.fetch;
  t.after(() => {
    globalThis.fetch = realFetch;
  });
  const pending = init(a.it, { envFile, check: true, cwd: dir, fetch: s.fetch });
  // The second Apple check: no longer refused.
  const real = a.it.ask;
  a.it.ask = async (q) => {
    if (/Enter them again/.test(q)) refuse = false;
    return real(q);
  };
  assert.equal(await pending, 0);
  assert.deepEqual(a.left, []);
  const said = a.said.join("\n");
  assert.match(said, /Apple took the key for com\.acme\.app\./);
  assert.match(said, /Apple refused it for com\.acme\.web: invalid_client\. Check the Key ID/);
  assert.match(said, /10 letters and digits/);
  assert.match(said, /it starts with re_/);
  assert.match(said, /Sent: ana@example\.com should have a code from Acme now\./);
  assert.match(said, /DNS records for mail from acme\.dev, to copy:\n {2}Type {2}Name {24}Value\n {2}TXT {3}acme\.dev {20}v=spf1 include:amazonses\.com ~all/);
  assert.match(said, /✓ All 3 answer already\./);
  assert.match(said, /Once it runs: an A record for api\.acme\.dev to its IP/);
  assert.match(said, /Not yet: api\.acme\.dev has no DNS record yet\./);
  assert.match(said, /Your own server reads .*\.env; nothing to upload/);
  assert.match(said, /In each app's folder: npx direct-auth app\n {2}It adds the client, with the server at https:\/\/api\.acme\.dev\/auth\./);
  assert.ok(a.asked.some((q) => /Your app's name, as the codes' messages say it \[Acme\]/.test(q)));
  assert.match(said, /✓ The skill is in \.claude\/skills\/direct-auth\/SKILL\.md\./);
  assert.equal(readFileSync(join(dir, ".claude", "skills", "direct-auth", "SKILL.md"), "utf8"), readFileSync(new URL("../skills/direct-auth/SKILL.md", import.meta.url), "utf8"));

  assert.equal(s.mail.length, 1);
  assert.equal(s.mail[0]!.auth, "Bearer re_test_secret_value");
  const code = /\b(\d{6})\b/.exec(s.mail[0]!.text)![1]!;

  const env = readEnvFile(envFile);
  assert.ok(readFileSync(envFile, "utf8").startsWith("DATABASE_URL=postgres://x\n"));
  assert.equal(env.DIRECT_AUTH_ISSUER, "https://api.acme.dev/auth");
  assert.equal(env.DIRECT_AUTH_APP_NAME, "Acme");
  assert.equal(env.APPLE_CLIENT_IDS, "com.acme.app");
  assert.equal(env.APPLE_KEY_ID, "ABC123DEFG");
  assert.equal(env.MAIL_SENDER, "resend");
  assert.equal(env.PASSWORDS, "1");
  assert.equal(env.PASSWORD_MIN_LENGTH, "10");
  assert.equal(env.GUESTS, "1");
  assert.equal(env.GUEST_DAYS, "30");
  for (const secret of [env.APPLE_PRIVATE_KEY!, env.RESEND_API_KEY!, env.DIRECT_AUTH_SIGNING_KEYS!, code]) {
    assert.ok(!said.includes(secret) && !a.asked.join("\n").includes(secret), "nothing secret said or asked");
  }
  const o = authFromEnv(env);
  assert.equal(o.issuer, "https://api.acme.dev/auth");
  assert.equal(o.basePath, "/auth");
  assert.ok(o.apple?.revoke && o.email);
  assert.deepEqual(o.passwords, { iterations: undefined, minLength: 10 });
  assert.deepEqual(o.guests, { days: 30 });
  await loadSigningKeys(env.DIRECT_AUTH_SIGNING_KEYS!);
});

test("init again: Enter keeps everything, nothing is written, the signing key stays", async (t) => {
  const dir = temp(t);
  const envFile = join(dir, ".env");
  const first = io(["4", "https://api.acme.dev/auth", "", "n", "n", "n", "n", "n", "n", "y", "", "", "https://acme.dev, android:apk-key-hash:" + "A".repeat(43), "n", "n"]);
  await init(first.it, { envFile, check: false, cwd: dir });
  const text = readFileSync(envFile, "utf8");
  assert.equal(readEnvFile(envFile).PASSKEY_ORIGINS, `https://acme.dev,android:apk-key-hash:${"A".repeat(43)}`);
  assert.equal(readEnvFile(envFile).PASSKEY_RP_ID, "acme.dev", "the site's domain, guessed from the server's");
  assert.match(first.said.join("\n"), /supabase secrets set --env-file/, "Later prints the ways");

  const again = io(["", "", "", "", "", "", "", "", "", "", "", "n"]);
  await init(again.it, { envFile, check: false, cwd: dir });
  assert.match(again.said.join("\n"), /Nothing to change\./);
  assert.ok(again.asked.some((q) => /Passkeys: configured\. Change it\? \[y\/N\]/.test(q)));
  assert.equal(readFileSync(envFile, "utf8"), text);
});

test("init with the providers chosen beforehand: only theirs asked, sections opened; SMS needs its countries", async (t) => {
  const dir = temp(t);
  const envFile = join(dir, ".env");
  const sections: string[] = [];
  const a = io([
    "3", "https://abcdefghijklmnopqrst.supabase.co/functions/v1/auth", "Acme",
    "1", "+598, 54", "+598,+54", "AC" + "0".repeat(32), "twilio-token-value", "MG" + "1".repeat(32), "+44 20 7946 0000", "", "n",
  ]);
  a.it.section = (step, n, of) => sections.push(`${step} ${n}/${of}`);
  a.it.summary = (set, left) => sections.push(`done ${set.join(",")} | ${left.join(",")}`);
  await init(a.it, { envFile, check: false, cwd: dir, providers: ["sms"] });
  assert.deepEqual(sections, ["server 0/1", "sms 1/1", "done sms | "]);
  const said = a.said.join("\n");
  assert.match(said, /SMS pumping/);
  assert.match(said, /\+ and the country's calling code/);
  assert.match(said, /not in \+598, \+54/);
  const env = readEnvFile(envFile);
  assert.equal(env.SMS_SENDER, "twilio");
  assert.equal(env.SMS_COUNTRIES, "+598,+54");
  assert.equal(env.TWILIO_MESSAGING_SERVICE_SID, "MG" + "1".repeat(32), "an MG… sender goes under its own name");
  assert.equal(env.TWILIO_FROM, undefined);
  assert.match(said, /Cloudflare: npx wrangler secret bulk/);
  assert.match(said, /Not run: there is no wrangler\.toml here/);
  assert.ok(!said.includes("twilio-token-value"));
});

test("init on Supabase: the issuer for Third-Party Auth and the line for supabase-sql", async (t) => {
  const dir = temp(t);
  const envFile = join(dir, ".env");
  const a = io(["2", "https://abcdefghijklmnopqrst.supabase.co/functions/v1/auth", "Acme", "n", "n", "n", "y", "7", "n", "n", "n", "n", "n"]);
  await init(a.it, { envFile, check: false, cwd: dir, system: { has: () => false, run: async () => ({ code: 1, output: "" }) } });
  const said = a.said.join("\n");
  assert.match(said, /Codes go to the server's log/);
  assert.equal(readEnvFile(envFile).DIRECT_AUTH_DEV, "1");
  assert.match(said, /Not run: the Supabase CLI isn't installed/);
  assert.match(said, /npx direct-auth supabase-trust --project abcdefghijklmnopqrst --issuer https:\/\/abcdefghijklmnopqrst\.supabase\.co\/functions\/v1\/auth/);
  assert.match(said, /npx direct-auth migrate/);
});

test("init on Supabase with a name of your own: the proxy Worker written and deployed, its secret shared, the issuer asked for", async (t) => {
  const dir = temp(t);
  const envFile = join(dir, ".env");
  const runs: string[] = [];
  const sys = {
    has: () => true,
    run: async (command: string, args: readonly string[], cwd: string) => {
      runs.push(`${command} ${args.join(" ")} @${cwd.endsWith("auth-proxy") ? "auth-proxy" : "."}`);
      if (args.includes("bulk") && args.includes(".secret.json")) assert.match(readFileSync(join(cwd, ".secret.json"), "utf8"), /DIRECT_AUTH_PROXY_SECRET/);
      return { code: 0, output: "" };
    },
  };
  const dns = doh({ "acme.dev NS": ["ana.ns.cloudflare.com.", "bob.ns.cloudflare.com."], "auth.acme.dev A": ["104.21.0.1"] });
  const f = (async (input: string | URL, init?: RequestInit) => {
    const url = new URL(String(input));
    if (url.host === "auth.acme.dev") return Response.json({ issuer: "https://auth.acme.dev/auth" });
    return dns.fetch(input, init);
  }) as typeof fetch;
  const a = io(["2", "auth.acme.dev", "Acme", "abcdefghijklmnopqrst", "y", "n", "n", "n", "n", "n", "n", "n", "n", "n", "n"]);
  assert.equal(await init(a.it, { envFile, check: true, cwd: dir, system: sys, fetch: f }), 0);
  const said = a.said.join("\n");
  const env = readEnvFile(envFile);
  assert.equal(env.DIRECT_AUTH_ISSUER, "https://auth.acme.dev/auth");
  assert.match(env.DIRECT_AUTH_PROXY_SECRET!, /^[\w-]{43}$/);
  const toml = readFileSync(join(dir, "auth-proxy", "wrangler.toml"), "utf8");
  assert.match(toml, /pattern = "auth\.acme\.dev", custom_domain = true/);
  assert.match(toml, /TARGET = "https:\/\/abcdefghijklmnopqrst\.supabase\.co\/functions\/v1\/auth"/);
  assert.deepEqual(runs.slice(0, 3), ["npx --no-install wrangler whoami @auth-proxy", "npx wrangler deploy @auth-proxy", "npx wrangler secret bulk .secret.json @auth-proxy"]);
  assert.equal(existsSync(join(dir, "auth-proxy", ".secret.json")), false, "the secret's file is gone");
  assert.match(said, /✓ The proxy is up at auth\.acme\.dev, with its secret\./);
  assert.match(said, /✓ auth\.acme\.dev answers as https:\/\/auth\.acme\.dev\/auth\./);
  assert.ok(!said.includes(env.DIRECT_AUTH_PROXY_SECRET!));
  assert.equal(authFromEnv(env).basePath, "/auth");
});

test("init: GitHub says where the OAuth app is made and its callback URL, and keeps the secret out of sight", async (t) => {
  const dir = temp(t);
  const envFile = join(dir, ".env");
  const secret = "0123456789abcdef0123456789abcdef01234567";
  const a = io(["4", "https://api.acme.dev/auth", "", "short", "Ov23liAbCdEfGh123456", "not-hex", secret, "n"]);
  await init(a.it, { envFile, check: false, cwd: dir, providers: ["github"] });
  const env = readEnvFile(envFile);
  assert.equal(env.GITHUB_CLIENT_ID, "Ov23liAbCdEfGh123456");
  assert.equal(env.GITHUB_CLIENT_SECRET, secret);
  const said = a.said.join("\n");
  assert.match(said, /Developer settings › OAuth Apps/);
  assert.match(said, /Authorization callback URL/);
  assert.match(said, /40 hexadecimal characters/);
  assert.ok(!said.includes(secret));
});
