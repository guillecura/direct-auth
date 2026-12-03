import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { loadSigningKeys } from "../src/keys.ts";
import { authFromEnv } from "../src/env.ts";
import { readEnvFile } from "../src/init.ts";
import { p8 } from "./wizard.ts";

const CLI = fileURLToPath(new URL("../src/cli.ts", import.meta.url));

/** Runs the command as `npx direct-auth` would, in a folder of its own, with answers typed in, one per line, and only PATH from this machine's environment. */
function run(args: string[], o: { cwd?: string; answers?: string[] } = {}) {
  return new Promise<{ code: number | null; stdout: string; stderr: string }>((resolve) => {
    const child = spawn(process.execPath, [CLI, ...args], { cwd: o.cwd, env: { PATH: process.env.PATH ?? "" } });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (c: Buffer) => (stdout += c.toString()));
    child.stderr.on("data", (c: Buffer) => (stderr += c.toString()));
    child.on("close", (code) => resolve({ code, stdout, stderr }));
    child.stdin.end((o.answers ?? []).map((a) => `${a}\n`).join(""));
  });
}

function temp(t: { after(fn: () => void): void }) {
  const dir = mkdtempSync(join(tmpdir(), "direct-auth-cli-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test("the package says every way in, GitHub among them", () => {
  const description = (JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as { description: string }).description;
  for (const way of ["Apple", "Google", "GitHub", "email", "SMS", "passkeys"]) assert.ok(description.includes(way), way);
});

test("--help, no command, an unknown command, an unknown flag", async () => {
  const help = await run(["--help"]);
  assert.equal(help.code, 0);
  for (const c of ["init", "app", "skill", "keys", "dns", "supabase-sql", "migrate", "issuer", "supabase-trust"]) assert.match(help.stdout, new RegExp(`^direct-auth ${c}`, "m"));
  const none = await run([]);
  assert.equal(none.code, 1);
  assert.match(none.stdout, /direct-auth keys/);
  const unknown = await run(["launch"]);
  assert.equal(unknown.code, 1);
  assert.match(unknown.stderr, /Unknown command: launch/);
  const flag = await run(["keys", "--nope"]);
  assert.equal(flag.code, 1);
  assert.match(flag.stderr, /--nope/);
});

test("keys prints a new working key as one env line (--json: the array alone), the advice on stderr", async () => {
  const a = await run(["keys"]);
  assert.equal(a.code, 0, a.stderr);
  const lines = a.stdout.trim().split("\n");
  assert.equal(lines.length, 1, "stdout is the key and nothing else: `>> .env` works");
  const value = /^DIRECT_AUTH_SIGNING_KEYS=(\[.*\])$/.exec(lines[0]!)![1]!;
  const keys = await loadSigningKeys(value);
  assert.equal(keys.public.length, 1);
  assert.match(a.stderr, /--add/);
  const b = await run(["keys", "--json"]);
  const list = JSON.parse(b.stdout) as { kid: string }[];
  assert.equal(list.length, 1);
  assert.notEqual(list[0]!.kid, keys.signer.kid, "a new key every time");
});

test("keys --add rotates the env file's list: the new key first, the old one kept", async (t) => {
  const dir = temp(t);
  const file = join(dir, ".env");
  const old = (await run(["keys"])).stdout;
  writeFileSync(file, `PORT=8080\n${old}`);
  const r = await run(["keys", "--add", file]);
  assert.equal(r.code, 0, r.stderr);
  assert.equal(r.stdout, "", "nothing on stdout: no key printed");
  assert.match(r.stderr, /\(2 now\)/);
  const list = JSON.parse(readEnvFile(file).DIRECT_AUTH_SIGNING_KEYS!) as { kid: string }[];
  assert.equal(list[1]!.kid, (JSON.parse(old.slice(old.indexOf("=") + 1)) as { kid: string }[])[0]!.kid);
  assert.ok(readFileSync(file, "utf8").startsWith("PORT=8080\n"));
});

test("supabase-sql prints the SQL on stdout, with the prefix given; a wrong prefix says so", async () => {
  const r = await run(["supabase-sql", "--prefix", "da_"]);
  assert.equal(r.code, 0, r.stderr);
  assert.match(r.stdout, /^-- direct-auth: moving users from Supabase Auth/);
  assert.match(r.stdout, /public\.da_users/);
  assert.match(r.stderr, /Read it before running it/);
  const bad = await run(["supabase-sql", "--prefix", "Auth-"]);
  assert.equal(bad.code, 1);
  assert.match(bad.stderr, /--prefix is a plain lowercase name/);
});

test("dns takes a domain and a known sender", async () => {
  const none = await run(["dns"]);
  assert.equal(none.code, 1);
  assert.match(none.stderr, /dns takes a domain/);
  const sender = await run(["dns", "acme.dev", "--sender", "mailchimp"]);
  assert.equal(sender.code, 1);
  assert.match(sender.stderr, /--sender is one of resend, postmark, mailgun, sendgrid, ses, smtp, not mailchimp/);
});

test("init asks line by line without a terminal, writes the env file (keeping its lines), prints no secret", async (t) => {
  const dir = temp(t);
  writeFileSync(join(dir, "AuthKey_ABC123DEFG.p8"), await p8());
  writeFileSync(join(dir, ".env"), "DATABASE_URL=postgres://x\n");
  const r = await run(["init", "--no-check"], {
    cwd: dir,
    answers: [
      "",                                                                     // where it runs: Enter is Later
      "https://api.acme.dev/auth", "",                                        // the issuer; the name guessed: Acme
      "y", "com.acme.app", "nope.p8", "'AuthKey_ABC123DEFG.p8'", "", "TEAM123456", // Apple: the key ID from the file's name, a dragged path in quotes
      "y", "123-abc.apps.googleusercontent.com",                              // Google
      "n",                                                                    // GitHub
      "y", "", "Acme <hello@acme.dev>", "re_secret_value_123", "",            // email: Resend, no test code
      "n", "n",                                                               // passwords, SMS
      "y", "", "", "",                                                        // passkeys: acme.dev, Acme, https://acme.dev
      "n",                                                                    // guests
      "n",                                                                    // the skill for coding agents
    ],
  });
  assert.equal(r.code, 0, r.stderr);
  assert.equal(r.stdout, "", "nothing on stdout");
  assert.match(r.stderr, /no such file/);
  assert.match(r.stderr, /Where does your server run\?\n {4}1  My own server or VPS/);
  assert.match(r.stderr, /DIRECT_AUTH_SIGNING_KEYS: a new signing key/);
  const text = readFileSync(join(dir, ".env"), "utf8");
  assert.ok(text.startsWith("DATABASE_URL=postgres://x\n"));
  const env = readEnvFile(join(dir, ".env"));
  assert.equal(env.APPLE_KEY_ID, "ABC123DEFG");
  assert.equal(env.PASSKEY_RP_ID, "acme.dev");
  assert.equal(env.PASSKEY_ORIGINS, "https://acme.dev");
  for (const secret of [env.APPLE_PRIVATE_KEY!, env.RESEND_API_KEY!, env.DIRECT_AUTH_SIGNING_KEYS!]) assert.ok(!r.stderr.includes(secret));
  const o = authFromEnv(env);
  assert.ok(o.apple?.revoke && o.google && o.email && o.passkeys);

  // Too few answers: says so, writes nothing new.
  const short = await run(["init", "--no-check"], { cwd: dir, answers: ["https://api.acme.dev/auth"] });
  assert.equal(short.code, 1);
  assert.match(short.stderr, /no more answers/);
  assert.equal(readFileSync(join(dir, ".env"), "utf8"), text);
});

test("skill: copied into .claude/skills, said where; the same copy left; a different one replaced only after a yes; --dir for another agent", async (t) => {
  const dir = temp(t);
  const shipped = readFileSync(new URL("../skills/direct-auth/SKILL.md", import.meta.url), "utf8");
  const target = join(dir, ".claude", "skills", "direct-auth", "SKILL.md");
  const first = await run(["skill"], { cwd: dir });
  assert.equal(first.code, 0, first.stderr);
  assert.equal(first.stdout, "");
  assert.equal(first.stderr, "  ✓ The skill is in .claude/skills/direct-auth/SKILL.md.\n    Claude Code reads it when a task calls for it.\n    Another agent's folder: npx direct-auth skill --dir .agents/skills\n");
  assert.equal(readFileSync(target, "utf8"), shipped);
  assert.match((await run(["skill"], { cwd: dir })).stderr, /✓ \.claude\/skills\/direct-auth\/SKILL\.md is there already, this version's\./);
  writeFileSync(target, shipped + "\nMy own note.\n");
  const kept = await run(["skill"], { cwd: dir });
  assert.match(kept.stderr, /\.claude\/skills\/direct-auth\/SKILL\.md isn't this version's \(edited, or older\)\.\n {2}Replace it\? \[y\/N\]/);
  assert.match(kept.stderr, /Left as it is\./);
  assert.match(readFileSync(target, "utf8"), /My own note/, "Enter keeps it");
  const replaced = await run(["skill"], { cwd: dir, answers: ["y"] });
  assert.match(replaced.stderr, /✓ The skill is in \.claude\/skills\/direct-auth\/SKILL\.md\./);
  assert.equal(readFileSync(target, "utf8"), shipped);
  const other = await run(["skill", "--dir", ".agents/skills"], { cwd: dir });
  assert.equal(other.stderr, "  ✓ The skill is in .agents/skills/direct-auth/SKILL.md.\n    An agent that reads skills from .agents/skills finds it there.\n");
  assert.equal(readFileSync(join(dir, ".agents", "skills", "direct-auth", "SKILL.md"), "utf8"), shipped);
});

test("the skill's layout is what npx skills add reads: skills/<name>/SKILL.md, its name the folder's, a description", () => {
  const text = readFileSync(new URL("../skills/direct-auth/SKILL.md", import.meta.url), "utf8");
  const front = /^---\n([\s\S]*?)\n---\n/.exec(text)?.[1] ?? "";
  assert.match(front, /^name: direct-auth$/m);
  const description = /^description: (.+)$/m.exec(front)?.[1] ?? "";
  assert.ok(description.length > 50 && description.length <= 1024, description);
});

test("app adds the client to the apps found, the issuer from .env; once: run again, it changes nothing", async (t) => {
  const dir = temp(t);
  mkdirSync(join(dir, "web"));
  writeFileSync(join(dir, "web", "package.json"), JSON.stringify({ dependencies: { react: "19" }, devDependencies: { vite: "7" } }, null, 2));
  mkdirSync(join(dir, "android", "app"), { recursive: true });
  writeFileSync(join(dir, "android", "settings.gradle.kts"), 'dependencyResolutionManagement {\n    repositories {\n        google()\n    }\n}\ninclude(":app")\n');
  writeFileSync(join(dir, "android", "app", "build.gradle.kts"), 'plugins {\n    id("com.android.application")\n}\n\ndependencies {\n}\n');
  writeFileSync(join(dir, ".env"), "DIRECT_AUTH_ISSUER=https://api.acme.dev/auth\nPASSKEY_RP_ID=acme.dev\nRESEND_API_KEY=re_secret_value\n");

  const r = await run(["app"], { cwd: dir });
  assert.equal(r.code, 0, r.stderr);
  assert.match(r.stderr, /The server's URL from \.env: https:\/\/api\.acme\.dev\/auth/);
  assert.match(r.stderr, /✓ web\/package\.json/);
  assert.match(r.stderr, /✓ android\/app\/build\.gradle\.kts/);
  assert.match(r.stderr, /1\. npm install \(in web\)/);
  assert.match(r.stderr, /webcredentials|assetlinks\.json/);
  assert.ok(!r.stderr.includes("re_secret_value"));
  assert.match(r.stderr, /The direct-auth skill for coding agents, in \.claude\/skills\/direct-auth\/\? \[Y\/n\]/);
  assert.match(r.stderr, /✓ The skill is in \.claude\/skills\/direct-auth\/SKILL\.md\./);
  assert.ok(existsSync(join(dir, ".claude", "skills", "direct-auth", "SKILL.md")));
  const files = ["web/package.json", "android/settings.gradle.kts", "android/app/build.gradle.kts"].map((f) => readFileSync(join(dir, f), "utf8"));

  const again = await run(["app", "--url", "https://auth.acme.dev"], { cwd: dir });
  assert.equal(again.code, 0, again.stderr);
  assert.match(again.stderr, /✓ web\/package\.json \(already there\)/);
  assert.match(again.stderr, /DirectAuth\(applicationContext, "https:\/\/auth\.acme\.dev"\)/, "--url wins over .env");
  assert.doesNotMatch(again.stderr, /skill/, "there already, the same: not offered again");
  assert.deepEqual(["web/package.json", "android/settings.gradle.kts", "android/app/build.gradle.kts"].map((f) => readFileSync(join(dir, f), "utf8")), files);

  const none = await run(["app"], { cwd: dir, answers: ["n", "n"] });
  assert.match(none.stderr, /No app chosen/);
  const empty = temp(t);
  const nothing = await run(["app"], { cwd: empty });
  assert.equal(nothing.code, 1);
  assert.match(nothing.stderr, /No app found here/);
});
