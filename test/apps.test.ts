import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import { addGradleDependency, addJitpack, addNpmDependency, addSwiftPackage, addToApp, addToCatalog, findApps, VERSION } from "../src/apps.ts";
import { deliver, gist, hostHere, type InitIO, type System } from "../src/init.ts";

function temp(t: { after(fn: () => void): void }) {
  const dir = mkdtempSync(join(tmpdir(), "direct-auth-apps-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const put = (path: string, text = "") => {
    mkdirSync(join(dir, path, ".."), { recursive: true });
    writeFileSync(join(dir, path), text);
  };
  return { dir, put };
}

test("the clients' version is the Android client's", () => {
  const gradle = readFileSync(new URL("../clients/android/gradle.properties", import.meta.url), "utf8");
  assert.equal(VERSION, /^version=(\S+)/m.exec(gradle)![1]);
});

test("findApps: web, Android and Apple projects up to three folders down, past what isn't an app", (t) => {
  const { dir, put } = temp(t);
  put("package.json", JSON.stringify({ dependencies: { next: "16", react: "19" } }));
  put("android/settings.gradle", "");
  put("ios/App/App.xcodeproj/project.pbxproj");
  put("packages/kit/Package.swift", 'let package = Package(name: "Kit", targets: [])');
  put("packages/rn/package.json", JSON.stringify({ dependencies: { react: "19", "react-native": "0.80" } })); // no web page
  put("packages/api/package.json", JSON.stringify({ dependencies: { hono: "4" } }));                       // no front end
  put("node_modules/vue/package.json", JSON.stringify({ dependencies: { vue: "3" } }));
  put("vendor/direct-auth/Package.swift", 'let package = Package(name: "DirectAuth")');
  put("a/b/c/d/package.json", JSON.stringify({ dependencies: { vue: "3" } }));                           // four down
  assert.deepEqual(
    findApps(dir).map((a) => `${a.kind} ${a.dir} ${a.via}`).sort(),
    ["android android settings.gradle", "apple ios/App App.xcodeproj", "apple packages/kit Package.swift", "web . package.json (next)"],
  );
  // This repository is no app: its own Package.swift and Gradle project are the clients.
  assert.deepEqual(findApps(fileURLToPath(new URL("..", import.meta.url))).filter((a) => a.kind !== "web"), []);
});

test("package.json: direct-auth added to the dependencies once, in order, the indent kept", () => {
  const text = '{\n\t"name": "site",\n\t"dependencies": {\n\t\t"react": "19",\n\t\t"zod": "4"\n\t}\n}\n';
  const once = addNpmDependency(text, "0.1.0")!;
  assert.equal(once, '{\n\t"name": "site",\n\t"dependencies": {\n\t\t"direct-auth": "^0.1.0",\n\t\t"react": "19",\n\t\t"zod": "4"\n\t}\n}\n');
  assert.equal(addNpmDependency(once, "0.1.0"), once);
  assert.match(addNpmDependency('{"name":"x"}', "0.1.0")!, /"dependencies": \{\n {4}"direct-auth": "\^0\.1\.0"/);
  assert.equal(addNpmDependency("{ not json", "0.1.0"), undefined);
});

test("Gradle and Package.swift: added once, the file's own layout kept", () => {
  const settings = 'dependencyResolutionManagement {\n  repositories {\n    google()\n  }\n}\n';
  const once = addJitpack(settings, true)!;
  assert.equal(once, 'dependencyResolutionManagement {\n  repositories {\n    google()\n    maven("https://jitpack.io")\n  }\n}\n');
  assert.equal(addJitpack(once, true), once);
  const dep = addGradleDependency("dependencies {\n    implementation(libs.androidx.core)\n}\n", 'implementation("com.github.guillecura:direct-auth:v0.1.0")');
  assert.match(dep, /implementation\("com\.github\.guillecura:direct-auth:v0\.1\.0"\)\n\}/);
  assert.equal(addGradleDependency(dep, 'implementation("com.github.guillecura:direct-auth:v0.1.0")'), dep);
  const catalog = addToCatalog('[versions]\nagp = "8.5.0"\n\n[libraries]\n', "v0.1.0");
  assert.match(catalog, /direct-auth = "v0\.1\.0"/);
  assert.match(catalog, /direct-auth = \{ group = "com\.github\.guillecura", name = "direct-auth", version\.ref = "direct-auth" \}/);
  assert.equal(addToCatalog(catalog, "v0.1.0"), catalog);

  const pkg = 'let package = Package(\n    name: "Acme",\n    targets: [\n        .target(name: "Acme", dependencies: []),\n    ]\n)\n';
  const swift = addSwiftPackage(pkg, "0.1.0")!;
  assert.match(swift, /\n {4}dependencies: \[\n {8}\.package\(url: "https:\/\/github\.com\/guillecura\/direct-auth", from: "0\.1\.0"\),\n {4}\],\n {4}targets/);
  assert.equal(addSwiftPackage(swift, "0.1.0"), swift);
});

test("addToApp: the edits through the files, twice; the steps carry the issuer and the domain", (t) => {
  const { dir, put } = temp(t);
  put("android/settings.gradle.kts", 'dependencyResolutionManagement {\n    repositories {\n        google()\n    }\n}\ninclude(":app")\n');
  put("android/app/build.gradle.kts", 'plugins {\n    id("com.android.application")\n}\n\ndependencies {\n}\n');
  put("ios/Package.swift", 'let package = Package(\n    name: "Acme",\n    targets: []\n)\n');
  put("ios/Acme.xcodeproj/project.pbxproj");
  put("web/package.json", JSON.stringify({ dependencies: { vue: "3" } }, null, 2));
  put("web/pnpm-lock.yaml");
  const o = { root: dir, version: "0.1.0", serverUrl: "https://api.acme.dev/auth/", rpId: "acme.dev" };
  const apps = findApps(dir);
  const first = apps.map((a) => addToApp(a, o));
  assert.deepEqual(first.flatMap((r) => r.changed).sort(), ["android/app/build.gradle.kts", "android/settings.gradle.kts", "web/package.json"]);
  assert.match(readFileSync(join(dir, "android/app/build.gradle.kts"), "utf8"), /implementation\("com\.github\.guillecura:direct-auth:v0\.1\.0"\)/);
  assert.equal((JSON.parse(readFileSync(join(dir, "web/package.json"), "utf8")) as { dependencies: Record<string, string> }).dependencies["direct-auth"], "^0.1.0");
  const steps = (kind: string) => first[apps.findIndex((a) => a.kind === kind)]!.steps.join("\n");
  assert.match(steps("web"), /^pnpm install \(in web\)$/m);
  assert.match(steps("web"), /createAuthClient\(\{ url: "https:\/\/api\.acme\.dev\/auth" \}\)/);
  assert.match(steps("apple"), /Sign in with Apple/);
  assert.match(steps("apple"), /webcredentials:acme\.dev/);
  assert.match(steps("apple"), /Add Package Dependencies… › https:\/\/github\.com\/guillecura\/direct-auth/, "an Xcode project wins over a Package.swift beside it");
  assert.match(steps("android"), /DirectAuth\(applicationContext, "https:\/\/api\.acme\.dev\/auth"\)/);
  assert.match(steps("android"), /https:\/\/acme\.dev\/\.well-known\/assetlinks\.json/);

  const second = apps.map((a) => addToApp(a, o));
  assert.deepEqual(second.flatMap((r) => r.changed), [], "run again, nothing changes");
  assert.equal(second.flatMap((r) => r.unchanged).length, 3);
});

/** An io that answers from a list and keeps what it said. */
function io(answers: string[]) {
  const said: string[] = [];
  const asked: string[] = [];
  const it: InitIO = {
    ask: async (q) => {
      asked.push(q);
      return answers.shift() ?? "";
    },
    say: (line) => said.push(line),
  };
  return { it, said, asked };
}

test("deliver: the secrets command shown, asked, run; its output never shown, a failure's line with the values blanked", async (t) => {
  const { dir, put } = temp(t);
  const secret = "re_c2VjcmV0LXZhbHVlLXRoYXQtbXVzdC1ub3Qtc2hvdw";
  put(".env", `RESEND_API_KEY=${secret}\nTWILIO_AUTH_TOKEN=hunter2-hunter2\n`);
  put("supabase/config.toml");
  const envFile = join(dir, ".env");
  const runs: string[][] = [];
  const echoing = (code: number): System => ({
    has: () => true,
    run: async (command, args) => {
      runs.push([command, ...args]);
      return { code, output: `Setting RESEND_API_KEY=${secret}\nTWILIO_AUTH_TOKEN=hunter2-hunter2\nError: unexpected status 401 for ${secret}\n` };
    },
  });
  const ok = io(["y"]);
  await deliver(ok.it, "supabase", { envFile, cwd: dir, system: echoing(0) });
  assert.deepEqual(runs, [["supabase", "secrets", "set", "--env-file", envFile]]);
  assert.match(ok.said.join("\n"), /Done: Supabase has the secrets/);
  const bad = io([""]);
  await deliver(bad.it, "supabase", { envFile, cwd: dir, system: echoing(1) });
  const text = bad.said.join("\n");
  assert.match(text, /It failed \(exit 1\): Error: unexpected status 401 for …/);
  for (const out of [ok.said.join("\n"), text]) assert.ok(!out.includes(secret) && !out.includes("hunter2"), "no value, ever");
  assert.match(gist("\x1b[31mfailed\x1b[0m: token AAAABBBBCCCCDDDDEEEEFFFFGGGGHHHHIIII", []), /^failed: token …$/);
});

test("hostHere: a supabase/ or a wrangler file says where", (t) => {
  const { dir, put } = temp(t);
  assert.equal(hostHere(dir), undefined);
  put("wrangler.jsonc", "{}");
  assert.equal(hostHere(dir), "workers");
  put("supabase/config.toml");
  assert.equal(hostHere(dir), "supabase");
});
