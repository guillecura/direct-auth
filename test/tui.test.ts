import { test } from "node:test";
import assert from "node:assert/strict";
import {
  appItems, appsHeader, appsScreen, checked, checklist, choice, chosen, hostOptions, hostScreen, pick, plain, press, providerItems, providersScreen,
  stepScreen, summaryScreen, welcomeScreen, wrap, type Checklist, type Choice, type Key,
} from "../src/tui.ts";
import type { App } from "../src/apps.ts";

const k = (name: string, ctrl = false): Key => ({ name, ctrl, sequence: name });

/** The keys pressed one after another, and how it was left. */
function keys(state: Checklist, ...names: (string | Key)[]) {
  let done: string | undefined;
  for (const n of names) {
    const r = press(state, typeof n === "string" ? k(n) : n);
    state = r.state;
    done = r.done;
  }
  return { state, done };
}

function picks(state: Choice, ...names: (string | Key)[]) {
  let done: string | undefined;
  for (const n of names) {
    const r = pick(state, typeof n === "string" ? k(n) : n);
    state = r.state;
    done = r.done;
  }
  return { state, done };
}

test("the checklist: the eight ways in, nothing checked; moves round the ends, checks, confirms, quits", () => {
  const s = checklist(providerItems([]));
  assert.deepEqual(s.items.map((i) => i.id), ["apple", "google", "github", "email", "passwords", "sms", "passkeys", "guests"]);
  assert.deepEqual(checked(s), []);
  assert.equal(keys(s, "up").state.cursor, 7, "up from the first goes to the last");
  assert.equal(keys(s, "j", "j", "j", "j", "j", "j", "j", "j").state.cursor, 0);
  assert.deepEqual(checked(keys(s, "space", "down", "down", "space").state), ["apple", "github"]);
  const none = keys(s, "return");
  assert.equal(none.done, undefined);
  assert.match(none.state.hint ?? "", /space/);
  assert.equal(keys(s, "down", "space", "return").done, "confirm");
  assert.equal(keys(s, "q").done, "quit");
  assert.equal(keys(s, "escape").done, "quit");
  assert.equal(keys(s, k("c", true)).done, "interrupt");
  assert.deepEqual(keys(s, "x", "tab", { sequence: "?" }).state, s);
});

test("a configured provider says so and starts unchecked", () => {
  const s = checklist(providerItems(["apple", "passkeys"]));
  assert.deepEqual(s.items.map((i) => i.note), ["configured", undefined, undefined, undefined, undefined, undefined, "configured", undefined]);
  const text = providersScreen(s, false, ".env");
  assert.match(text, /› \[ \] Sign in with Apple .*configured/);
  assert.match(text, /stay as they are unless checked/);
});

test("the screens: plain text without colour, the same text with it", () => {
  const s = keys(checklist(providerItems([])), "space", "down", "down", "space").state;
  for (const [mono, color] of [
    [welcomeScreen(false), welcomeScreen(true)],
    [providersScreen(s, false, ".env"), providersScreen(s, true, ".env")],
    [stepScreen("google", 2, 3, false), stepScreen("google", 2, 3, true)],
    [stepScreen("server", 0, 3, false), stepScreen("server", 0, 3, true)],
    [summaryScreen(["apple"], ["sms"], false), summaryScreen(["apple"], ["sms"], true)],
  ]) {
    assert.ok(!mono!.includes("\x1b"), "NO_COLOR: no escape codes");
    assert.notEqual(mono, color);
    assert.equal(plain(color!), mono);
  }
  const welcome = welcomeScreen(false);
  assert.match(welcome, /MIT/);
  assert.match(welcome, /github\.com\/guillecura\/direct-auth/);
  assert.match(welcome, /by Guille Cura .* whitebear\.io .* cura\.is/);
  assert.match(welcome, /▟████▙/, "the bear, where there's room");
  assert.doesNotMatch(welcomeScreen(false, 60), /▟████▙/, "and only there");
  assert.match(providersScreen(s, false, ".env"), /› \[x\] GitHub/);
  assert.match(stepScreen("google", 2, 3, false), /^━━━━ ━━━━ ━━━━ ────  step 3 of 4$/m);
  assert.match(stepScreen("google", 2, 3, false), /^Google$/m);
  assert.match(stepScreen("server", 0, 3, false), /^━━━━ ──── ──── ────  step 1 of 4\n\nYour server$/m);
  const done = summaryScreen(["apple"], ["sms"], false, { server: "https://auth.acme.dev/auth", apple: "com.acme.app" });
  assert.match(done, /^Done\n\n {2}✓ Your server {10}https:\/\/auth\.acme\.dev\/auth\n {2}✓ Sign in with Apple {3}com\.acme\.app\n {2}✗ SMS codes {12}left out/m);
});

test("where the server runs: starts on what the folder suggests, or Later; a number jumps", () => {
  const s = choice(hostOptions(), "later");
  assert.equal(chosen(s), "later");
  assert.equal(hostOptions("supabase").find((o) => o.id === "supabase")!.note, "found here");
  assert.equal(chosen(picks(s, "down").state), "server");
  assert.equal(chosen(picks(s, { name: undefined, sequence: "2" }).state), "supabase");
  assert.equal(picks(s, "return").done, "confirm");
  const text = hostScreen(picks(choice(hostOptions("supabase"), "supabase"), "down").state, false, ".env");
  assert.match(text, /^ {4}Supabase Edge Functions +supabase secrets set +found here$/m);
  assert.match(text, /^ {2}› Cloudflare Workers +wrangler secret bulk$/m);
});

test("the apps checklist: all checked to start, Enter with none goes on", () => {
  const apps: App[] = [
    { kind: "web", dir: "web", via: "package.json (vite)" },
    { kind: "apple", dir: ".", via: "Acme.xcodeproj" },
  ];
  const s: Checklist = { ...checklist(appItems(apps)), allowNone: true };
  assert.deepEqual(checked(s), ["web:web", "apple:."]);
  assert.equal(keys(s, "space", "down", "space", "return").done, "confirm");
  const list = appsScreen(s, false);
  assert.match(list, /^direct-auth app {3}the client/m);
  assert.match(list, /^ {2}› \[x\] Web +web\/ +package\.json \(vite\)$/m);
  assert.equal(plain(appsHeader(apps, true)), appsHeader(apps, false));
});

test("long lines wrap at words under their own indent; short ones and long words stay whole", async () => {
  const { wrap } = await import("../src/tui.ts");
  assert.deepEqual(wrap("short", 80), ["short"]);
  const long = "  On a name of your own (auth.example.com), moving the server later is pointing that name elsewhere: nobody signs in again.";
  const lines = wrap(long, 60);
  assert.ok(lines.length === 3 && lines.every((l) => l.length <= 60 && l.startsWith("  ") && !l.startsWith("   ")));
  assert.equal(lines.map((l) => l.trim()).join(" "), long.trim(), "every word kept, in order");
  for (const l of wrap("    ! a trigger runs on auth.users, which stops getting rows: make it a trigger on public.auth_users or call it from onCreate", 50)) assert.ok(l.length <= 50 && l.startsWith("    "));
  assert.deepEqual(wrap("  https://example.com/a/very/long/path/that/does/not/fit/in/forty/columns", 40), ["  https://example.com/a/very/long/path/that/does/not/fit/in/forty/columns"]);
});

test("the checklist fits 80 columns, configured notes and all", () => {
  const all = checklist(providerItems(["apple", "google", "email", "passwords", "sms", "passkeys", "guests"]));
  for (const l of providersScreen(all, false, ".env").split("\n")) assert.ok(l.length <= 79, `${l.length}: ${l}`);
  assert.match(providersScreen(all, false, ".env", 120), /a code by text message, to the countries you list +configured/);
});

test("wrap: a row of aligned columns goes on under its last column; a list's number keeps one space", () => {
  assert.deepEqual(wrap("  New ids             7   ids that weren't UUIDs: the old one stays in source_id", 60), [
    "  New ids             7   ids that weren't UUIDs: the old",
    "                          one stays in source_id",
  ]);
  assert.deepEqual(wrap("  ✓ Ways in    every Apple, Google and GitHub account, every checked address and number", 70), [
    "  ✓ Ways in    every Apple, Google and GitHub account, every checked",
    "               address and number",
  ]);
  assert.deepEqual(wrap("2. Seven users have a new id: the old one is in source_id, for your tables", 40), [
    "2. Seven users have a new id: the old",
    "   one is in source_id, for your tables",
  ]);
});
