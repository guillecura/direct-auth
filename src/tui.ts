/**
 * `direct-auth init` on a terminal: a welcome, a checklist of the ways to sign in, a screen for each one chosen and
 * one for what was written. Only when stdin and stderr are both a terminal; a pipe or a test gets the plain questions.
 *
 * The screens with keys (the welcome, the checklist, where the server runs) run in raw mode and are over before the
 * line reader the questions use is made, so a key is read by one or the other, never both. Whatever happens, the
 * terminal is given back as it was: raw mode off, the cursor shown.
 *
 * The parts that decide (`checklist`, `press`, `pick`) and draw (`welcomeScreen`, `providersScreen`, …) are pure,
 * and tested as such; `Terminal` is the little that touches the terminal.
 */

import { emitKeypressEvents, type Key } from "node:readline";
import { HOSTS, type Host, type Provider } from "./init.ts";
import { KIND_LABEL, type App } from "./apps.ts";

export type { Key };

export interface Style {
  bold(text: string): string;
  dim(text: string): string;
  /** The wizard's own colour: titles, the cursor, the keys to press. */
  accent(text: string): string;
  /** Done, taken, checked. */
  ok(text: string): string;
  /** Worth a look: a provider already configured, a hint. */
  note(text: string): string;
  /** Refused, missing, wrong. */
  bad(text: string): string;
  /** Code to paste, set apart from the words around it. */
  code(text: string): string;
}

/**
 * The terminal's own sixteen colours (cyan, green, yellow, red), so they follow its theme, light or dark; nothing at
 * all when colour is off (NO_COLOR).
 */
export function style(color: boolean): Style {
  const sgr = (on: string, off: string) => (t: string) => (color ? `\x1b[${on}m${t}\x1b[${off}m` : t);
  return {
    bold: sgr("1", "22"),
    dim: sgr("2", "22"),
    accent: sgr("36", "39"),
    ok: sgr("32", "39"),
    note: sgr("33", "39"),
    bad: sgr("31", "39"),
    code: sgr("36", "39"),
  };
}

/** Whitebear's bear, drawn from its logo in quarter blocks: the ears, the eyes running down to the cheeks, the nose, the split muzzle. */
export const BEAR = [
  " ▗▄▙▄▄▄▖ ▄▄▄▄▟████▙▄▄▄▄ ▗▄▄▄▟▄▖",
  " ▜████████████████████████████▛",
  " ▝████████████████████████████▘",
  "  ████████████████████████████",
  " ▐████████████████████████████▌",
  " ▟████████████████████████████▙",
  "▗█████▛▀ ▀▜██████████▛▀ ▀▜█████▖",
  "▐████▙▄▖    ▀██████▀    ▗▄▟████▌",
  "▜██████▙▄▄ ▗▟██████▙▖ ▄▄▟██████▛",
  " ▝▜██████▘▗██████████▖▝██████▛▘",
  "   ▀███▛ ▟████████████▙ ▜███▀",
  "     ▀▘ ▝████▙    ▟████▘ ▝▀",
  "         ▝████▙▖▗▟████▘",
  "          ▝████▌▐████▘",
];

/** The bear with lines of text beside it, by row. */
function besideBear(side: Record<number, string>): string[] {
  return BEAR.map((line, i) => (side[i] ? `${line.padEnd(35)}${side[i]}` : line));
}

const credit = (s: Style) => `by ${s.bold("Guille Cura")}   ${s.dim("whitebear.io")}   ${s.dim("cura.is")}`;

/**
 * The welcome when the answers are piped in on a terminal (`cat answers | direct-auth init`): the bear, and what
 * this does beside it. The wizard has its own screen.
 */
export function banner(color: boolean): string {
  const s = style(color);
  const side: Record<number, string> = {
    3: s.bold(s.accent("direct-auth init")),
    5: "Sign-in from your own backend.",
    6: "Apple, Google, codes, passwords and passkeys, step by step.",
    8: s.dim("Nothing secret is printed: it all goes to your env file."),
    10: credit(s),
  };
  return ["", ...besideBear(side), "", ""].join("\n");
}

/** The wizard's first screen: what direct-auth is, what this does, the license. The bear only where there's room. */
export function welcomeScreen(color: boolean, columns = 80): string {
  const s = style(color);
  const about = [
    s.bold(s.accent("direct-auth")),
    "",
    "Sign-in from your own backend: Apple,",
    "Google, codes, passwords, passkeys, guests.",
    s.dim("Zero dependencies, self-hosted: your keys,"),
    s.dim("your database, nobody in between."),
    "",
    "This wizard: pick the ways to sign in,",
    "give it their keys, it checks them and",
    "writes your env file.",
    s.dim("Nothing secret is shown."),
  ];
  const license = [
    `${s.bold("MIT")}: free to use, change and share; no warranty.`,
    s.dim("github.com/guillecura/direct-auth"),
  ];
  const top =
    columns >= 78
      ? besideBear(Object.fromEntries(about.map((line, i) => [i + 2, line]).filter(([, line]) => line)))
      : about;
  return ["", ...top, "", credit(s), ...license, "", footer(s, ["Enter to start", "q to quit"])].join("\n");
}

/** "Enter to start   q to quit": each key in the accent, what it does dim. */
function footer(s: Style, parts: string[]): string {
  return parts
    .map((part) => {
      const [key, ...rest] = part.split(" ");
      return `${s.accent(key!)} ${s.dim(rest.join(" "))}`;
    })
    .join("    ");
}

// The checklist: which ways to sign in.

export interface Item {
  id: string;
  label: string;
  detail: string;
  /** Shown beside it; a disabled item can't be reached or checked. */
  note?: string;
  disabled?: boolean;
  checked: boolean;
}

export interface Checklist {
  items: readonly Item[];
  cursor: number;
  /** A word for the person after a key that did nothing (Enter with none checked). */
  hint?: string;
  /** Enter with nothing checked goes on, with nothing: for a list that is an offer, not a choice to make. */
  allowNone?: boolean;
}

export type Outcome = "confirm" | "quit" | "interrupt";

/** A list with the cursor on its first item that can be checked. */
export function checklist(items: readonly Item[]): Checklist {
  return { items, cursor: Math.max(0, items.findIndex((i) => !i.disabled)) };
}

/** What a key does to the list: moves the cursor (past what is disabled, round the ends), checks, confirms, quits. */
export function press(state: Checklist, key: Key): { state: Checklist; done?: Outcome } {
  const name = key.name ?? key.sequence;
  if (key.ctrl && name === "c") return { state, done: "interrupt" };
  if (name === "q" || name === "escape") return { state, done: "quit" };
  if (name === "up" || name === "k" || name === "down" || name === "j") {
    return { state: { ...state, cursor: move(state, name === "up" || name === "k" ? -1 : 1), hint: undefined } };
  }
  if (name === "space") {
    const item = state.items[state.cursor];
    if (!item || item.disabled) return { state };
    const items = state.items.map((it, i) => (i === state.cursor ? { ...it, checked: !it.checked } : it));
    return { state: { ...state, items, hint: undefined } };
  }
  if (name === "return" || name === "enter") {
    if (!state.allowNone && !state.items.some((i) => i.checked && !i.disabled)) return { state: { ...state, hint: "Check one with space first (q quits)." } };
    return { state, done: "confirm" };
  }
  return { state };
}

function move(state: Checklist, by: 1 | -1): number {
  const n = state.items.length;
  for (let step = 1; step <= n; step += 1) {
    const i = (((state.cursor + by * step) % n) + n) % n;
    if (!state.items[i]!.disabled) return i;
  }
  return state.cursor;
}

export function checked(state: Checklist): string[] {
  return state.items.filter((i) => i.checked && !i.disabled).map((i) => i.id);
}

/** The ways to sign in, as the checklist shows them. */
export const PROVIDERS: readonly { id: Provider; label: string; detail: string }[] = [
  { id: "apple", label: "Sign in with Apple", detail: "iOS, macOS, the web; revoked on deletion" },
  { id: "google", label: "Google", detail: "Android, iOS, the web" },
  { id: "github", label: "GitHub", detail: "an OAuth app; the server trades the code" },
  { id: "email", label: "Email codes", detail: "a six-digit code by email" },
  { id: "passwords", label: "Passwords", detail: "email and password, the address proved by a code" },
  { id: "sms", label: "SMS codes", detail: "a code by text message, to the countries you list" },
  { id: "passkeys", label: "Passkeys", detail: "Face ID, Touch ID, a fingerprint, a security key" },
  { id: "guests", label: "Guests", detail: "in first, a way to sign in linked later, same id" },
];

/** The checklist to start from: nothing checked, what the env file has marked as configured. */
export function providerItems(configured: readonly Provider[]): Item[] {
  return PROVIDERS.map((p) => ({ ...p, note: configured.includes(p.id) ? "configured" : undefined, checked: false }));
}

export function providersScreen(state: Checklist, color: boolean, envFile: string, columns = 80): string {
  const s = style(color);
  const anyConfigured = state.items.some((i) => i.note === "configured");
  return [
    "",
    s.bold(s.accent("How do people sign in?")),
    s.dim(`The settings go to ${envFile}.${anyConfigured ? " Configured ones stay as they are unless checked." : ""}`),
    "",
    ...checklistRows(state, s, columns),
    "",
    state.hint ? s.note(state.hint) : "",
    footer(s, ["↑/↓ move", "space check", "Enter continue", "q quit"]),
  ].join("\n");
}

/** A checklist's lines: the cursor, the box, the label, the detail dim, the note; the detail cut short to fit. */
function checklistRows(state: Checklist, s: Style, columns = 80): string[] {
  const width = Math.max(...state.items.map((i) => i.label.length)) + 3;
  const noteWidth = Math.max(0, ...state.items.map((i) => i.note?.length ?? 0));
  const room = Math.max(10, columns - 1 - 8 - width - (noteWidth ? noteWidth + 3 : 0));
  const cut = (d: string) => (d.length > room ? `${d.slice(0, room - 1).trimEnd()}…` : d);
  const items = state.items.map((i) => ({ ...i, detail: cut(i.detail) }));
  const detail = Math.max(...items.map((i) => i.detail.length)) + 3;
  return items.map((item, i) => {
    const here = i === state.cursor;
    if (item.disabled) {
      const line = `  [-] ${item.label.padEnd(width)}${item.detail.padEnd(detail)}${item.note ?? ""}`.trimEnd();
      return `  ${s.dim(line)}`;
    }
    const cursor = here ? s.accent("›") : " ";
    const box = item.checked ? s.ok("[x]") : "[ ]";
    const label = here ? s.bold(item.label.padEnd(width)) : item.label.padEnd(width);
    const note = item.note ? s.note(item.note) : "";
    // Padded only when a note follows: a line ends at its last word.
    return `  ${cursor} ${box} ${label}${s.dim(note ? item.detail.padEnd(detail) : item.detail)}${note}`;
  });
}

/** The server's own questions (the issuer, the app's name), before the providers'. */
const SERVER = { label: "Your server", detail: "the address of your sign-in: where the apps sign in, and what the tokens name" };

/**
 * The header of one step's questions: its name, "step 2 of 4" and a bar of the steps, done ones filled. The server's
 * step is the first of them all.
 */
export function stepScreen(step: Provider | "server", n: number, of: number, color: boolean): string {
  const s = style(color);
  const p = step === "server" ? SERVER : PROVIDERS.find((x) => x.id === step)!;
  const total = of + 1;
  const at = step === "server" ? 1 : n + 1;
  const bar = Array.from({ length: total }, (_, i) => (i < at ? s.accent("━━━━") : s.dim("────"))).join(" ");
  return ["", `${bar}  ${s.dim(`step ${at} of ${total}`)}`, "", s.bold(s.accent(p.label)), s.dim(p.detail), "", ""].join("\n");
}

/**
 * The header of the last screen: the server and each provider set up, with a word on each, in columns; those left
 * out after settings that didn't work, crossed.
 */
export function summaryScreen(
  set: readonly Provider[],
  left: readonly Provider[],
  color: boolean,
  details: Partial<Record<Provider | "server", string>> = {},
): string {
  const s = style(color);
  const label = (p: Provider | "server") => (p === "server" ? "Your server" : PROVIDERS.find((x) => x.id === p)!.label);
  const rows: [Provider | "server", boolean][] = [...(details.server ? [["server", true] as [Provider | "server", boolean]] : []), ...set.map((p) => [p, true] as [Provider, boolean]), ...left.map((p) => [p, false] as [Provider, boolean])];
  const width = Math.max(0, ...rows.map(([p]) => label(p).length)) + 3;
  const lines = ["", s.bold(s.ok("Done")), ""];
  for (const [p, ok] of rows) {
    const what = ok ? (details[p] ?? "set up") : "left out, nothing of it written";
    lines.push(`  ${ok ? s.ok("✓") : s.bad("✗")} ${label(p).padEnd(width)}${s.dim(what)}`);
  }
  // The blank line after comes from what follows.
  return [...lines, ""].join("\n");
}

// One of a few: where the server runs.

export interface Option {
  id: string;
  label: string;
  detail: string;
  /** Shown beside it, as worth a look: "found here". */
  note?: string;
}

export interface Choice {
  options: readonly Option[];
  cursor: number;
}

/** The options with the cursor on the one given, or the first. */
export function choice(options: readonly Option[], selected?: string): Choice {
  return { options, cursor: Math.max(0, options.findIndex((o) => o.id === selected)) };
}

/** What a key does to a choice: moves (round the ends), picks by its number, confirms, quits. */
export function pick(state: Choice, key: Key): { state: Choice; done?: Outcome } {
  const name = key.name ?? key.sequence;
  const n = state.options.length;
  if (key.ctrl && name === "c") return { state, done: "interrupt" };
  if (name === "q" || name === "escape") return { state, done: "quit" };
  if (name === "up" || name === "k") return { state: { ...state, cursor: (state.cursor + n - 1) % n } };
  if (name === "down" || name === "j") return { state: { ...state, cursor: (state.cursor + 1) % n } };
  if (name === "return" || name === "enter") return { state, done: "confirm" };
  const digit = Number(key.sequence);
  if (/^[1-9]$/.test(key.sequence ?? "") && digit <= n) return { state: { ...state, cursor: digit - 1 } };
  return { state };
}

export function chosen(state: Choice): string {
  return state.options[state.cursor]!.id;
}

/** Where the server runs, the one this folder looks like (a supabase/ or wrangler file) marked and chosen. */
export function hostOptions(here?: Host): Option[] {
  return HOSTS.map((h) => ({ ...h, note: h.id === here ? "found here" : undefined }));
}

export function hostScreen(state: Choice, color: boolean, envFile: string): string {
  const s = style(color);
  const width = Math.max(...state.options.map((o) => o.label.length)) + 3;
  const detail = Math.max(...state.options.map((o) => o.detail.length)) + 3;
  const rows = state.options.map((o, i) => {
    const here = i === state.cursor;
    const cursor = here ? s.accent("›") : " ";
    const label = here ? s.bold(o.label.padEnd(width)) : o.label.padEnd(width);
    const note = o.note ? s.note(o.note) : "";
    return `  ${cursor} ${label}${s.dim(note ? o.detail.padEnd(detail) : o.detail)}${note}`;
  });
  return [
    "",
    s.bold(s.accent("Where does your server run?")),
    s.dim(`It reads the settings from ${envFile}; this is how they get there.`),
    "",
    ...rows,
    "",
    "",
    footer(s, ["↑/↓ move", "Enter choose", "q quit"]),
  ].join("\n");
}

// The apps found: which get the client.

/** The apps as a checklist, all checked: they were found, so most likely wanted; the folder and what told, in columns. */
export function appItems(apps: readonly App[]): Item[] {
  const path = (a: App) => (a.dir === "." ? "./" : `${a.dir}/`);
  const width = Math.max(...apps.map((a) => path(a).length)) + 3;
  return apps.map((a) => ({ id: `${a.kind}:${a.dir}`, label: KIND_LABEL[a.kind], detail: `${path(a).padEnd(width)}${a.via}`, checked: true }));
}

export function appsScreen(state: Checklist, color: boolean, columns = 80): string {
  const s = style(color);
  return [
    "",
    `${s.bold(s.accent("direct-auth app"))}   ${s.dim("the client in your apps: iOS, macOS, Android, the web")}`,
    "",
    s.bold("Add it to which apps?"),
    s.dim("Found under this folder. What is safe to add is added, once; the rest comes as steps."),
    "",
    ...checklistRows(state, s, columns),
    "",
    state.hint ? s.note(state.hint) : "",
    footer(s, ["↑/↓ move", "space check", "Enter continue", "q quit"]),
  ].join("\n");
}

/** The header of the questions after the checklist (the issuer's URL): the apps they go into. */
export function appsHeader(apps: readonly App[], color: boolean): string {
  const s = style(color);
  const names = apps.map((a) => `${KIND_LABEL[a.kind]} ${s.dim(`(${a.dir === "." ? "./" : a.dir})`)}`).join(", ");
  return ["", s.bold(s.accent("Your apps")), names, s.dim("They sign in at your server: its URL goes into the steps."), "", ""].join("\n");
}

/**
 * A spinner on one line, redrawn in place, until `done` writes its last line; the text cut to the terminal's
 * width so it never wraps. Without colour the frames still turn (they're characters, not colour).
 */
export function spin(out: NodeJS.WriteStream, text: string, color: boolean) {
  const s = style(color);
  const frames = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
  let i = 0;
  let now = text;
  const fit = (t: string) => (t.length > (out.columns ?? 80) - 6 ? `${t.slice(0, (out.columns ?? 80) - 7)}…` : t);
  const draw = () => out.write(`\r\x1b[2K  ${s.accent(frames[(i += 1) % frames.length]!)} ${fit(now)}`);
  draw();
  const timer = setInterval(draw, 80);
  return {
    update(t: string) {
      now = t;
    },
    done(line: string, tone?: "ok" | "note" | "bad" | "dim" | "code") {
      clearInterval(timer);
      out.write(`\r\x1b[2K  ${tone ? s[tone](line) : line}\n`);
    },
  };
}

/**
 * A line wrapped at words to `width`, each piece under the line's own indent (and a list's "1. " or "! " beside it).
 * A word longer than the width (a URL, a command) stays whole on a line of its own.
 */
export function wrap(line: string, width: number): string[] {
  if (line.length <= width || width < 20) return [line];
  let lead = /^(\s*(?:[✓✗!i+~=]\s|\d+\.\s)?)/.exec(line)![1]!;
  // A row of aligned columns (a label, spaces, a count, spaces, a note): it goes on under its last column.
  for (const m of line.matchAll(/\S( {2,})(?=\S)/g)) {
    const end = m.index! + m[0].length;
    if (end > lead.length && end <= Math.min(44, width - 20)) lead = line.slice(0, end);
  }
  const indent = " ".repeat(lead.length);
  const out: string[] = [];
  let now = lead;
  for (const word of line.slice(lead.length).split(/ +/)) {
    if (now.trim() && now.length + 1 + word.length > width) {
      out.push(now.trimEnd());
      now = indent + word;
    } else now = now.trim() && !now.endsWith(" ") ? `${now} ${word}` : `${now}${word}`;
  }
  out.push(now.trimEnd());
  return out;
}

/** Escape codes and nothing else: what the screen reads as text. */
export function plain(text: string): string {
  return text.replace(/\x1b\[[0-9;?]*[A-Za-z]/g, "");
}

// The terminal itself.

const CLEAR = "\x1b[H\x1b[2J";
const HIDE_CURSOR = "\x1b[?25l";
const SHOW_CURSOR = "\x1b[?25h";

/**
 * Raw mode for the screens that take keys, and the terminal given back on every way out: `restore()` when done, and
 * on exit, an uncaught error, SIGINT or SIGTERM.
 */
export class Terminal {
  readonly input: NodeJS.ReadStream;
  readonly output: NodeJS.WriteStream;
  #raw = false;
  #queue: Key[] = [];
  #waiting: ((key: Key) => void) | undefined;
  #redraw: (() => void) | undefined;
  #onKey = (sequence: string | undefined, key: Key | undefined) => {
    const k = key ?? { sequence };
    if (this.#waiting) {
      const w = this.#waiting;
      this.#waiting = undefined;
      w(k);
    } else this.#queue.push(k);
  };
  #onResize = () => this.#redraw?.();
  #onExit = () => this.restore();
  #onSignal = (signal: NodeJS.Signals) => {
    this.restore();
    process.exit(signal === "SIGINT" ? 130 : 143);
  };

  constructor(input: NodeJS.ReadStream, output: NodeJS.WriteStream) {
    this.input = input;
    this.output = output;
    process.on("exit", this.#onExit);
    process.on("SIGINT", this.#onSignal);
    process.on("SIGTERM", this.#onSignal);
    output.on("resize", this.#onResize);
  }

  get columns(): number {
    return this.output.columns ?? 80;
  }

  /** Keys one at a time, in raw mode, the cursor hidden. */
  keys() {
    if (this.#raw) return;
    emitKeypressEvents(this.input);
    this.input.setRawMode(true);
    this.input.on("keypress", this.#onKey);
    this.input.resume();
    this.output.write(HIDE_CURSOR);
    this.#raw = true;
  }

  key(): Promise<Key> {
    const next = this.#queue.shift();
    if (next) return Promise.resolve(next);
    return new Promise((resolve) => (this.#waiting = resolve));
  }

  /** The screen cleared and drawn anew; again with the same function when the window changes size. */
  draw(screen: () => string) {
    this.#redraw = () => this.output.write(CLEAR + screen());
    this.#redraw();
  }

  /**
   * Back to lines: raw mode off, the cursor shown, stdin paused until the line reader takes it. Keys typed ahead
   * (with the Enter that ended the checklist, a paste) wait for `replay()`.
   */
  lines() {
    this.#redraw = undefined;
    if (!this.#raw) return;
    this.input.off("keypress", this.#onKey);
    this.input.setRawMode(false);
    this.input.pause();
    this.output.write(SHOW_CURSOR);
    this.#raw = false;
  }

  /** The keys typed ahead, handed to the line reader that now listens for them (readline takes keypress events). */
  replay() {
    const keys = this.#queue;
    this.#queue = [];
    for (const key of keys) this.input.emit("keypress", key.sequence, key);
  }

  /** A screen's worth of text, cleared first, outside raw mode (a step's header, the summary). */
  clear(text: string) {
    this.output.write(CLEAR + text);
  }

  /** The terminal as it was. Safe to call more than once. */
  restore() {
    this.lines();
    this.#queue = [];
    if (this.input.isTTY && this.input.isRaw) this.input.setRawMode(false);
    this.output.write(SHOW_CURSOR);
  }

  /** Done with it: the terminal back, and the handlers off the process. */
  close() {
    this.restore();
    process.off("exit", this.#onExit);
    process.off("SIGINT", this.#onSignal);
    process.off("SIGTERM", this.#onSignal);
    this.output.off("resize", this.#onResize);
  }
}

/**
 * The welcome and the checklist. The providers checked, or how it was left: "quit" (q, Esc) or "interrupt" (Ctrl-C).
 * Raw mode is over when it returns.
 */
export async function chooseProviders(
  term: Terminal,
  o: { color: boolean; envFile: string; configured: readonly Provider[] },
): Promise<Provider[] | "quit" | "interrupt"> {
  term.keys();
  try {
    term.draw(() => welcomeScreen(o.color, term.columns));
    for (;;) {
      const key = await term.key();
      const name = key.name ?? key.sequence;
      if (key.ctrl && name === "c") return "interrupt";
      if (name === "q" || name === "escape") return "quit";
      if (name === "return" || name === "enter") break;
    }
    let state = checklist(providerItems(o.configured));
    for (;;) {
      term.draw(() => providersScreen(state, o.color, o.envFile, term.columns));
      const r = press(state, await term.key());
      state = r.state;
      if (r.done === "confirm") return checked(state) as Provider[];
      if (r.done) return r.done;
    }
  } finally {
    term.lines();
  }
}

/** Where the server runs, on its own screen; raw mode is over when it returns. */
export async function chooseHost(term: Terminal, o: { color: boolean; envFile: string; here?: Host }): Promise<Host | "quit" | "interrupt"> {
  term.keys();
  try {
    let state = choice(hostOptions(o.here), o.here ?? "later");
    for (;;) {
      term.draw(() => hostScreen(state, o.color, o.envFile));
      const r = pick(state, await term.key());
      state = r.state;
      if (r.done === "confirm") return chosen(state) as Host;
      if (r.done) return r.done;
    }
  } finally {
    term.lines();
  }
}

/** The apps to add the client to, from those found; none is an answer too. Raw mode is over when it returns. */
export async function chooseApps(term: Terminal, apps: readonly App[], o: { color: boolean }): Promise<App[] | "quit" | "interrupt"> {
  term.keys();
  try {
    let state: Checklist = { ...checklist(appItems(apps)), allowNone: true };
    for (;;) {
      term.draw(() => appsScreen(state, o.color, term.columns));
      const r = press(state, await term.key());
      state = r.state;
      if (r.done === "confirm") {
        const ids = checked(state);
        return apps.filter((a) => ids.includes(`${a.kind}:${a.dir}`));
      }
      if (r.done) return r.done;
    }
  } finally {
    term.lines();
  }
}
