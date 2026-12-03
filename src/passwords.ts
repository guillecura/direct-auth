/**
 * Password hashes. New ones are PBKDF2-SHA256 with WebCrypto (`$pbkdf2-sha256$i=600000$<salt>$<hash>`, base64url,
 * the iteration count inside, so a later default can raise it and old hashes still check). Hashes moved from
 * Supabase Auth, Clerk and Auth0 are bcrypt (`$2a$10$…`), Firebase Auth's its modified scrypt
 * (`$fbscrypt$r=8,m=14$<signer key>$<salt separator>$<salt>$<hash>`, standard base64, the project's parameters with
 * each hash) and Better Auth's scrypt (`$bascrypt$<salt>$<key>`, hex); they are checked here, in plain TypeScript,
 * and replaced with PBKDF2 the first time their owner signs in.
 *
 * Cloudflare Workers caps PBKDF2 at 100,000 iterations, so a hash made there uses that, and a Worker can't check a
 * hash made elsewhere with more. Pick the count for the host that will check the hashes (`passwords.iterations`).
 * A bcrypt check (cost 10, Supabase's) is about 80 ms of plain CPU: more than the Workers free plan's 10 ms a
 * request, so a Worker checking moved hashes needs the paid plan (its limit is seconds). Elsewhere it gives way to
 * other requests as it goes, every few milliseconds.
 */

import { b64url, fromBase64, utf8, type Bytes } from "./base64.ts";
import { betterAuthScrypt, firebaseScrypt } from "./scrypt.ts";

export const DEFAULT_ITERATIONS = 600_000;
export const WORKERS_MAX_ITERATIONS = 100_000;

const onWorkers = () => (globalThis as { navigator?: { userAgent?: string } }).navigator?.userAgent === "Cloudflare-Workers";

/** The most iterations a check here can do: 100,000 on Workers (more throws there), no limit elsewhere. */
export function maxIterations(): number {
  return onWorkers() ? WORKERS_MAX_ITERATIONS : Number.POSITIVE_INFINITY;
}

/** The iteration count new hashes get here: 600,000, or 100,000 on Workers. */
export function defaultIterations(): number {
  return onWorkers() ? WORKERS_MAX_ITERATIONS : DEFAULT_ITERATIONS;
}

async function pbkdf2(password: string, salt: Uint8Array, iterations: number): Promise<Bytes> {
  const key = await crypto.subtle.importKey("raw", utf8(password.normalize("NFKC")), "PBKDF2", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: salt as BufferSource, iterations }, key, 256));
}

function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i += 1) d |= a[i]! ^ b[i]!;
  return d === 0;
}

export async function hashPassword(password: string, iterations = defaultIterations()): Promise<string> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  return `$pbkdf2-sha256$i=${iterations}$${b64url(salt)}$${b64url(await pbkdf2(password, salt, iterations))}`;
}

const PBKDF2 = /^\$pbkdf2-sha256\$i=(\d{1,9})\$([A-Za-z0-9_-]{16,64})\$([A-Za-z0-9_-]{40,90})$/;
const BCRYPT = /^\$2[abxy]\$(\d\d)\$([./A-Za-z0-9]{22})([./A-Za-z0-9]{31})$/;
const B64 = "[A-Za-z0-9+/]+={0,2}";
const FIREBASE = new RegExp(`^\\$fbscrypt\\$r=(\\d{1,2}),m=(\\d{1,2})\\$(${B64})\\$(${B64}|)\\$(${B64}|)\\$(${B64})$`);
const BETTER_AUTH = /^\$bascrypt\$([0-9a-f]{2,128})\$([0-9a-f]{128})$/;
const std64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

/** What kind of moved hash `stored` is: `bcrypt`, `firebase` or `better-auth`; null for PBKDF2 or anything else. */
export function movedKind(stored: string): "bcrypt" | "firebase" | "better-auth" | null {
  return BCRYPT.test(stored) ? "bcrypt" : FIREBASE.test(stored) ? "firebase" : BETTER_AUTH.test(stored) ? "better-auth" : null;
}

/** Firebase's parameters in a moved hash (the same for a whole project), for checks that have no hash to check. */
export function firebaseParams(stored: string): { rounds: number; memCost: number } | null {
  const f = FIREBASE.exec(stored);
  const rounds = Number(f?.[1]), memCost = Number(f?.[2]);
  return f && rounds >= 1 && rounds <= 8 && memCost >= 1 && memCost <= 14 ? { rounds, memCost } : null;
}

/**
 * Whether `password` is the one `stored` was made from. `rehash` is true when the hash should be replaced (a bcrypt
 * one, or fewer iterations than `iterations`). A hash this code can't read is simply not a match.
 */
export async function verifyPassword(password: string, stored: string, iterations = defaultIterations()): Promise<{ ok: boolean; rehash: boolean }> {
  const p = PBKDF2.exec(stored);
  if (p) {
    const n = Number(p[1]);
    if (n < 1) return { ok: false, rehash: false };
    // More than a Worker can do: not a match, after the most it can do (as long as a check of a missing account).
    if (n > maxIterations()) {
      await pbkdf2(password, new Uint8Array(16), maxIterations());
      return { ok: false, rehash: false };
    }
    const ok = equalBytes(await pbkdf2(password, fromBase64(p[2]!), n), fromBase64(p[3]!));
    // Fewer iterations, or more, than now: remade with today's count, so every check costs the same.
    return { ok, rehash: ok && n !== iterations };
  }
  const b = BCRYPT.exec(stored);
  if (b) {
    const cost = Number(b[1]);
    if (cost < 4 || cost > 16) return { ok: false, rehash: false };
    const ok = equalBytes(utf8(await bcryptAsync(password, cost, decodeBcrypt64(b[2]!, 16))), utf8(b[3]!));
    return { ok, rehash: ok };
  }
  const f = FIREBASE.exec(stored);
  if (f) {
    const rounds = Number(f[1]);
    const memCost = Number(f[2]);
    // Firebase's own range: a hash claiming more is no match, and costs no more than the most Firebase uses.
    if (rounds < 1 || rounds > 8 || memCost < 1 || memCost > 14) return { ok: false, rehash: false };
    let parts: Uint8Array[];
    try {
      parts = [f[3]!, f[4]!, f[5]!, f[6]!].map(std64);
    } catch {
      // Base64 that doesn't decode: no match, as for a hash this code can't read.
      return { ok: false, rehash: false };
    }
    const [signerKey, saltSeparator, salt, hash] = parts as [Uint8Array, Uint8Array, Uint8Array, Uint8Array];
    const ok = equalBytes(await firebaseScrypt(password, { rounds, memCost, signerKey, saltSeparator, salt }), hash);
    return { ok, rehash: ok };
  }
  const a = BETTER_AUTH.exec(stored);
  if (a) {
    const key = await betterAuthScrypt(password, a[1]!);
    const ok = equalBytes(utf8([...key].map((x) => x.toString(16).padStart(2, "0")).join("")), utf8(a[2]!));
    return { ok, rehash: ok };
  }
  return { ok: false, rehash: false };
}

/** The work a check does when there is no hash to check against, so a missing account takes as long as a wrong password. */
export async function burnPassword(password: string, iterations = defaultIterations()): Promise<void> {
  await pbkdf2(password, new Uint8Array(16), Math.min(iterations, maxIterations()));
}

/** The work of checking a bcrypt hash of `cost`, done when there is none to check: see `burnPassword`. */
export async function burnBcrypt(password: string, cost = 10): Promise<void> {
  if (cost >= 4 && cost <= 16) await bcryptAsync(password, cost, new Uint8Array(16));
}

/** The work of checking a Firebase hash with these parameters, or a Better Auth one, done when there is none to check. */
export async function burnScrypt(password: string, kind: "firebase" | "better-auth", p = { rounds: 8, memCost: 14 }): Promise<void> {
  if (kind === "better-auth") await betterAuthScrypt(password, "00");
  else await firebaseScrypt(password, { ...p, salt: new Uint8Array(16), saltSeparator: new Uint8Array(1), signerKey: new Uint8Array(64) });
}

/** The cost of a bcrypt hash (10 in `$2a$10$…`), or null for another kind. */
export function bcryptCost(stored: string): number | null {
  const b = BCRYPT.exec(stored);
  return b ? Number(b[1]) : null;
}

/** The iteration count of a PBKDF2 hash, or null for another kind. */
export function pbkdf2Iterations(stored: string): number | null {
  const p = PBKDF2.exec(stored);
  return p ? Number(p[1]) : null;
}

/** PBKDF2 work on top of a check that did `done` iterations, so it costs `target` in all. */
export async function topUp(password: string, done: number, target: number): Promise<void> {
  const cap = maxIterations();
  if (Math.min(target, cap) > Math.min(done, cap)) await pbkdf2(password, new Uint8Array(16), Math.min(target, cap) - Math.min(done, cap));
}

// The next turn of the event loop, so a long bcrypt check lets other requests through.
const pause = () =>
  new Promise<void>((resolve) => {
    const g = globalThis as { setImmediate?: (f: () => void) => unknown };
    if (typeof g.setImmediate === "function") g.setImmediate(resolve);
    else setTimeout(resolve, 0);
  });

async function bcryptAsync(password: string, cost: number, salt: Uint8Array): Promise<string> {
  const steps = bcryptSteps(password, cost, salt);
  for (;;) {
    const step = steps.next();
    if (step.done) return step.value;
    await pause();
  }
}

// --- bcrypt, only to check hashes moved from elsewhere (Supabase Auth's are `$2a$10$`) ---

const BCRYPT_ALPHABET = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

function decodeBcrypt64(text: string, length: number): Uint8Array {
  const out = new Uint8Array(length);
  let bits = 0;
  let value = 0;
  let at = 0;
  for (const ch of text) {
    const v = BCRYPT_ALPHABET.indexOf(ch);
    if (v < 0) throw new Error("bcrypt: bad character");
    value = (value << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      if (at < length) out[at++] = (value >> bits) & 0xff;
    }
  }
  return out;
}

function encodeBcrypt64(bytes: Uint8Array): string {
  let out = "";
  let bits = 0;
  let value = 0;
  for (const byte of bytes) {
    value = ((value << 8) | byte) & 0xffffff;
    bits += 8;
    while (bits >= 6) {
      bits -= 6;
      out += BCRYPT_ALPHABET[(value >> bits) & 63];
    }
  }
  if (bits > 0) out += BCRYPT_ALPHABET[(value << (6 - bits)) & 63];
  return out;
}

/**
 * Blowfish's initial P-array and S-boxes are the hexadecimal digits of pi: 1,042 words, worked out once (Machin's
 * formula over BigInt) rather than pasted in.
 */
let PI_WORDS: Uint32Array | null = null;
function piWords(): Uint32Array {
  if (PI_WORDS) return PI_WORDS;
  const words = 18 + 4 * 256;
  const bits = BigInt(words * 32 + 64);
  const one = 1n << bits;
  const atanInv = (x: bigint) => {
    let sum = 0n;
    let term = one / x;
    const x2 = x * x;
    for (let k = 1n; term !== 0n; k += 2n) {
      sum += (k & 2n ? -term : term) / k;
      term /= x2;
    }
    return sum;
  };
  const pi = 16n * atanInv(5n) - 4n * atanInv(239n);
  // The fraction's first `words * 32` bits, below the leading 3.
  const fraction = (pi - (3n << bits)) >> 64n;
  const out = new Uint32Array(words);
  for (let i = 0; i < words; i += 1) out[i] = Number((fraction >> BigInt((words - 1 - i) * 32)) & 0xffffffffn);
  PI_WORDS = out;
  return out;
}

/** The 31 characters of a bcrypt hash after its salt. */
function bcrypt(password: string, cost: number, salt: Uint8Array): string {
  const steps = bcryptSteps(password, cost, salt);
  for (;;) {
    const step = steps.next();
    if (step.done) return step.value;
  }
}

/** bcrypt, stopping every 32 rounds (a few milliseconds) so the caller can let others run. */
function* bcryptSteps(password: string, cost: number, salt: Uint8Array): Generator<void, string> {
  const init = piWords();
  const P = Int32Array.from(init.subarray(0, 18));
  const S = Int32Array.from(init.subarray(18));
  // The key: the password's bytes with a NUL after them, at most 72 bytes.
  const pw = utf8(password);
  const key = new Uint8Array(Math.min(pw.length + 1, 72));
  key.set(pw.subarray(0, key.length));

  const lr = new Int32Array(2);
  const encrypt = () => {
    let l = lr[0]!;
    let r = lr[1]!;
    for (let i = 0; i < 16; i += 2) {
      l ^= P[i]!;
      r ^= (((S[l >>> 24]! + S[256 | ((l >>> 16) & 255)]!) ^ S[512 | ((l >>> 8) & 255)]!) + S[768 | (l & 255)]!) | 0;
      r ^= P[i + 1]!;
      l ^= (((S[r >>> 24]! + S[256 | ((r >>> 16) & 255)]!) ^ S[512 | ((r >>> 8) & 255)]!) + S[768 | (r & 255)]!) | 0;
    }
    lr[0] = r ^ P[17]!;
    lr[1] = l ^ P[16]!;
  };

  const stream = (data: Uint8Array, at: { i: number }) => {
    let w = 0;
    for (let k = 0; k < 4; k += 1) {
      w = (w << 8) | data[at.i]!;
      at.i = (at.i + 1) % data.length;
    }
    return w;
  };

  const expand = (data: Uint8Array, salted: Uint8Array | null) => {
    const k = { i: 0 };
    for (let i = 0; i < 18; i += 1) P[i] = P[i]! ^ stream(data, k);
    const s = { i: 0 };
    lr[0] = 0;
    lr[1] = 0;
    const next = () => {
      if (salted) {
        lr[0] = lr[0]! ^ stream(salted, s);
        lr[1] = lr[1]! ^ stream(salted, s);
      }
      encrypt();
    };
    for (let i = 0; i < 18; i += 2) {
      next();
      P[i] = lr[0]!;
      P[i + 1] = lr[1]!;
    }
    for (let i = 0; i < 1024; i += 2) {
      next();
      S[i] = lr[0]!;
      S[i + 1] = lr[1]!;
    }
  };

  expand(key, salt);
  for (let n = 0, rounds = 2 ** cost; n < rounds; n += 1) {
    expand(key, null);
    expand(salt, null);
    if ((n & 31) === 31) yield;
  }

  const text = utf8("OrpheanBeholderScryDoubt");
  const c = new Int32Array(6);
  for (let i = 0; i < 6; i += 1) c[i] = (text[i * 4]! << 24) | (text[i * 4 + 1]! << 16) | (text[i * 4 + 2]! << 8) | text[i * 4 + 3]!;
  for (let n = 0; n < 64; n += 1) {
    for (let i = 0; i < 6; i += 2) {
      lr[0] = c[i]!;
      lr[1] = c[i + 1]!;
      encrypt();
      c[i] = lr[0]!;
      c[i + 1] = lr[1]!;
    }
  }
  const out = new Uint8Array(24);
  for (let i = 0; i < 6; i += 1) {
    out[i * 4] = c[i]! >>> 24;
    out[i * 4 + 1] = (c[i]! >>> 16) & 255;
    out[i * 4 + 2] = (c[i]! >>> 8) & 255;
    out[i * 4 + 3] = c[i]! & 255;
  }
  return encodeBcrypt64(out.subarray(0, 23));
}

/** A bcrypt hash of `password`, for tests and tools (new hashes here are PBKDF2). */
export function bcryptHash(password: string, cost = 10, salt = crypto.getRandomValues(new Uint8Array(16))): string {
  return `$2b$${String(cost).padStart(2, "0")}$${encodeBcrypt64(salt).slice(0, 22)}${bcrypt(password, cost, salt)}`;
}
