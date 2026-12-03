/**
 * scrypt (RFC 7914) in plain TypeScript, only to check password hashes moved from elsewhere: Firebase Auth's modified
 * scrypt and Better Auth's scrypt. WebCrypto has no scrypt; PBKDF2-HMAC-SHA256, which scrypt starts and ends with, is
 * WebCrypto's. The memory-hard middle gives way to other requests every few milliseconds, as the bcrypt check does.
 *
 * A check is 16 MB and about 50 to 100 ms of CPU for Firebase's defaults (N = 2^14, r = 8), 32 MB for Better Auth's
 * (N = 2^14, r = 16): on Workers that needs the paid plan, like bcrypt. The hash is made PBKDF2 at that first sign-in.
 */

import { utf8 } from "./base64.ts";

const pause = () =>
  new Promise<void>((resolve) => {
    const g = globalThis as { setImmediate?: (f: () => void) => unknown };
    if (typeof g.setImmediate === "function") g.setImmediate(resolve);
    else setTimeout(resolve, 0);
  });

async function pbkdf2(password: Uint8Array, salt: Uint8Array, bytes: number): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey("raw", password as BufferSource, "PBKDF2", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: salt as BufferSource, iterations: 1 }, key, bytes * 8));
}

const rotl = (a: number, b: number) => (a << b) | (a >>> (32 - b));

/** Salsa20/8 of `b` (16 words at `bi`), in place, xored with `x` first (BlockMix's step). */
function salsaXor(b: Uint32Array, bi: number, x: Uint32Array, xi: number, out: Uint32Array, oi: number) {
  let j0 = b[bi]! ^ x[xi]!, j1 = b[bi + 1]! ^ x[xi + 1]!, j2 = b[bi + 2]! ^ x[xi + 2]!, j3 = b[bi + 3]! ^ x[xi + 3]!;
  let j4 = b[bi + 4]! ^ x[xi + 4]!, j5 = b[bi + 5]! ^ x[xi + 5]!, j6 = b[bi + 6]! ^ x[xi + 6]!, j7 = b[bi + 7]! ^ x[xi + 7]!;
  let j8 = b[bi + 8]! ^ x[xi + 8]!, j9 = b[bi + 9]! ^ x[xi + 9]!, j10 = b[bi + 10]! ^ x[xi + 10]!, j11 = b[bi + 11]! ^ x[xi + 11]!;
  let j12 = b[bi + 12]! ^ x[xi + 12]!, j13 = b[bi + 13]! ^ x[xi + 13]!, j14 = b[bi + 14]! ^ x[xi + 14]!, j15 = b[bi + 15]! ^ x[xi + 15]!;
  let x0 = j0, x1 = j1, x2 = j2, x3 = j3, x4 = j4, x5 = j5, x6 = j6, x7 = j7;
  let x8 = j8, x9 = j9, x10 = j10, x11 = j11, x12 = j12, x13 = j13, x14 = j14, x15 = j15;
  for (let i = 0; i < 8; i += 2) {
    x4 ^= rotl((x0 + x12) | 0, 7); x8 ^= rotl((x4 + x0) | 0, 9);
    x12 ^= rotl((x8 + x4) | 0, 13); x0 ^= rotl((x12 + x8) | 0, 18);
    x9 ^= rotl((x5 + x1) | 0, 7); x13 ^= rotl((x9 + x5) | 0, 9);
    x1 ^= rotl((x13 + x9) | 0, 13); x5 ^= rotl((x1 + x13) | 0, 18);
    x14 ^= rotl((x10 + x6) | 0, 7); x2 ^= rotl((x14 + x10) | 0, 9);
    x6 ^= rotl((x2 + x14) | 0, 13); x10 ^= rotl((x6 + x2) | 0, 18);
    x3 ^= rotl((x15 + x11) | 0, 7); x7 ^= rotl((x3 + x15) | 0, 9);
    x11 ^= rotl((x7 + x3) | 0, 13); x15 ^= rotl((x11 + x7) | 0, 18);
    x1 ^= rotl((x0 + x3) | 0, 7); x2 ^= rotl((x1 + x0) | 0, 9);
    x3 ^= rotl((x2 + x1) | 0, 13); x0 ^= rotl((x3 + x2) | 0, 18);
    x6 ^= rotl((x5 + x4) | 0, 7); x7 ^= rotl((x6 + x5) | 0, 9);
    x4 ^= rotl((x7 + x6) | 0, 13); x5 ^= rotl((x4 + x7) | 0, 18);
    x11 ^= rotl((x10 + x9) | 0, 7); x8 ^= rotl((x11 + x10) | 0, 9);
    x9 ^= rotl((x8 + x11) | 0, 13); x10 ^= rotl((x9 + x8) | 0, 18);
    x12 ^= rotl((x15 + x14) | 0, 7); x13 ^= rotl((x12 + x15) | 0, 9);
    x14 ^= rotl((x13 + x12) | 0, 13); x15 ^= rotl((x14 + x13) | 0, 18);
  }
  out[oi] = (j0 + x0) | 0; out[oi + 1] = (j1 + x1) | 0; out[oi + 2] = (j2 + x2) | 0; out[oi + 3] = (j3 + x3) | 0;
  out[oi + 4] = (j4 + x4) | 0; out[oi + 5] = (j5 + x5) | 0; out[oi + 6] = (j6 + x6) | 0; out[oi + 7] = (j7 + x7) | 0;
  out[oi + 8] = (j8 + x8) | 0; out[oi + 9] = (j9 + x9) | 0; out[oi + 10] = (j10 + x10) | 0; out[oi + 11] = (j11 + x11) | 0;
  out[oi + 12] = (j12 + x12) | 0; out[oi + 13] = (j13 + x13) | 0; out[oi + 14] = (j14 + x14) | 0; out[oi + 15] = (j15 + x15) | 0;
}

/** BlockMix with Salsa20/8: `input` (2r blocks at `ii`) into `out` (at `oi`), even blocks first, then odd. */
function blockMix(input: Uint32Array, ii: number, out: Uint32Array, oi: number, r: number) {
  let head = oi;
  let tail = oi + 16 * r;
  // X starts as the last block.
  const x = new Uint32Array(16);
  x.set(input.subarray(ii + (2 * r - 1) * 16, ii + 2 * r * 16));
  for (let i = 0; i < 2 * r; i += 1) {
    const target = i % 2 === 0 ? head : tail;
    salsaXor(input, ii + i * 16, x, 0, out, target);
    x.set(out.subarray(target, target + 16));
    if (i % 2 === 0) head += 16;
    else tail += 16;
  }
}

/**
 * A check takes 128 · N · r bytes while it runs: 16 MB for Firebase's usual parameters, 32 MB for Better Auth's. A
 * Worker's isolate has 128 MB, so at most two run at once in one; the others wait their turn.
 */
const AT_ONCE = 2;
let running = 0;
const queue: (() => void)[] = [];

/** How many scrypt computations hold their memory now (at most two). */
export const scryptRunning = () => running;

/** scrypt(password, salt, N, r, p) to `bytes` bytes. */
export async function scrypt(password: Uint8Array, salt: Uint8Array, n: number, r: number, p: number, bytes: number): Promise<Uint8Array> {
  if (n < 2 || (n & (n - 1)) !== 0 || n > 2 ** 20 || r < 1 || r > 32 || p < 1 || p > 16) throw new Error("scrypt: parameters out of range");
  if (running < AT_ONCE) running += 1;
  else await new Promise<void>((go) => queue.push(go)); // handed the slot of one that ends
  try {
    return await mix(password, salt, n, r, p, bytes);
  } finally {
    const next = queue.shift();
    if (next) next();
    else running -= 1;
  }
}

async function mix(password: Uint8Array, salt: Uint8Array, n: number, r: number, p: number, bytes: number): Promise<Uint8Array> {
  const words = 32 * r;
  const b = await pbkdf2(password, salt, p * 128 * r);
  const b32 = new Uint32Array(p * words);
  for (let i = 0; i < b32.length; i += 1) b32[i] = b[i * 4]! | (b[i * 4 + 1]! << 8) | (b[i * 4 + 2]! << 16) | (b[i * 4 + 3]! << 24);
  const v = new Uint32Array(n * words);
  const t = new Uint32Array(words);
  // Gives way roughly every few milliseconds.
  const every = Math.max(1, Math.floor(16384 / r));
  for (let k = 0; k < p; k += 1) {
    const x = b32.subarray(k * words, (k + 1) * words);
    v.set(x, 0);
    for (let i = 0; i < n - 1; i += 1) {
      blockMix(v, i * words, v, (i + 1) * words, r);
      if (i % every === every - 1) await pause();
    }
    blockMix(v, (n - 1) * words, x, 0, r);
    for (let i = 0; i < n; i += 1) {
      const j = x[words - 16]! & (n - 1);
      for (let w = 0; w < words; w += 1) t[w] = x[w]! ^ v[j * words + w]!;
      blockMix(t, 0, x, 0, r);
      if (i % every === every - 1) await pause();
    }
  }
  const out = new Uint8Array(b32.length * 4);
  for (let i = 0; i < b32.length; i += 1) {
    out[i * 4] = b32[i]! & 255;
    out[i * 4 + 1] = (b32[i]! >>> 8) & 255;
    out[i * 4 + 2] = (b32[i]! >>> 16) & 255;
    out[i * 4 + 3] = (b32[i]! >>> 24) & 255;
  }
  return pbkdf2(password, out, bytes);
}

/**
 * Firebase Auth's modified scrypt: scrypt(password, salt ‖ salt separator, N = 2^memCost, r = rounds, p = 1, 64
 * bytes); its first 32 bytes are an AES-256 key, and the hash is the project's signer key encrypted with it in CTR
 * mode from a zero counter.
 */
export async function firebaseScrypt(password: string, o: { salt: Uint8Array; saltSeparator: Uint8Array; signerKey: Uint8Array; rounds: number; memCost: number }): Promise<Uint8Array> {
  const salt = new Uint8Array(o.salt.length + o.saltSeparator.length);
  salt.set(o.salt);
  salt.set(o.saltSeparator, o.salt.length);
  const dk = await scrypt(utf8(password), salt, 2 ** o.memCost, o.rounds, 1, 64);
  const key = await crypto.subtle.importKey("raw", dk.slice(0, 32) as BufferSource, "AES-CTR", false, ["encrypt"]);
  return new Uint8Array(await crypto.subtle.encrypt({ name: "AES-CTR", counter: new Uint8Array(16) as BufferSource, length: 64 }, key, o.signerKey as BufferSource));
}

/** Better Auth's scrypt: the password NFKC, the salt the hex text itself, N = 16384, r = 16, p = 1, 64 bytes. */
export async function betterAuthScrypt(password: string, saltHex: string): Promise<Uint8Array> {
  return scrypt(utf8(password.normalize("NFKC")), utf8(saltHex), 16384, 16, 1, 64);
}
