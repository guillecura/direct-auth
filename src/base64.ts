/**
 * Bytes, base64 and base64url, with nothing but what every runtime has (`btoa`, `atob`, `TextEncoder`): Node, Deno,
 * Bun, Workers and browsers alike, so the senders run on all of them without a Buffer.
 */

/**
 * Bytes backed by a plain ArrayBuffer. WebCrypto and fetch take ArrayBuffer-backed views, which every array made
 * here is; TypeScript 5.7 and later type a bare `Uint8Array` as possibly SharedArrayBuffer-backed, so the helpers
 * say which kind they return.
 */
export type Bytes = Uint8Array<ArrayBuffer>;

const encoder = new TextEncoder();

export function utf8(text: string): Bytes {
  return encoder.encode(text) as Bytes;
}

export function fromUtf8(bytes: Uint8Array): string {
  return new TextDecoder().decode(bytes);
}

export function concat(...parts: Uint8Array[]): Bytes {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

function binary(bytes: Uint8Array): string {
  // Chunked: String.fromCharCode(...bytes) on a large array overflows the call stack.
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return bin;
}

export function base64(data: Uint8Array | string): string {
  return btoa(binary(typeof data === "string" ? utf8(data) : data));
}

/** base64url without padding, as JWTs, VAPID keys and Web Push subscriptions write it. */
export function b64url(data: Uint8Array | string): string {
  return base64(data).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Either alphabet, padded or not: what a browser hands over is not always one or the other. */
export function fromBase64(text: string): Bytes {
  const b64 = text.trim().replace(/-/g, "+").replace(/_/g, "/").replace(/=+$/, "");
  const bin = atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
}

/** The same decoder under the name the Web Push code reads best with. */
export const fromB64url = fromBase64;
