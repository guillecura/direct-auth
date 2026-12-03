/** A software authenticator, to make the answers a device would give: CBOR, authenticator data, DER signatures. */

import { b64url, concat, utf8 } from "../src/base64.ts";

function head(major: number, n: number): Uint8Array {
  if (n < 24) return new Uint8Array([(major << 5) | n]);
  if (n < 256) return new Uint8Array([(major << 5) | 24, n]);
  return new Uint8Array([(major << 5) | 25, n >> 8, n & 255]);
}

export function cbor(v: unknown): Uint8Array {
  if (typeof v === "number") return v >= 0 ? head(0, v) : head(1, -1 - v);
  if (typeof v === "string") {
    const b = utf8(v);
    return concat(head(3, b.length), b);
  }
  if (v instanceof Uint8Array) return concat(head(2, v.length), v);
  if (v instanceof Map) return concat(head(5, v.size), ...[...v].flatMap(([k, x]) => [cbor(k), cbor(x)]));
  throw new Error("test cbor: unsupported");
}

const sha256 = async (b: Uint8Array) => new Uint8Array(await crypto.subtle.digest("SHA-256", b as BufferSource));
const b64 = (s: string) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(s.length / 4) * 4, "=")), (c) => c.charCodeAt(0));

/** r||s (WebCrypto) to DER (what authenticators give). */
function toDer(raw: Uint8Array): Uint8Array {
  const int = (x: Uint8Array) => {
    let i = 0;
    while (i < x.length - 1 && x[i] === 0) i += 1;
    let v = x.subarray(i);
    if (v[0]! & 0x80) v = concat(new Uint8Array([0]), v);
    return concat(new Uint8Array([2, v.length]), v);
  };
  const body = concat(int(raw.subarray(0, 32)), int(raw.subarray(32)));
  return concat(new Uint8Array([0x30, body.length]), body);
}

export async function authenticator(rpId: string, origin: string, o: { counter?: boolean } = {}) {
  const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const credentialId = crypto.getRandomValues(new Uint8Array(16));
  let count = 0;
  const rpHash = await sha256(utf8(rpId));
  const counter = () => {
    if (o.counter) count += 1;
    return new Uint8Array([count >>> 24, (count >> 16) & 255, (count >> 8) & 255, count & 255]);
  };
  let userHandle = "";
  const coseKey = () => cbor(new Map<number, unknown>([[1, 2], [3, -7], [-1, 1], [-2, b64(jwk.x!)], [-3, b64(jwk.y!)]]));
  return {
    credentialId: b64url(credentialId),
    /** The public key as COSE, as Supabase Auth keeps it; and the user handle to answer with, for a key made elsewhere. */
    cose: coseKey,
    owner(handle: string) {
      userHandle = handle;
    },
    async register(options: { challenge: string; user: { id: string } }) {
      userHandle = options.user.id;
      const cose = coseKey();
      const authData = concat(rpHash, new Uint8Array([0x45]), counter(), new Uint8Array(16), new Uint8Array([0, 16]), credentialId, cose);
      const clientDataJSON = utf8(JSON.stringify({ type: "webauthn.create", challenge: options.challenge, origin }));
      return {
        id: b64url(credentialId),
        rawId: b64url(credentialId),
        type: "public-key",
        response: {
          clientDataJSON: b64url(clientDataJSON),
          attestationObject: b64url(cbor(new Map<string, unknown>([["fmt", "none"], ["attStmt", new Map()], ["authData", authData]]))),
          transports: ["internal", "hybrid"],
        },
      };
    },
    async assert(options: { challenge: string }, over: { origin?: string } = {}) {
      const authData = concat(rpHash, new Uint8Array([0x05]), counter());
      const clientDataJSON = utf8(JSON.stringify({ type: "webauthn.get", challenge: options.challenge, origin: over.origin ?? origin }));
      const raw = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, pair.privateKey, concat(authData, await sha256(clientDataJSON))));
      return {
        id: b64url(credentialId),
        rawId: b64url(credentialId),
        type: "public-key",
        response: {
          clientDataJSON: b64url(clientDataJSON),
          authenticatorData: b64url(authData),
          signature: b64url(toDer(raw)),
          userHandle,
        },
      };
    },
  };
}
