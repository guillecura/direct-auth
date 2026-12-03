/**
 * Passkeys (WebAuthn), checked with WebCrypto: registering one for a signed-in user, and signing in with one. The
 * options and answers are WebAuthn's JSON forms (base64url), which browsers (`PublicKeyCredential.parseCreationOptionsFromJSON`,
 * `toJSON()`), Android's Credential Manager and the iOS client all speak.
 *
 * Attestation is not asked for (`none`): a passkey is trusted as the key the user's device made, which is what
 * sites do. What is checked: the challenge (once, five minutes), the origin, the relying party's ID hash, the user
 * present flag (and verified, when asked), the signature, and the counter when the authenticator keeps one.
 */

import { b64url, concat, fromBase64, fromUtf8, utf8, type Bytes } from "./base64.ts";
import { num, type Sql } from "./db/sql.ts";
import { randomToken } from "./crypto.ts";

export interface PasskeyOptions {
  /** The relying party's ID: the site's domain (`example.com`), the one the apps' associated domains name too. */
  rpId: string;
  /** The name a device shows (`Example`). */
  rpName: string;
  /**
   * The origins an answer may come from: `https://example.com` for the site and the iOS app (iOS gives the RP ID's
   * origin), `android:apk-key-hash:<base64url SHA-256 of the signing certificate>` for each Android app. Defaults to
   * `https://<rpId>`.
   */
  origins?: readonly string[];
  /** `required` refuses a passkey used without a fingerprint, face or PIN (`preferred`). */
  userVerification?: "required" | "preferred";
}

const FIVE_MINUTES = 5 * 60_000;

// --- CBOR, only as much as WebAuthn uses: maps, arrays, integers, byte and text strings, booleans ---

class Reader {
  at = 0;
  readonly bytes: Uint8Array;
  constructor(bytes: Uint8Array) {
    this.bytes = bytes;
  }
  private byte() {
    if (this.at >= this.bytes.length) throw new Error("cbor: ran out");
    return this.bytes[this.at++]!;
  }
  private length(info: number): number {
    if (info < 24) return info;
    if (info === 24) return this.byte();
    if (info === 25) return (this.byte() << 8) | this.byte();
    if (info === 26) return ((this.byte() << 24) >>> 0) + ((this.byte() << 16) | (this.byte() << 8) | this.byte());
    throw new Error("cbor: length too long");
  }
  read(): unknown {
    const head = this.byte();
    const major = head >> 5;
    const info = head & 31;
    switch (major) {
      case 0:
        return this.length(info);
      case 1:
        return -1 - this.length(info);
      case 2: {
        const n = this.length(info);
        const out = this.bytes.slice(this.at, this.at + n);
        if (out.length !== n) throw new Error("cbor: ran out");
        this.at += n;
        return out;
      }
      case 3: {
        const n = this.length(info);
        const out = fromUtf8(this.bytes.subarray(this.at, this.at + n));
        this.at += n;
        return out;
      }
      case 4:
        return Array.from({ length: this.length(info) }, () => this.read());
      case 5: {
        const map = new Map<unknown, unknown>();
        const n = this.length(info);
        for (let i = 0; i < n; i += 1) map.set(this.read(), this.read());
        return map;
      }
      case 7:
        if (info === 20) return false;
        if (info === 21) return true;
        if (info === 22) return null;
        throw new Error("cbor: unsupported simple value");
      default:
        throw new Error("cbor: unsupported type");
    }
  }
}

export function decodeCbor(bytes: Uint8Array): { value: unknown; length: number } {
  const r = new Reader(bytes);
  const value = r.read();
  return { value, length: r.at };
}

// --- authenticator data ---

interface AuthData {
  rpIdHash: Uint8Array;
  flags: number;
  signCount: number;
  credentialId?: Uint8Array;
  publicKey?: Map<unknown, unknown>;
}

function parseAuthData(data: Uint8Array): AuthData {
  if (data.length < 37) throw new Error("authenticator data too short");
  const flags = data[32]!;
  const signCount = new DataView(data.buffer, data.byteOffset + 33, 4).getUint32(0);
  const out: AuthData = { rpIdHash: data.slice(0, 32), flags, signCount };
  if (flags & 0x40) {
    let at = 37 + 16;
    const idLength = (data[at]! << 8) | data[at + 1]!;
    at += 2;
    out.credentialId = data.slice(at, at + idLength);
    at += idLength;
    const { value } = decodeCbor(data.subarray(at));
    if (!(value instanceof Map)) throw new Error("credential public key is not a map");
    out.publicKey = value;
  }
  return out;
}

/** A COSE key as the JWK WebCrypto imports, and its algorithm: ES256 (-7) or RS256 (-257). */
export function coseToJwk(cose: Map<unknown, unknown>): { jwk: JsonWebKey; alg: -7 | -257 } {
  const kty = cose.get(1);
  const alg = cose.get(3);
  if (kty === 2 && alg === -7 && cose.get(-1) === 1) {
    return {
      jwk: { kty: "EC", crv: "P-256", x: b64url(cose.get(-2) as Uint8Array), y: b64url(cose.get(-3) as Uint8Array) },
      alg: -7,
    };
  }
  if (kty === 3 && alg === -257) {
    return { jwk: { kty: "RSA", n: b64url(cose.get(-1) as Uint8Array), e: b64url(cose.get(-2) as Uint8Array) }, alg: -257 };
  }
  throw new Error("unsupported passkey algorithm");
}

/** An ECDSA signature from DER (what authenticators give) to r and s side by side (what WebCrypto checks). */
export function derToRaw(der: Uint8Array): Bytes {
  if (der[0] !== 0x30) throw new Error("not a DER signature");
  let at = 2;
  if (der[1]! & 0x80) at = 2 + (der[1]! & 0x7f);
  const part = () => {
    if (der[at] !== 0x02) throw new Error("not a DER integer");
    const n = der[at + 1]!;
    let v = der.subarray(at + 2, at + 2 + n);
    at += 2 + n;
    while (v.length > 32 && v[0] === 0) v = v.subarray(1);
    const out = new Uint8Array(32);
    out.set(v, 32 - v.length);
    return out;
  };
  return concat(part(), part());
}

const ALG = {
  [-7]: { import: { name: "ECDSA", namedCurve: "P-256" }, verify: { name: "ECDSA", hash: "SHA-256" } },
  [-257]: { import: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, verify: { name: "RSASSA-PKCS1-v1_5" } },
} as const;

const sha256 = async (b: Uint8Array) => new Uint8Array(await crypto.subtle.digest("SHA-256", b as BufferSource));

function equal(a: Uint8Array, b: Uint8Array) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i += 1) d |= a[i]! ^ b[i]!;
  return d === 0;
}

function bytesOf(v: unknown): Bytes | null {
  if (typeof v !== "string" || !/^[A-Za-z0-9_-]*={0,2}$/.test(v)) return null;
  try {
    return fromBase64(v);
  } catch {
    return null;
  }
}

export type PasskeyFailure =
  | "passkey_bad_request"
  | "passkey_challenge"
  | "passkey_origin"
  | "passkey_rp"
  | "passkey_user_presence"
  | "passkey_user_verification"
  | "passkey_unknown"
  | "passkey_signature"
  | "passkey_counter"
  | "passkey_algorithm"
  | "passkey_exists";

export function passkeys(sql: Sql, o: PasskeyOptions) {
  const origins = o.origins?.length ? o.origins : [`https://${o.rpId}`];
  const uv = o.userVerification ?? "preferred";

  const newChallenge = async (kind: "register" | "signin", userId: string | null, now: number) => {
    const id = crypto.randomUUID();
    const challenge = randomToken(32);
    await sql.batch([
      [`delete from {challenges} where expires_at < ?`, [now]],
      [`insert into {challenges} (id, kind, user_id, challenge, expires_at) values (?, ?, ?, ?, ?)`, [id, kind, userId, challenge, now + FIVE_MINUTES]],
    ]);
    return { id, challenge };
  };

  /** Takes the challenge (once: it is deleted whether the answer is good or not). */
  const takeChallenge = async (id: unknown, kind: string, now: number) => {
    if (typeof id !== "string") return null;
    const [row] = await sql.all<{ challenge: string; user_id: string | null; expires_at: unknown }>(
      `select challenge, user_id, expires_at from {challenges} where id = ? and kind = ?`,
      [id, kind],
    );
    if (!row) return null;
    const { changes } = await sql.run(`delete from {challenges} where id = ?`, [id]);
    if (!changes || num(row.expires_at) < now) return null;
    return row;
  };

  /** clientDataJSON's checks, shared by both ceremonies. */
  const checkClient = (raw: Bytes, type: string, challenge: string): PasskeyFailure | null => {
    let client: { type?: string; challenge?: string; origin?: string; crossOrigin?: boolean };
    try {
      client = JSON.parse(fromUtf8(raw));
    } catch {
      return "passkey_bad_request";
    }
    if (client.type !== type) return "passkey_bad_request";
    if (client.challenge?.replace(/=+$/, "") !== challenge) return "passkey_challenge";
    if (!client.origin || !origins.includes(client.origin)) return "passkey_origin";
    return null;
  };

  const checkFlags = async (data: AuthData): Promise<PasskeyFailure | null> => {
    if (!equal(data.rpIdHash, await sha256(utf8(o.rpId)))) return "passkey_rp";
    if (!(data.flags & 0x01)) return "passkey_user_presence";
    if (uv === "required" && !(data.flags & 0x04)) return "passkey_user_verification";
    return null;
  };

  return {
    async registrationOptions(user: { id: string; email: string | null; phone: string | null; name: string | null }, now = Date.now()) {
      const { id, challenge } = await newChallenge("register", user.id, now);
      const existing = await sql.all<{ id: string; transports: string | null }>(`select id, transports from {passkeys} where user_id = ?`, [user.id]);
      const label = user.email ?? user.phone ?? user.name ?? user.id;
      return {
        challengeId: id,
        options: {
          rp: { id: o.rpId, name: o.rpName },
          user: { id: b64url(utf8(user.id)), name: label, displayName: user.name ?? label },
          challenge,
          pubKeyCredParams: [
            { type: "public-key", alg: -7 },
            { type: "public-key", alg: -257 },
          ],
          timeout: FIVE_MINUTES,
          attestation: "none",
          authenticatorSelection: { residentKey: "required", requireResidentKey: true, userVerification: uv },
          excludeCredentials: existing.map((p) => ({
            type: "public-key",
            id: p.id,
            ...(p.transports ? { transports: JSON.parse(p.transports) } : {}),
          })),
        },
      };
    },

    async register(
      userId: string,
      a: { challengeId: unknown; credential: unknown; name?: unknown },
      now = Date.now(),
    ): Promise<{ ok: true; passkey: { id: string; name: string | null; createdAt: number } } | { ok: false; reason: PasskeyFailure }> {
      const c = a.credential as { id?: unknown; type?: unknown; response?: { clientDataJSON?: unknown; attestationObject?: unknown; transports?: unknown } } | null;
      const clientData = bytesOf(c?.response?.clientDataJSON);
      const attestation = bytesOf(c?.response?.attestationObject);
      if (!c || c.type !== "public-key" || !clientData || !attestation) return { ok: false, reason: "passkey_bad_request" };
      const row = await takeChallenge(a.challengeId, "register", now);
      if (!row || row.user_id !== userId) return { ok: false, reason: "passkey_challenge" };
      const clientFailure = checkClient(clientData, "webauthn.create", row.challenge);
      if (clientFailure) return { ok: false, reason: clientFailure };

      let data: AuthData;
      let key: { jwk: JsonWebKey; alg: -7 | -257 };
      try {
        const { value } = decodeCbor(attestation);
        const authData = (value as Map<unknown, unknown>).get("authData");
        if (!(authData instanceof Uint8Array)) return { ok: false, reason: "passkey_bad_request" };
        data = parseAuthData(authData);
        if (!data.credentialId || !data.publicKey) return { ok: false, reason: "passkey_bad_request" };
        key = coseToJwk(data.publicKey);
        await crypto.subtle.importKey("jwk", key.jwk, ALG[key.alg].import, false, ["verify"]);
      } catch {
        return { ok: false, reason: "passkey_algorithm" };
      }
      const flagFailure = await checkFlags(data);
      if (flagFailure) return { ok: false, reason: flagFailure };

      const id = b64url(data.credentialId);
      const transports = Array.isArray(c.response?.transports) ? JSON.stringify(c.response!.transports.filter((t) => typeof t === "string")) : null;
      const name = typeof a.name === "string" && a.name.trim() ? a.name.trim().slice(0, 100) : null;
      try {
        await sql.run(
          `insert into {passkeys} (id, user_id, public_key, alg, sign_count, transports, name, created_at) values (?, ?, ?, ?, ?, ?, ?, ?)`,
          [id, userId, JSON.stringify(key.jwk), key.alg, data.signCount, transports, name, now],
        );
      } catch {
        return { ok: false, reason: "passkey_exists" };
      }
      return { ok: true, passkey: { id, name, createdAt: now } };
    },

    async signInOptions(now = Date.now()) {
      const { id, challenge } = await newChallenge("signin", null, now);
      return { challengeId: id, options: { challenge, rpId: o.rpId, timeout: FIVE_MINUTES, userVerification: uv, allowCredentials: [] } };
    },

    /** The user a passkey answer signs in, when every check holds. */
    async signIn(a: { challengeId: unknown; credential: unknown }, now = Date.now()): Promise<{ ok: true; userId: string } | { ok: false; reason: PasskeyFailure }> {
      const c = a.credential as {
        id?: unknown;
        type?: unknown;
        response?: { clientDataJSON?: unknown; authenticatorData?: unknown; signature?: unknown; userHandle?: unknown };
      } | null;
      const clientData = bytesOf(c?.response?.clientDataJSON);
      const authData = bytesOf(c?.response?.authenticatorData);
      const signature = bytesOf(c?.response?.signature);
      if (!c || c.type !== "public-key" || typeof c.id !== "string" || !clientData || !authData || !signature) {
        return { ok: false, reason: "passkey_bad_request" };
      }
      const row = await takeChallenge(a.challengeId, "signin", now);
      if (!row) return { ok: false, reason: "passkey_challenge" };
      const clientFailure = checkClient(clientData, "webauthn.get", row.challenge);
      if (clientFailure) return { ok: false, reason: clientFailure };

      const id = c.id.replace(/=+$/, "");
      const [stored] = await sql.all<{ user_id: string; public_key: string; alg: unknown; sign_count: unknown }>(
        `select user_id, public_key, alg, sign_count from {passkeys} where id = ?`,
        [id],
      );
      if (!stored) return { ok: false, reason: "passkey_unknown" };
      const handle = bytesOf(c.response?.userHandle);
      if (handle && handle.length && !sameUser(handle, stored.user_id)) return { ok: false, reason: "passkey_unknown" };

      let data: AuthData;
      try {
        data = parseAuthData(authData);
      } catch {
        return { ok: false, reason: "passkey_bad_request" };
      }
      const flagFailure = await checkFlags(data);
      if (flagFailure) return { ok: false, reason: flagFailure };

      // A passkey moved from Supabase Auth keeps its COSE key (`cose:<base64url>`) until its first use here.
      let jwk: JsonWebKey;
      let alg = num(stored.alg) as -7 | -257;
      let moved = false;
      try {
        if (stored.public_key.startsWith("cose:")) {
          const { value } = decodeCbor(fromBase64(stored.public_key.slice(5)));
          if (!(value instanceof Map)) throw new Error("not a COSE key");
          ({ jwk, alg } = coseToJwk(value));
          moved = true;
        } else {
          jwk = JSON.parse(stored.public_key);
        }
      } catch {
        return { ok: false, reason: "passkey_algorithm" };
      }
      if (!ALG[alg]) return { ok: false, reason: "passkey_algorithm" };
      let valid = false;
      try {
        const key = await crypto.subtle.importKey("jwk", jwk, ALG[alg].import, false, ["verify"]);
        const signed = concat(authData, await sha256(clientData));
        valid = await crypto.subtle.verify(ALG[alg].verify, key, alg === -7 ? derToRaw(signature) : signature, signed);
      } catch {
        valid = false;
      }
      if (!valid) return { ok: false, reason: "passkey_signature" };

      // A counter that doesn't go up, when the authenticator keeps one, is a cloned key. Synced passkeys keep 0.
      const before = num(stored.sign_count);
      if ((data.signCount || before) && data.signCount <= before) return { ok: false, reason: "passkey_counter" };
      await sql.run(`update {passkeys} set sign_count = ?, last_used_at = ? where id = ?`, [data.signCount, now, id]);
      if (moved) await sql.run(`update {passkeys} set public_key = ?, alg = ? where id = ?`, [JSON.stringify(jwk), alg, id]);
      return { ok: true, userId: stored.user_id };
    },

    async list(userId: string) {
      const rows = await sql.all<{ id: string; name: string | null; created_at: unknown; last_used_at: unknown }>(
        `select id, name, created_at, last_used_at from {passkeys} where user_id = ? order by created_at`,
        [userId],
      );
      return rows.map((r) => ({ id: r.id, name: r.name, createdAt: num(r.created_at), lastUsedAt: r.last_used_at === null ? null : num(r.last_used_at) }));
    },

    async remove(userId: string, id: string) {
      return (await sql.run(`delete from {passkeys} where id = ? and user_id = ?`, [id, userId])).changes > 0;
    },
  };
}

export type Passkeys = ReturnType<typeof passkeys>;

/**
 * Whether a passkey's user handle names this user. Here, and in Supabase Auth (GoTrue's `WebAuthnID()` is
 * `[]byte(user.ID.String())`, internal/models/user.go), it is the id as text: the UUID's 36 characters. The 16 bytes
 * of the UUID, and the text in capitals, without hyphens or in braces, are taken too: the same id, as other servers
 * register it.
 */
export function sameUser(handle: Uint8Array, userId: string): boolean {
  const hex = (s: string) => s.toLowerCase().replace(/^urn:uuid:/, "").replace(/[{}-]/g, "");
  const want = hex(userId);
  if (!/^[0-9a-f]{32}$/.test(want)) return fromUtf8(handle) === userId;
  if (handle.length === 16) return Array.from(handle, (b) => b.toString(16).padStart(2, "0")).join("") === want;
  return hex(fromUtf8(handle)) === want;
}
