/**
 * A Postgres connection for the command line (`direct-auth migrate`), with nothing but Node: the wire protocol's
 * simple queries, SCRAM-SHA-256 (or MD5) passwords, and TLS when the server offers it. Not for the server, which
 * takes whatever driver the app already uses.
 *
 * `sslmode` in the URL as libpq reads it: `disable`, `prefer` (TLS when the server has it), `require` (TLS or
 * nothing), `verify-ca` (TLS with the certificate's chain checked against `sslrootcert`), `verify-full` (the chain
 * and the host's name). `sslrootcert` is a CA file, such as the one Supabase gives under Database Settings › SSL
 * Configuration, or `system` for the system's CAs. With no sslmode given: `verify-full` when there is an
 * `sslrootcert`, `require` for a database elsewhere (what moves is password hashes: no one on the way may turn TLS
 * off), `prefer` on this machine.
 *
 * Who is at the other end is proven one of two ways, and nothing is sent or believed until it is:
 *
 *   - the certificate, checked strongly: `verify-full`, or `verify-ca` against a CA file of its own (any certificate
 *     the system's CAs signed, for any name, would pass `verify-ca` with `system`, so that one doesn't count);
 *   - or SCRAM bound to the TLS channel (SCRAM-SHA-256-PLUS, tls-server-end-point): the server proves it knows the
 *     password for this very connection, so one in between can neither pose as the database nor pass the sign-in
 *     through to it. Without a strongly checked certificate this is required (`channel_binding=require`, the
 *     default then). Supabase's pooler doesn't offer it: give it the CA file (`sslrootcert=prod-ca-2021.crt`), or
 *     use the direct connection. `channel_binding=prefer` or `disable` in the URL goes without, and the connection
 *     says it is open to a server in between.
 *
 * A password sent as it is or as MD5, or none asked for, only goes to this machine's database with TLS not asked
 * for, or to a strongly checked certificate. Until the server says the sign-in is done (AuthenticationOk, after
 * one of those proofs), nothing else it sends is taken: a server that says it is ready without it is refused.
 */

import { connect as netConnect, type Socket } from "node:net";
import { connect as tlsConnect, type TLSSocket } from "node:tls";
import { readFileSync } from "node:fs";
import { createHash, createHmac, pbkdf2Sync, randomBytes } from "node:crypto";

export interface PgResult {
  rows: Record<string, string | null>[];
  /** Each statement's tag (`INSERT 0 3`), in order. */
  commands: string[];
  /** What `raise notice` said, in order. */
  notices: string[];
}

export class PgError extends Error {
  override name = "PgError";
  code: string;
  constructor(message: string, code: string) {
    super(message);
    this.code = code;
  }
}

export interface PgConnection {
  query(text: string): Promise<PgResult>;
  close(): Promise<void>;
  /** How the connection is protected, for saying so. */
  security: { tls: boolean; verified: boolean; channelBound: boolean; summary: string };
}

/** The most SCRAM iterations a server may ask for: past this it is a way to keep this tool busy, not a password. */
export const MAX_SCRAM_ITERATIONS = 1_000_000;

/** The parts of a database URL, and the URL with its password hidden (for saying which database). */
export function parseDatabaseUrl(url: string) {
  const u = new URL(url);
  if (u.protocol !== "postgres:" && u.protocol !== "postgresql:") throw new Error("not a postgres:// URL");
  const host = u.hostname.replace(/^\[|\]$/g, "");
  const loopback = host === "localhost" || host === "::1" || /^127\./.test(host);
  const sslrootcert = u.searchParams.get("sslrootcert") ?? undefined;
  const sslmode = u.searchParams.get("sslmode") ?? (sslrootcert ? "verify-full" : loopback ? "prefer" : "require");
  const local = loopback && (sslmode === "disable" || sslmode === "prefer");
  /** The certificate checked well enough to stand for the server: its name too, or a CA of its own. */
  const strong = sslmode === "verify-full" || (sslmode === "verify-ca" && !!sslrootcert && sslrootcert !== "system");
  return {
    host,
    /** This machine's database, with TLS not asked for: the old ways of sending a password are allowed. */
    local,
    strong,
    sslrootcert,
    /** Required unless the other end is proven some other way (this machine, a strongly checked certificate). */
    channelBinding: u.searchParams.get("channel_binding") ?? (local || strong ? "prefer" : "require"),
    port: Number(u.port || 5432),
    user: decodeURIComponent(u.username || "postgres"),
    password: decodeURIComponent(u.password),
    database: decodeURIComponent(u.pathname.slice(1)) || "postgres",
    sslmode,
    shown: `${u.protocol}//${u.username ? `${decodeURIComponent(u.username)}${u.password ? ":•••••" : ""}@` : ""}${u.host}${u.pathname}`,
  };
}

/**
 * SCRAM-SHA-256's client side (RFC 5802, 7677): the final message and the server signature to expect. `gs2` is the
 * header the first message began with (`n,,` none, `y,,` able but not offered, `p=tls-server-end-point,,` bound),
 * and `binding` the channel's bytes when bound (RFC 5929).
 */
export function scramFinal(password: string, clientNonce: string, serverFirst: string, user = "*", gs2 = "n,,", binding?: Uint8Array) {
  const attrs = Object.fromEntries(serverFirst.split(",").map((p) => [p[0], p.slice(2)]));
  const nonce = attrs.r ?? "";
  if (!nonce.startsWith(clientNonce) || nonce.length <= clientNonce.length) throw new Error("SCRAM: the server's nonce doesn't extend ours");
  const iterations = Number(attrs.i);
  if (!Number.isInteger(iterations) || iterations < 1 || iterations > MAX_SCRAM_ITERATIONS) {
    throw new Error(`SCRAM: the server asks for ${attrs.i} iterations (at most ${MAX_SCRAM_ITERATIONS})`);
  }
  if (!attrs.s) throw new Error("SCRAM: the server sent no salt");
  const salted = pbkdf2Sync(password.normalize("NFKC"), Buffer.from(attrs.s, "base64"), iterations, 32, "sha256");
  const clientKey = createHmac("sha256", salted).update("Client Key").digest();
  const storedKey = createHash("sha256").update(clientKey).digest();
  const channel = Buffer.concat([Buffer.from(gs2), binding ? Buffer.from(binding) : Buffer.alloc(0)]).toString("base64");
  const withoutProof = `c=${channel},r=${nonce}`;
  const authMessage = `n=${user},r=${clientNonce},${serverFirst},${withoutProof}`;
  const signature = createHmac("sha256", storedKey).update(authMessage).digest();
  const proof = Buffer.from(clientKey.map((b, i) => b ^ signature[i]!));
  const serverKey = createHmac("sha256", salted).update("Server Key").digest();
  return {
    message: `${withoutProof},p=${proof.toString("base64")}`,
    serverSignature: createHmac("sha256", serverKey).update(authMessage).digest("base64"),
  };
}

function message(type: string, body: Buffer): Buffer {
  const head = Buffer.alloc(5);
  head.write(type, 0, "latin1");
  head.writeInt32BE(body.length + 4, 1);
  return Buffer.concat([head, body]);
}

const cstr = (s: string) => Buffer.concat([Buffer.from(s, "utf8"), Buffer.from([0])]);

/**
 * The hash tls-server-end-point uses for a certificate (RFC 5929): its signature's, or SHA-256 for MD5 and SHA-1.
 * Read from the DER: Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signature }.
 */
export function endPointHash(der: Uint8Array): "sha256" | "sha384" | "sha512" {
  const element = (at: number) => {
    let length = der[at + 1]!;
    let head = 2;
    if (length & 0x80) {
      const n = length & 0x7f;
      length = 0;
      for (let i = 0; i < n; i += 1) length = length * 256 + der[at + 2 + i]!;
      head = 2 + n;
    }
    return { start: at + head, end: at + head + length };
  };
  try {
    const certificate = element(0);
    const tbs = element(certificate.start);
    const algorithm = element(tbs.end);
    const oid = element(algorithm.start);
    const hex = Buffer.from(der.subarray(oid.start, oid.end)).toString("hex");
    return (
      ({
        "2a864886f70d01010c": "sha384", // sha384WithRSAEncryption
        "2a864886f70d01010d": "sha512", // sha512WithRSAEncryption
        "2a8648ce3d040303": "sha384", // ecdsa-with-SHA384
        "2a8648ce3d040304": "sha512", // ecdsa-with-SHA512
      } as Record<string, "sha384" | "sha512">)[hex] ?? "sha256"
    );
  } catch {
    return "sha256";
  }
}

export async function pgConnect(url: string, o: { timeoutMs?: number; local?: boolean } = {}): Promise<PgConnection> {
  const c = parseDatabaseUrl(url);
  const local = o.local ?? c.local;
  const timeout = o.timeoutMs ?? 15_000;
  // Unless the URL says, binding is required wherever nothing else proves the server.
  const channelBinding = new URL(url).searchParams.get("channel_binding") ?? (local || c.strong ? "prefer" : "require");

  let tls: TLSSocket | null = null;
  let verified = false;
  let socket: Socket = await new Promise((resolve, reject) => {
    const s = netConnect({ host: c.host, port: c.port });
    s.setTimeout(timeout, () => s.destroy(new Error(`no answer from ${c.host}:${c.port}`)));
    s.once("connect", () => resolve(s));
    s.once("error", reject);
  });

  if (c.sslmode !== "disable") {
    const req = Buffer.alloc(8);
    req.writeInt32BE(8, 0);
    req.writeInt32BE(80877103, 4);
    socket.write(req);
    const answer: string = await new Promise((resolve, reject) => {
      socket.once("data", (d) => resolve(d.toString("latin1", 0, 1)));
      socket.once("error", reject);
    });
    if (answer === "S") {
      verified = c.sslmode === "verify-full" || c.sslmode === "verify-ca";
      const ca = c.sslrootcert && c.sslrootcert !== "system" ? readFileSync(c.sslrootcert) : undefined;
      const ip = /^[\d.:]+$/.test(c.host);
      tls = await new Promise<TLSSocket>((resolve, reject) => {
        const t = tlsConnect(
          {
            socket,
            ca,
            servername: ip ? undefined : c.host,
            rejectUnauthorized: verified,
            // verify-ca checks the chain and not the name. (Node refuses the key given as undefined.)
            ...(c.sslmode === "verify-ca" ? { checkServerIdentity: () => undefined } : {}),
          },
          () => resolve(t),
        );
        t.once("error", reject);
      });
      socket = tls;
    } else if (c.sslmode === "require" || c.sslmode.startsWith("verify")) {
      socket.destroy();
      throw new Error(`${c.host} doesn't offer TLS, and sslmode=${c.sslmode} asks for it`);
    }
  }

  // Incoming messages, one at a time.
  let buffer = Buffer.alloc(0);
  const waiting: ((m: { type: string; body: Buffer }) => void)[] = [];
  const queued: { type: string; body: Buffer }[] = [];
  let failure: Error | null = null;
  const fails: ((e: Error) => void)[] = [];
  socket.on("data", (d: Buffer) => {
    buffer = Buffer.concat([buffer, d]);
    while (buffer.length >= 5) {
      const length = buffer.readInt32BE(1);
      // The length counts itself: under 4 is no message, and reading on would never end.
      if (length < 4) {
        buffer = Buffer.alloc(0);
        socket.destroy();
        return onFail(new Error("the server sent something that isn't a Postgres message"));
      }
      if (buffer.length < length + 1) break;
      const m = { type: buffer.toString("latin1", 0, 1), body: buffer.subarray(5, length + 1) };
      buffer = buffer.subarray(length + 1);
      const w = waiting.shift();
      if (w) w(m);
      else queued.push(m);
    }
  });
  const onFail = (e: Error) => {
    failure ??= e;
    for (const f of fails.splice(0)) f(e);
  };
  socket.on("error", onFail);
  socket.on("close", () => onFail(new Error("the connection closed")));
  const next = () =>
    new Promise<{ type: string; body: Buffer }>((resolve, reject) => {
      const q = queued.shift();
      if (q) return resolve(q);
      if (failure) return reject(failure);
      waiting.push(resolve);
      fails.push(reject);
    });

  const fields = (body: Buffer) => {
    const out: Record<string, string> = {};
    let at = 0;
    while (at < body.length && body[at] !== 0) {
      const code = String.fromCharCode(body[at]!);
      const end = body.indexOf(0, at + 1);
      out[code] = body.toString("utf8", at + 1, end);
      at = end + 1;
    }
    return out;
  };
  const errorOf = (body: Buffer) => {
    const f = fields(body);
    return new PgError(`${f.M ?? "error"}${f.D ? ` (${f.D})` : ""}${f.H ? ` hint: ${f.H}` : ""}`, f.C ?? "");
  };

  const startup = Buffer.concat([
    Buffer.alloc(4),
    cstr("user"),
    cstr(c.user),
    cstr("database"),
    cstr(c.database),
    cstr("client_encoding"),
    cstr("UTF8"),
    cstr("application_name"),
    cstr("direct-auth"),
    Buffer.from([0]),
  ]);
  startup.writeInt32BE(196608, 0);
  const len = Buffer.alloc(4);
  len.writeInt32BE(startup.length + 4, 0);
  socket.write(Buffer.concat([len, startup]));

  let clientNonce = "";
  let expected = "";
  let gs2 = "n,,";
  let binding: Uint8Array | undefined;
  let scram: "none" | "started" | "proven" = "none";
  const refuse = (why: string): never => {
    socket.destroy();
    throw new Error(why);
  };
  // Without a checked certificate, a server in between could pose as the database: only one that proves it knows
  // the password (SCRAM's signature) is believed, and the password never goes as it is.
  const trusted = () => local || (verified && c.strong);
  let signedIn = false;
  for (;;) {
    const m = await next();
    if (m.type === "E") {
      socket.destroy();
      throw errorOf(m.body);
    }
    if (m.type === "N") continue;
    if (signedIn) {
      // After AuthenticationOk: its settings (S) and key (K), then ready (Z).
      if (m.type === "Z") break;
      if (m.type === "S" || m.type === "K") continue;
      refuse(`the server sent '${m.type}' while starting the session`);
    }
    // Before it, only the sign-in itself: a server that says it's ready, or anything else, hasn't proven a thing.
    if (m.type !== "R") refuse(`${c.host} said '${m.type}' before the sign-in was done (not the database you meant?)`);
    const kind = m.body.readInt32BE(0);
    if (kind === 0) {
      if (scram === "started") refuse("SCRAM: the server said yes without proving it knows the password (not the database you meant?)");
      if (scram === "none" && !trusted()) {
        refuse(`${c.host} let us in without a password, so it proved nothing: check its certificate (sslmode=verify-full with sslrootcert) to connect to it`);
      }
      signedIn = true;
      continue;
    }
    if (signedIn) refuse("the server asked for a password after saying yes");
    if (kind === 3 || kind === 5) {
      if (!trusted()) {
        refuse(`${c.host} asks for the password ${kind === 3 ? "as it is" : "as MD5"}, which a server in between could take: check its certificate (sslmode=verify-full with sslrootcert) to send it`);
      }
    }
    if (kind === 3) socket.write(message("p", cstr(c.password)));
    else if (kind === 5) {
      const salt = m.body.subarray(4, 8);
      const inner = createHash("md5").update(c.password + c.user).digest("hex");
      socket.write(message("p", cstr(`md5${createHash("md5").update(Buffer.concat([Buffer.from(inner), salt])).digest("hex")}`)));
    } else if (kind === 10) {
      if (scram !== "none") refuse("SCRAM: the server started over");
      const mechanisms = m.body.toString("utf8", 4).split("\0");
      const plus = !!tls && mechanisms.includes("SCRAM-SHA-256-PLUS") && channelBinding !== "disable";
      if (!plus && channelBinding === "require") {
        refuse(
          `${c.host} doesn't offer SCRAM bound to the TLS channel (SCRAM-SHA-256-PLUS), so nothing proves it is the database and not one in between. ` +
            "Check its certificate: add sslrootcert=<its CA file> to the URL (Supabase: Database Settings › SSL Configuration, prod-ca-2021.crt), " +
            "or use the direct connection (db.<ref>.supabase.co), which offers it. channel_binding=prefer goes without, knowingly",
        );
      }
      if (!plus && !mechanisms.includes("SCRAM-SHA-256")) refuse("the server asks for a password method this tool doesn't speak");
      let mechanism = "SCRAM-SHA-256";
      if (plus) {
        const der = tls!.getPeerCertificate(false)?.raw;
        if (!der) refuse("TLS: the server showed no certificate to bind to");
        mechanism = "SCRAM-SHA-256-PLUS";
        gs2 = "p=tls-server-end-point,,";
        binding = createHash(endPointHash(der)).update(der).digest();
      } else gs2 = tls && channelBinding !== "disable" ? "y,," : "n,,";
      clientNonce = randomBytes(18).toString("base64");
      const first = Buffer.from(`${gs2}n=*,r=${clientNonce}`);
      const n = Buffer.alloc(4);
      n.writeInt32BE(first.length, 0);
      socket.write(message("p", Buffer.concat([cstr(mechanism), n, first])));
      scram = "started";
    } else if (kind === 11) {
      if (scram !== "started" || expected) refuse("SCRAM: the server's messages came out of order");
      let f: ReturnType<typeof scramFinal>;
      try {
        f = scramFinal(c.password, clientNonce, m.body.toString("utf8", 4), "*", gs2, binding);
      } catch (e) {
        return refuse((e as Error).message);
      }
      expected = f.serverSignature;
      socket.write(message("p", Buffer.from(f.message)));
    } else if (kind === 12) {
      if (scram !== "started" || !expected || m.body.toString("utf8", 4) !== `v=${expected}`) {
        refuse("SCRAM: the server's signature is wrong (not the database you meant?)");
      }
      scram = "proven";
    } else refuse(`the server asks for a password method this tool doesn't speak (${kind})`);
  }
  socket.setTimeout(0);

  let busy = Promise.resolve();
  const channelBound = gs2.startsWith("p=") && scram === "proven";
  const security = {
    tls: !!tls,
    verified,
    channelBound,
    summary: !tls
      ? local
        ? "Without TLS (this machine's database)."
        : "Without TLS, nothing proving the server is the database: a server in between could read and change what is sent."
      : verified && c.strong
        ? "TLS, the certificate checked."
        : channelBound
          ? "TLS, the sign-in bound to it (SCRAM-SHA-256-PLUS): no server in between could pass it through."
          : "TLS, but nothing proving the server is the database (channel_binding off, the certificate not checked by name or its own CA): a server in between could pass the sign-in through. Add sslrootcert=<the CA file> (Supabase: Database Settings › SSL Configuration) to check it.",
  };
  return {
    security,
    query(text: string) {
      const run = busy.then(async () => {
        socket.write(message("Q", cstr(text)));
        const out: PgResult = { rows: [], commands: [], notices: [] };
        let names: string[] = [];
        let error: PgError | null = null;
        for (;;) {
          const m = await next();
          if (m.type === "T") {
            const n = m.body.readInt16BE(0);
            names = [];
            out.rows = [];
            let at = 2;
            for (let i = 0; i < n; i += 1) {
              const end = m.body.indexOf(0, at);
              names.push(m.body.toString("utf8", at, end));
              at = end + 1 + 18;
            }
          } else if (m.type === "D") {
            const n = m.body.readInt16BE(0);
            const row: Record<string, string | null> = {};
            let at = 2;
            for (let i = 0; i < n; i += 1) {
              const l = m.body.readInt32BE(at);
              at += 4;
              row[names[i]!] = l < 0 ? null : m.body.toString("utf8", at, at + l);
              if (l > 0) at += l;
            }
            out.rows.push(row);
          } else if (m.type === "C") out.commands.push(m.body.toString("utf8", 0, m.body.length - 1));
          else if (m.type === "N") out.notices.push(fields(m.body).M ?? "");
          else if (m.type === "E") error = errorOf(m.body);
          else if (m.type === "Z") break;
        }
        if (error) throw Object.assign(error, { notices: out.notices });
        return out;
      });
      busy = run.then(
        () => undefined,
        () => undefined,
      );
      return run;
    },
    async close() {
      try {
        socket.write(message("X", Buffer.alloc(0)));
      } catch {
        /* already gone */
      }
      socket.end();
    },
  };
}
