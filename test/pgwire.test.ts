import { test } from "node:test";
import assert from "node:assert/strict";

import { createServer, type Socket } from "node:net";
import { TLSSocket, createSecureContext } from "node:tls";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash, createHmac, pbkdf2Sync } from "node:crypto";
import { MAX_SCRAM_ITERATIONS, endPointHash, parseDatabaseUrl, pgConnect, scramFinal } from "../src/pgwire.ts";
import { CERT_256, CERT_384, CERT_512, TEST_SERVER_CERT, TEST_SERVER_KEY } from "./certs-fixture.ts";

test("SCRAM-SHA-256 as RFC 7677 works it out", () => {
  const r = scramFinal("pencil", "rOprNGfwEbeRWgbNEkqO", "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096", "user");
  assert.equal(r.message, "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=");
  assert.equal(r.serverSignature, "6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=");
  assert.throws(() => scramFinal("pencil", "abc", "r=xyz,s=AA==,i=1"));
});

test("a database URL's parts, and the URL shown without its password", () => {
  const c = parseDatabaseUrl("postgresql://postgres.ref:p%40ss@aws-0-us-east-1.pooler.supabase.com:6543/postgres?sslmode=require");
  assert.equal(c.user, "postgres.ref");
  assert.equal(c.password, "p@ss");
  assert.equal(c.port, 6543);
  assert.equal(c.sslmode, "require");
  assert.equal(c.shown, "postgresql://postgres.ref:•••••@aws-0-us-east-1.pooler.supabase.com:6543/postgres");
  assert.ok(!c.shown.includes("p@ss") && !c.shown.includes("p%40ss"));
  assert.throws(() => parseDatabaseUrl("mysql://x@y/z"));
});

test("TLS is required for a database elsewhere unless the URL says otherwise; preferred on this machine", () => {
  assert.equal(parseDatabaseUrl("postgresql://postgres:pw@db.ref.supabase.co:5432/postgres").sslmode, "require");
  assert.equal(parseDatabaseUrl("postgresql://postgres:pw@127.0.0.1:54322/postgres").sslmode, "prefer");
  assert.equal(parseDatabaseUrl("postgresql://postgres:pw@localhost/postgres").sslmode, "prefer");
  assert.equal(parseDatabaseUrl("postgresql://postgres:pw@10.0.0.5/postgres?sslmode=disable").sslmode, "disable");
});

// --- A server that speaks just enough of the protocol to answer the way a database, or one posing as it, would.

const msg = (type: string, body: Buffer) => {
  const head = Buffer.alloc(5);
  head.write(type, 0, "latin1");
  head.writeInt32BE(body.length + 4, 1);
  return Buffer.concat([head, body]);
};
const int = (n: number) => {
  const b = Buffer.alloc(4);
  b.writeInt32BE(n);
  return b;
};
const READY = msg("Z", Buffer.from("I"));
const ROW = Buffer.concat([
  msg("T", Buffer.concat([Buffer.from([0, 1]), Buffer.from("x\0"), Buffer.alloc(18)])),
  msg("D", Buffer.concat([Buffer.from([0, 1]), int(2), Buffer.from("ok")])),
  msg("C", Buffer.from("SELECT 1\0")),
  READY,
]);

type Mode = "cleartext" | "md5" | "trust" | "scram-no-final" | "scram-wrong-final" | "scram-huge-i" | "scram" | "ready-at-once" | "sasl-then-ready" | "settings-first";

/**
 * Says no to TLS (or yes, with `tls`, offering SCRAM-SHA-256-PLUS too), then answers the sign-in as `mode` says;
 * `heard` is what the client sent after the startup.
 */
async function fakeServer(t: { after(f: () => void): void }, mode: Mode, password = "pw", tls = false, plus = true) {
  const heard: string[] = [];
  const server = createServer((raw: Socket) => {
    let socket: Socket = raw;
    let stage = "tls";
    let clientFirstBare = "";
    let serverFirst = "";
    const on = (d: Buffer) => {
      if (stage === "tls") {
        if (d.length === 8 && d.readInt32BE(4) === 80877103) {
          if (!tls) return void socket.write("N");
          raw.removeListener("data", on);
          raw.write("S");
          const secure = new TLSSocket(raw, { isServer: true, secureContext: createSecureContext({ cert: TEST_SERVER_CERT, key: TEST_SERVER_KEY }) });
          socket = secure;
          secure.on("data", on);
          stage = "startup";
          return;
        }
        stage = "startup";
      }
      if (stage === "startup") {
        stage = "auth";
        if (mode === "cleartext") return void socket.write(msg("R", int(3)));
        if (mode === "md5") return void socket.write(msg("R", Buffer.concat([int(5), Buffer.from("salt")])));
        if (mode === "trust") return void socket.write(Buffer.concat([msg("R", int(0)), READY]));
        // One posing as the database: ready with no sign-in at all, or its settings before one.
        if (mode === "ready-at-once") return void socket.write(READY);
        if (mode === "settings-first") return void socket.write(Buffer.concat([msg("S", Buffer.from("server_version\x0017\0")), msg("K", Buffer.concat([int(1), int(2)])), READY]));
        return void socket.write(msg("R", Buffer.concat([int(10), Buffer.from(tls && plus ? "SCRAM-SHA-256-PLUS\0SCRAM-SHA-256\0\0" : "SCRAM-SHA-256\0\0")])));
      }
      if (stage === "auth") {
        heard.push(d.subarray(5).toString("latin1"));
        if (mode === "sasl-then-ready") {
          stage = "ready";
          return void socket.write(READY);
        }
        if (mode === "cleartext" || mode === "md5") {
          stage = "ready";
          return void socket.write(Buffer.concat([msg("R", int(0)), READY]));
        }
        // SASLInitialResponse: mechanism\0, length, client-first.
        const body = d.subarray(5);
        const at = body.indexOf(0);
        const first = body.subarray(at + 5).toString("utf8");
        clientFirstBare = first.slice(first.indexOf("n=", 3));
        const nonce = /r=([^,]+)/.exec(first)![1]!;
        serverFirst = `r=${nonce}server,s=${Buffer.from("salty salt").toString("base64")},i=${mode === "scram-huge-i" ? MAX_SCRAM_ITERATIONS + 1 : 4096}`;
        stage = "final";
        return void socket.write(msg("R", Buffer.concat([int(11), Buffer.from(serverFirst)])));
      }
      if (stage === "final") {
        heard.push(d.subarray(5).toString("latin1"));
        stage = "ready";
        if (mode === "scram-no-final") return void socket.write(Buffer.concat([msg("R", int(0)), READY]));
        const clientFinal = d.subarray(5).toString("utf8");
        const withoutProof = clientFinal.slice(0, clientFinal.indexOf(",p="));
        const salted = pbkdf2Sync(password, Buffer.from("salty salt"), 4096, 32, "sha256");
        const serverKey = createHmac("sha256", salted).update("Server Key").digest();
        const signature = createHmac("sha256", serverKey).update(`${clientFirstBare},${serverFirst},${withoutProof}`).digest("base64");
        const v = mode === "scram-wrong-final" ? createHash("sha256").update("nope").digest("base64") : signature;
        return void socket.write(
          Buffer.concat([msg("R", Buffer.concat([int(12), Buffer.from(`v=${v}`)])), msg("R", int(0)), msg("S", Buffer.from("server_version\x0017\0")), msg("K", Buffer.concat([int(1), int(2)])), READY]),
        );
      }
      if (stage === "ready" && d[0] === "Q".charCodeAt(0)) socket.write(ROW);
    };
    raw.on("data", on);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => server.close());
  const port = (server.address() as { port: number }).port;
  return { url: `postgres://postgres:${password}@127.0.0.1:${port}/postgres?sslmode=${tls ? "require" : "prefer"}`, heard };
}

test("a database elsewhere that asks for the password as it is, or as MD5, or for none, is refused before it gets one", async (t) => {
  for (const mode of ["cleartext", "md5", "trust"] as const) {
    const s = await fakeServer(t, mode, "s3cret-db-pass");
    await assert.rejects(pgConnect(s.url, { local: false }), mode === "trust" ? /without a password/ : /a server in between could take/);
    assert.ok(!s.heard.join("").includes("s3cret-db-pass"), `${mode}: the password never left`);
  }
  // This machine's own database, TLS not asked for: as psql does.
  const local = await fakeServer(t, "cleartext");
  const c = await pgConnect(local.url, { local: true });
  assert.deepEqual((await c.query("select 1")).rows, [{ x: "ok" }]);
  await c.close();
});

test("SCRAM: a server that says yes without its signature, or with a wrong one, or asks for endless iterations, is refused", async (t) => {
  for (const tls of [true, false]) {
    const bind = tls ? "" : "&channel_binding=disable";
    await assert.rejects(pgConnect((await fakeServer(t, "scram-no-final", "pw", tls)).url + bind, { local: false }), /without proving it knows the password/);
    await assert.rejects(pgConnect((await fakeServer(t, "scram-wrong-final", "pw", tls)).url + bind, { local: false }), /signature is wrong/);
    await assert.rejects(pgConnect((await fakeServer(t, "scram-huge-i", "pw", tls)).url + bind, { local: false }), /iterations/);
  }
  // The real thing, proven, without TLS: only when the URL gives up binding (there's no channel to bind), and said so.
  await assert.rejects(pgConnect((await fakeServer(t, "scram")).url, { local: false }), /SCRAM-SHA-256-PLUS/);
  const c = await pgConnect(`${(await fakeServer(t, "scram")).url}&channel_binding=disable`, { local: false });
  assert.deepEqual((await c.query("select 1")).rows, [{ x: "ok" }]);
  assert.equal(c.security.tls, false);
  assert.match(c.security.summary, /a server in between could read and change/);
  await c.close();
});

test("a server that says it's ready before the sign-in is done, or sends its settings first, is refused and hears nothing", async (t) => {
  for (const mode of ["ready-at-once", "sasl-then-ready", "settings-first"] as const) {
    for (const tls of [false, true]) {
      const s = await fakeServer(t, mode, "s3cret-db-pass", tls);
      await assert.rejects(pgConnect(`${s.url}&channel_binding=prefer`, { local: false }), /before the sign-in was done/, `${mode}${tls ? " over TLS" : ""}`);
      assert.ok(!s.heard.join("").includes("s3cret-db-pass"));
      assert.ok(!s.heard.some((h) => h.startsWith("select")), "no query reached it");
    }
  }
});

test("a message whose length is under 4 (no message at all) ends the connection, rather than reading on forever", async (t) => {
  for (const length of [-1, 0, 3]) {
    const server = createServer((raw: Socket) => {
      raw.on("data", (d: Buffer) => {
        if (d.length === 8 && d.readInt32BE(4) === 80877103) return void raw.write("N");
        const bad = Buffer.alloc(5);
        bad.write("R", 0, "latin1");
        bad.writeInt32BE(length, 1);
        raw.write(Buffer.concat([bad, Buffer.alloc(16)]));
      });
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    t.after(() => server.close());
    const port = (server.address() as { port: number }).port;
    await assert.rejects(pgConnect(`postgres://postgres:pw@127.0.0.1:${port}/postgres?sslmode=disable`, { local: true }), /isn't a Postgres message/, `length ${length}`);
  }
});

test("TLS without channel binding: refused by default, with how to check the certificate instead; allowed when the URL says, and said so", async (t) => {
  const s = await fakeServer(t, "scram", "pw", true, false);
  await assert.rejects(pgConnect(s.url, { local: false }), /sslrootcert=<its CA file>[\s\S]*direct connection/);
  const c = await pgConnect(`${s.url}&channel_binding=prefer`, { local: false });
  assert.match(c.security.summary, /nothing proving the server is the database/);
  await c.close();
  // What counts as the certificate standing for the server: its name checked, or a CA file of its own.
  assert.equal(parseDatabaseUrl("postgres://u:p@db.example.com/postgres?sslmode=verify-full&sslrootcert=system").strong, true);
  assert.equal(parseDatabaseUrl("postgres://u:p@db.example.com/postgres?sslmode=verify-ca&sslrootcert=ca.crt").strong, true);
  assert.equal(parseDatabaseUrl("postgres://u:p@db.example.com/postgres?sslmode=verify-ca&sslrootcert=system").strong, false, "any public certificate passes that");
  assert.equal(parseDatabaseUrl("postgres://u:p@db.example.com/postgres?sslmode=verify-ca&sslrootcert=system").channelBinding, "require");
  assert.equal(parseDatabaseUrl("postgres://u:p@db.example.com/postgres").channelBinding, "require");
  assert.equal(parseDatabaseUrl("postgres://u:p@db.example.com/postgres?sslrootcert=ca.crt").channelBinding, "prefer");
  assert.equal(parseDatabaseUrl("postgres://u:p@127.0.0.1/postgres").channelBinding, "prefer");
});

test("tls-server-end-point hashes a certificate with its signature's hash", () => {
  assert.equal(endPointHash(Buffer.from(CERT_256, "base64")), "sha256");
  assert.equal(endPointHash(Buffer.from(CERT_384, "base64")), "sha384");
  assert.equal(endPointHash(Buffer.from(CERT_512, "base64")), "sha512");
  assert.equal(endPointHash(new Uint8Array([1, 2, 3])), "sha256");
});

test("SCRAM bound to the channel: the c= attribute carries the header and the certificate's hash", () => {
  const binding = createHash("sha256").update("cert").digest();
  const r = scramFinal("pencil", "abc", "r=abcdef,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096", "*", "p=tls-server-end-point,,", binding);
  const c = /^c=([^,]+),/.exec(r.message)![1]!;
  assert.deepEqual(Buffer.from(c, "base64"), Buffer.concat([Buffer.from("p=tls-server-end-point,,"), binding]));
});

test("a URL with a CA file checks the certificate by default", () => {
  assert.equal(parseDatabaseUrl("postgresql://postgres:pw@db.ref.supabase.co:5432/postgres?sslrootcert=prod-ca-2021.crt").sslmode, "verify-full");
  assert.equal(parseDatabaseUrl("postgresql://postgres:pw@127.0.0.1/postgres?sslmode=require").local, false, "TLS asked for on this machine: held to it");
  assert.equal(parseDatabaseUrl("postgresql://postgres:pw@127.0.0.1/postgres").local, true);
});

test("sslmode=require over TLS: SCRAM-SHA-256-PLUS, bound to the server's certificate, and the connection says so", async (t) => {
  const s = await fakeServer(t, "scram", "pw", true);
  const c = await pgConnect(s.url, { local: false });
  assert.deepEqual((await c.query("select 1")).rows, [{ x: "ok" }]);
  assert.equal(c.security.tls, true);
  assert.match(c.security.summary, /SCRAM-SHA-256-PLUS/);
  await c.close();
  // The client asked for PLUS, and its final message binds the certificate's hash.
  assert.ok(s.heard[0]!.startsWith("SCRAM-SHA-256-PLUS"), s.heard[0]);
  const der = Buffer.from(TEST_SERVER_CERT.replace(/-----[^-]+-----|\s/g, ""), "base64");
  const binding = Buffer.concat([Buffer.from("p=tls-server-end-point,,"), createHash(endPointHash(new Uint8Array(der))).update(der).digest()]).toString("base64");
  assert.ok(s.heard[1]!.startsWith(`c=${binding},`), s.heard[1]);
  // And the refusals hold over TLS too: a server in between that asks for the password as it is gets nothing.
  const clear = await fakeServer(t, "cleartext", "s3cret-db-pass", true);
  await assert.rejects(pgConnect(clear.url, { local: false }), /a server in between could take/);
  assert.ok(!clear.heard.join("").includes("s3cret-db-pass"));
});

test("verify-full with sslrootcert: the server's certificate is checked against it, and a server with another is refused", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "pgwire-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  writeFileSync(join(dir, "ca.crt"), TEST_SERVER_CERT);
  writeFileSync(join(dir, "other.crt"), `-----BEGIN CERTIFICATE-----\n${CERT_256}\n-----END CERTIFICATE-----\n`);
  const s = await fakeServer(t, "scram", "pw", true);
  const good = s.url.replace("sslmode=require", `sslrootcert=${encodeURIComponent(join(dir, "ca.crt"))}`);
  const c = await pgConnect(good, { local: false });
  assert.equal(c.security.verified, true);
  assert.match(c.security.summary, /the certificate checked/);
  await c.close();
  const bad = s.url.replace("sslmode=require", `sslrootcert=${encodeURIComponent(join(dir, "other.crt"))}`);
  await assert.rejects(pgConnect(bad, { local: false }), /certificate/i);
});

