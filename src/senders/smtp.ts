/**
 * Email over SMTP, to any server or relay (a VPS's own Postfix, a provider's SMTP endpoint): implicit TLS on port
 * 465, or STARTTLS on 587 (and 25), then AUTH PLAIN when a user is given. On Node, Bun and Deno, through `node:net`
 * and `node:tls`; Workers have no such sockets here, so a Worker uses one of the HTTP senders.
 *
 * One connection per code, closed after: codes are few, and a kept connection is one more thing to go stale.
 */

import { base64, utf8 } from "../base64.ts";
import type { SendResult, Sender } from "./types.ts";

export interface SmtpOptions {
  host: string;
  /** 465 (TLS from the start) or 587 (STARTTLS). */
  port?: number;
  user?: string;
  pass?: string;
  /** `"Acme <hello@acme.com>"`. */
  from: string;
  /** The name this side gives in EHLO (the from address's domain). */
  hostname?: string;
  /** Milliseconds for the whole exchange (20 s). */
  timeoutMs?: number;
}

interface Socket {
  write(data: string): void;
  on(event: "data", fn: (chunk: Uint8Array) => void): unknown;
  on(event: "error" | "close", fn: (e?: unknown) => void): unknown;
  removeAllListeners(event?: string): unknown;
  destroy(): void;
  end(): void;
}

/** Reads SMTP replies (`250-…` lines until `250 …`) off a socket, one at a time. */
function replies(socket: Socket) {
  let buffer = "";
  const waiting: ((line: { code: number; text: string } | null) => void)[] = [];
  const ready: ({ code: number; text: string } | null)[] = [];
  let lines: string[] = [];
  const give = (r: { code: number; text: string } | null) => {
    const w = waiting.shift();
    if (w) w(r);
    else ready.push(r);
  };
  socket.on("data", (chunk) => {
    buffer += new TextDecoder().decode(chunk);
    let i: number;
    while ((i = buffer.indexOf("\r\n")) >= 0) {
      const line = buffer.slice(0, i);
      buffer = buffer.slice(i + 2);
      lines.push(line);
      if (/^\d{3} /.test(line) || /^\d{3}$/.test(line)) {
        give({ code: Number(line.slice(0, 3)), text: lines.join("\n") });
        lines = [];
      }
    }
  });
  socket.on("error", () => give(null));
  socket.on("close", () => give(null));
  return {
    next(): Promise<{ code: number; text: string } | null> {
      if (ready.length) return Promise.resolve(ready.shift()!);
      return new Promise((resolve) => waiting.push(resolve));
    },
  };
}

const address = (from: string) => /<([^>]+)>/.exec(from)?.[1]?.trim() ?? from.trim();

/** A header value in UTF-8, as RFC 2047 writes one that isn't plain ASCII. */
const header = (s: string) => (/^[\x20-\x7e]*$/.test(s) ? s : `=?UTF-8?B?${base64(s)}?=`);

function fromHeader(from: string): string {
  const m = /^(.*)<([^>]+)>\s*$/.exec(from);
  if (!m) return from.trim();
  const name = m[1]!.trim().replace(/^"|"$/g, "");
  return name ? `${header(name)} <${m[2]!.trim()}>` : `<${m[2]!.trim()}>`;
}

/** base64 in lines of 76, as MIME wants it. */
const wrap = (s: string) => base64(utf8(s)).replace(/.{1,76}/g, "$&\r\n");

/** The message, as the DATA command sends it (dot-stuffed, ending with the lone dot). */
export function mime(o: { from: string; to: string; subject: string; text: string; html: string; date?: Date; id?: string }): string {
  const boundary = `b${crypto.randomUUID().replace(/-/g, "")}`;
  const domain = address(o.from).split("@")[1] ?? "localhost";
  const lines = [
    `From: ${fromHeader(o.from)}`,
    `To: <${o.to}>`,
    `Subject: ${header(o.subject)}`,
    `Date: ${(o.date ?? new Date()).toUTCString()}`,
    `Message-ID: <${o.id ?? crypto.randomUUID()}@${domain}>`,
    "MIME-Version: 1.0",
    `Content-Type: multipart/alternative; boundary="${boundary}"`,
    "",
    `--${boundary}`,
    "Content-Type: text/plain; charset=utf-8",
    "Content-Transfer-Encoding: base64",
    "",
    wrap(o.text),
    `--${boundary}`,
    "Content-Type: text/html; charset=utf-8",
    "Content-Transfer-Encoding: base64",
    "",
    wrap(o.html),
    `--${boundary}--`,
    "",
  ];
  return lines.join("\r\n").replace(/\r\n\./g, "\r\n..") + "\r\n.\r\n";
}

export function smtp(o: SmtpOptions): Sender {
  const port = o.port ?? 587;
  const ehlo = o.hostname ?? address(o.from).split("@")[1] ?? "localhost";
  if (/[\r\n]/.test(o.from)) throw new Error("smtp: from has a line break");

  return async (m): Promise<SendResult> => {
    if (/[\r\n<>]/.test(m.to)) return { ok: false, reason: "smtp: the address has characters SMTP can't take" };
    const net = await import("node:net");
    const tls = await import("node:tls");
    let socket: Socket | null = null;
    const deadline = setTimeout(() => socket?.destroy(), o.timeoutMs ?? 20_000);
    try {
      socket = (port === 465
        ? tls.connect({ host: o.host, port, servername: o.host })
        : net.connect({ host: o.host, port })) as unknown as Socket;
      let read = replies(socket);
      const expect = async (codes: number[], what: string) => {
        const r = await read.next();
        if (!r) throw new Error(`${what}: the connection closed`);
        if (!codes.includes(r.code)) throw new Error(`${what}: ${r.text.split("\n").pop()}`);
        return r;
      };
      const say = async (line: string, codes: number[], what = line.split(" ")[0]!) => {
        socket!.write(`${line}\r\n`);
        return expect(codes, what);
      };

      await expect([220], "greeting");
      let hello = await say(`EHLO ${ehlo}`, [250]);
      if (port !== 465) {
        if (!/\bSTARTTLS\b/i.test(hello.text)) throw new Error("the server offers no STARTTLS, and the code won't go in the clear");
        await say("STARTTLS", [220]);
        const plain = socket;
        plain.removeAllListeners("data");
        socket = tls.connect({ socket: plain as never, servername: o.host }) as unknown as Socket;
        read = replies(socket);
        hello = await say(`EHLO ${ehlo}`, [250]);
      }
      if (o.user) {
        await say(`AUTH PLAIN ${base64(`\0${o.user}\0${o.pass ?? ""}`)}`, [235], "AUTH");
      }
      await say(`MAIL FROM:<${address(o.from)}>`, [250], "MAIL FROM");
      await say(`RCPT TO:<${m.to}>`, [250, 251], "RCPT TO");
      await say("DATA", [354]);
      socket.write(mime({ from: o.from, to: m.to, subject: m.subject, text: m.text, html: m.html }));
      await expect([250], "DATA");
      socket.write("QUIT\r\n");
      return { ok: true };
    } catch (e) {
      return { ok: false, reason: `smtp: ${(e as Error).message}` };
    } finally {
      clearTimeout(deadline);
      socket?.end();
    }
  };
}
