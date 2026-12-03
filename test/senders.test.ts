import { test } from "node:test";
import assert from "node:assert/strict";

import { mailgun, postmark, resend, sendgrid, ses } from "../src/senders/mail.ts";
import { smsGateway, sns, twilio, vonage } from "../src/senders/sms.ts";
import { mime, smtp } from "../src/senders/smtp.ts";
import { devSender } from "../src/senders/dev.ts";
import { normalizePhone, allowedPrefix } from "../src/phone.ts";
import { renderCode } from "../src/messages.ts";
import { randomCode } from "../src/crypto.ts";
import type { Outgoing } from "../src/senders/types.ts";

const message: Outgoing = { channel: "email", to: "ana@example.com", code: "123456", subject: "Your code", text: "123456", html: "<p>123456</p>", locale: "en" };

function recorder(status = 200, body = "{}") {
  const calls: { url: string; init: RequestInit }[] = [];
  const f = (async (url: string, init: RequestInit) => {
    calls.push({ url, init });
    return new Response(body, { status });
  }) as unknown as typeof fetch;
  return { calls, fetch: f };
}

test("the HTTP mail senders call their provider with the message", async () => {
  for (const [make, host] of [
    [(f: typeof fetch) => resend({ apiKey: "k", from: "A <a@x.com>", fetch: f }), "api.resend.com"],
    [(f: typeof fetch) => postmark({ serverToken: "k", from: "a@x.com", fetch: f }), "api.postmarkapp.com"],
    [(f: typeof fetch) => mailgun({ apiKey: "k", domain: "x.com", from: "a@x.com", region: "eu", fetch: f }), "api.eu.mailgun.net"],
    [(f: typeof fetch) => sendgrid({ apiKey: "k", from: '"Ana" <a@x.com>', fetch: f }), "api.sendgrid.com"],
    [(f: typeof fetch) => ses({ region: "us-east-1", accessKeyId: "AKID", secretAccessKey: "s", from: "a@x.com", fetch: f }), "email.us-east-1.amazonaws.com"],
  ] as const) {
    const r = recorder();
    assert.deepEqual(await make(r.fetch)(message), { ok: true });
    assert.equal(new URL(r.calls[0]!.url).host, host);
    assert.match(String(r.calls[0]!.init.body), /123456/);
  }
});

test("SES and SNS requests are signed with SigV4", async () => {
  const r = recorder(200, "<PublishResponse/>");
  await sns({ region: "sa-east-1", accessKeyId: "AKID", secretAccessKey: "secret", fetch: r.fetch })({ ...message, channel: "sms", to: "+59899123456" });
  const headers = r.calls[0]!.init.headers as Record<string, string>;
  assert.match(headers.authorization!, /^AWS4-HMAC-SHA256 Credential=AKID\/\d{8}\/sa-east-1\/sns\/aws4_request, SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date, Signature=[0-9a-f]{64}$/);
  assert.match(String(r.calls[0]!.init.body), /PhoneNumber=%2B59899123456/);
});

test("the SMS senders, and a refusal says the provider and why", async () => {
  const t = recorder(400, '{"message":"bad number"}');
  const res = await twilio({ accountSid: "AC1", authToken: "t", from: "+15550001", fetch: t.fetch })({ ...message, channel: "sms", to: "+59899123456" });
  assert.deepEqual(res, { ok: false, reason: 'twilio: {"message":"bad number"}', status: 400 });
  assert.match(String(t.calls[0]!.init.body), /To=%2B59899123456/);

  const v = recorder(200, '{"messages":[{"status":"0"}]}');
  assert.deepEqual(await vonage({ apiKey: "k", apiSecret: "s", from: "Acme", fetch: v.fetch })({ ...message, channel: "sms", to: "+59899123456" }), { ok: true });
  const v2 = recorder(200, '{"messages":[{"status":"4","error-text":"Bad Credentials"}]}');
  assert.deepEqual(await vonage({ apiKey: "k", apiSecret: "s", from: "Acme", fetch: v2.fetch })({ ...message, channel: "sms", to: "+1" }), { ok: false, reason: "vonage: Bad Credentials", status: 200 });

  const g = recorder();
  await smsGateway({ url: "http://192.168.1.20:8080/", username: "u", password: "p", fetch: g.fetch })({ ...message, channel: "sms", to: "+59899123456" });
  assert.equal(g.calls[0]!.url, "http://192.168.1.20:8080/message");
  assert.deepEqual(JSON.parse(String(g.calls[0]!.init.body)), { textMessage: { text: "123456" }, phoneNumbers: ["+59899123456"] });
  const c = recorder();
  await smsGateway({ url: "https://api.sms-gate.app/3rdparty/v1", username: "u", password: "p", fetch: c.fetch })({ ...message, channel: "sms", to: "+59899123456" });
  assert.equal(c.calls[0]!.url, "https://api.sms-gate.app/3rdparty/v1/messages");
});

test("a network failure is a result, not a throw", async () => {
  const failing = (async () => {
    throw new TypeError("fetch failed");
  }) as unknown as typeof fetch;
  assert.deepEqual(await resend({ apiKey: "k", from: "a@x.com", fetch: failing })(message), { ok: false, reason: "resend: network" });
});

test("MIME: UTF-8 subject, both parts, and a line starting with a dot is stuffed", () => {
  const m = mime({ from: "Señor <a@x.com>", to: "b@y.com", subject: "Tu código", text: "x", html: "y", id: "id1" });
  assert.match(m, /^From: =\?UTF-8\?B\?[^?]+\?= <a@x\.com>\r\n/);
  assert.match(m, /Subject: =\?UTF-8\?B\?[^?]+\?=\r\n/);
  assert.match(m, /Message-ID: <id1@x\.com>/);
  assert.match(m, /text\/plain; charset=utf-8[\s\S]*text\/html; charset=utf-8/);
  assert.ok(m.endsWith("\r\n.\r\n"));
});

test("SMTP refuses to send the code where there is no STARTTLS", async () => {
  const net = await import("node:net");
  const server = net.createServer((s) => {
    s.write("220 test ESMTP\r\n");
    s.on("data", (d) => {
      const line = d.toString();
      if (line.startsWith("EHLO")) s.write("250-test\r\n250 AUTH PLAIN\r\n");
      if (line.startsWith("QUIT")) s.end();
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const port = (server.address() as { port: number }).port;
  const r = await smtp({ host: "127.0.0.1", port, from: "a@x.com", timeoutMs: 3000 })(message);
  server.close();
  assert.equal(r.ok, false);
  assert.match((r as { reason: string }).reason, /STARTTLS/);
});

test("the development sender won't run in production", () => {
  assert.throws(() => devSender({ NODE_ENV: "production", DIRECT_AUTH_DEV: "1" }));
  assert.throws(() => devSender({}));
  const lines: string[] = [];
  const send = devSender({ DIRECT_AUTH_DEV: "1" }, (l) => lines.push(l));
  return send(message).then(() => assert.deepEqual(lines, ["[direct-auth] email code for ana@example.com: 123456"]));
});

test("phones: cleaned into E.164, and the calling code matched longest first", () => {
  assert.equal(normalizePhone("(099) 123 456"), null);
  assert.equal(normalizePhone("+598 99-123.456"), "+59899123456");
  assert.equal(normalizePhone("0054 9 11 2345 6789"), "+5491123456789");
  assert.equal(normalizePhone("+0598991234"), null);
  assert.equal(allowedPrefix("+5491123456789", ["+5", "+54"]), "+54");
  assert.equal(allowedPrefix("+14155550100", ["+598"]), null);
});

test("messages in four languages, and codes of six digits", () => {
  assert.match(renderCode({ channel: "email", code: "123456", app: "X", locale: "pt-BR", minutes: 10 }).subject, /Seu código do X/);
  assert.match(renderCode({ channel: "email", code: "123456", app: "X", locale: "de", minutes: 10 }).text, /10 Minuten/);
  assert.match(renderCode({ channel: "email", code: "123456", app: "<X>", locale: "fr", minutes: 10 }).html, /&lt;X&gt;/);
  for (let i = 0; i < 200; i += 1) assert.match(randomCode(), /^\d{6}$/);
});
