import { test } from "node:test";
import assert from "node:assert/strict";
import { DnsError, checkMailDns, dnsText, domainOf, lookup } from "../src/dns.ts";
import { doh } from "./wizard.ts";

test("lookup: TXT strings joined and unquoted, other types left out, NXDOMAIN is none", async () => {
  const { fetch } = doh({
    "acme.dev TXT": ['"v=spf1 include:amazonses.com" " ~all"', '"google-site-verification=abc"'],
    "send.acme.dev MX": ["10 feedback-smtp.us-east-1.amazonses.com."],
  });
  assert.deepEqual(await lookup("acme.dev", "TXT", fetch), ["v=spf1 include:amazonses.com ~all", "google-site-verification=abc"]);
  assert.deepEqual(await lookup("send.acme.dev", "MX", fetch), ["10 feedback-smtp.us-east-1.amazonses.com."]);
  assert.deepEqual(await lookup("nothing.acme.dev", "TXT", fetch), []);
  const down = (async () => new Response("", { status: 503 })) as unknown as typeof fetch;
  await assert.rejects(lookup("acme.dev", "TXT", down), DnsError);
  const offline = (async () => {
    throw new TypeError("fetch failed");
  }) as unknown as typeof fetch;
  await assert.rejects(lookup("acme.dev", "TXT", offline), /couldn't ask cloudflare-dns\.com about acme\.dev/);
});

test("resend: SPF on send., DMARC, DKIM and the bounce MX all there", async () => {
  const { fetch } = doh({
    "send.acme.dev TXT": ['"v=spf1 include:amazonses.com ~all"'],
    "_dmarc.acme.dev TXT": ['"v=DMARC1; p=none"'],
    "resend._domainkey.acme.dev TXT": ['"p=MIGfMA0GCSqGSIb3DQEB"'],
    "send.acme.dev MX": ["10 feedback-smtp.us-east-1.amazonses.com."],
  });
  const r = await checkMailDns("Acme.dev.", { sender: "resend", fetch });
  assert.equal(r.domain, "acme.dev");
  assert.deepEqual([r.spf, r.dmarc], [true, true]);
  const text = dnsText(r).join("\n");
  assert.match(text, /^✓ SPF {5}send\.acme\.dev: v=spf1 include:amazonses\.com ~all$/m);
  assert.match(text, /^✓ DMARC {3}_dmarc\.acme\.dev: v=DMARC1; p=none$/m);
  assert.match(text, /^✓ DKIM {4}resend\._domainkey\.acme\.dev$/m);
  assert.match(text, /^✓ MX {6}send\.acme\.dev: 10 feedback-smtp/m);
  assert.match(text, /^i MX {6}on acme\.dev it is for receiving mail\. Sending codes doesn't need one\.$/m);
});

test("missing SPF and DMARC say so; two SPF records are one too many", async () => {
  const none = await checkMailDns("acme.dev", { fetch: doh({}).fetch });
  assert.deepEqual([none.spf, none.dmarc], [false, false]);
  const text = dnsText(none).join("\n");
  assert.match(text, /^✗ SPF {5}acme\.dev: none\./m);
  assert.match(text, /^✗ DMARC {3}_dmarc\.acme\.dev: none\. Add a TXT there: v=DMARC1; p=none/m);
  assert.match(text, /^i DKIM {4}not checked: give --sender/m);

  const two = await checkMailDns("acme.dev", { fetch: doh({ "acme.dev TXT": ['"v=spf1 a ~all"', '"v=spf1 mx ~all"'], "_dmarc.acme.dev TXT": ['"v=DMARC1; p=reject"'] }).fetch });
  assert.deepEqual([two.spf, two.dmarc], [false, true]);
  assert.match(dnsText(two).join("\n"), /has 2 SPF records: only one may exist/);
});

test("each sender's DKIM: mailgun's selectors, sendgrid's CNAMEs, what SES, Postmark and SMTP can't have checked", async () => {
  const base = { "acme.dev TXT": ['"v=spf1 include:mailgun.org ~all"'], "_dmarc.acme.dev TXT": ['"v=DMARC1; p=none"'] };
  const mg = doh({ ...base, "k1._domainkey.acme.dev TXT": ['"k=rsa; p=MIGf"'] });
  const mailgun = dnsText(await checkMailDns("acme.dev", { sender: "mailgun", fetch: mg.fetch })).join("\n");
  assert.match(mailgun, /^✓ DKIM {4}k1\._domainkey\.acme\.dev$/m);
  assert.ok(mg.asked.includes("mx._domainkey.acme.dev TXT"), "mx first, then k1");
  assert.doesNotMatch(mailgun, /include:mailgun\.org before/);
  const noInclude = dnsText(await checkMailDns("acme.dev", { sender: "mailgun", fetch: doh({ ...base, "acme.dev TXT": ['"v=spf1 -all"'] }).fetch })).join("\n");
  assert.match(noInclude, /add include:mailgun\.org/);

  const sg = dnsText(await checkMailDns("acme.dev", { sender: "sendgrid", fetch: doh({ ...base, "s1._domainkey.acme.dev CNAME": ["s1.domainkey.u1.wl.sendgrid.net."] }).fetch })).join("\n");
  assert.match(sg, /^✓ DKIM {4}s1\._domainkey\.acme\.dev → s1\.domainkey/m);
  assert.match(sg, /^✗ DKIM {4}s2\._domainkey\.acme\.dev: no CNAME/m);

  for (const [sender, said] of [
    ["ses", /SES uses three CNAMEs with random selectors/],
    ["postmark", /Postmark's selector is a timestamp/],
    ["smtp", /PTR[\s\S]*Port 25 many VPS providers block it/],
  ] as const) {
    assert.match(dnsText(await checkMailDns("acme.dev", { sender, fetch: doh(base).fetch })).join("\n"), said);
  }
});

test("domainOf: the from address's domain, with or without a name", () => {
  assert.equal(domainOf("Acme <hello@Acme.dev>"), "acme.dev");
  assert.equal(domainOf("hello@mail.acme.dev"), "mail.acme.dev");
  assert.equal(domainOf("Acme"), undefined);
  assert.equal(domainOf("hello@localhost"), undefined);
});
