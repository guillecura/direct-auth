import { test } from "node:test";
import assert from "node:assert/strict";

import { cloudflare, mailRecords, planCloudflare, present, recordLines, serverRecords, waitFor, type DnsRecord } from "../src/records.ts";
import { proxyFiles } from "../src/proxy.ts";
import { createAuthServer } from "../src/server.ts";
import { openSqlite } from "../src/stores/sqlite.ts";
import { inbox, keysText } from "./helpers.ts";
import { doh } from "./wizard.ts";

test("records line up to copy: type, name, value, and what each is for", () => {
  const lines = recordLines([
    { type: "A", name: "auth.example.com", value: "203.0.113.4", why: "the sign-in's address" },
    { type: "MX", name: "send.example.com", value: "feedback-smtp.us-east-1.amazonses.com", priority: 10, why: "bounces" },
  ]);
  assert.deepEqual(lines, [
    "Type  Name              Value",
    "A     auth.example.com  203.0.113.4",
    "                        the sign-in's address",
    "MX    send.example.com  10 feedback-smtp.us-east-1.amazonses.com",
    "                        bounces",
  ]);
});

test("present: an SPF that includes the sender's counts, any DMARC counts, others by value", async () => {
  const { fetch } = doh({
    "example.com TXT": ['"v=spf1 include:_spf.google.com include:amazonses.com ~all"'],
    "_dmarc.example.com TXT": ['"v=DMARC1; p=quarantine"'],
    "auth.example.com A": ["203.0.113.4"],
    "x._domainkey.example.com CNAME": ["x.dkim.amazonses.com."],
  });
  const spf: DnsRecord = { type: "TXT", name: "example.com", value: "v=spf1 include:amazonses.com ~all", why: "", match: "spf" };
  assert.equal(await present(spf, fetch), true);
  assert.equal(await present({ ...spf, value: "v=spf1 include:mailgun.org ~all" }, fetch), false);
  assert.equal(await present({ type: "TXT", name: "_dmarc.example.com", value: "v=DMARC1; p=none", why: "", match: "dmarc" }, fetch), true);
  assert.equal(await present(serverRecords("auth.example.com", "203.0.113.4")[0]!, fetch), true);
  assert.equal(await present(serverRecords("auth.example.com", "203.0.113.5")[0]!, fetch), false);
  assert.equal(await present({ type: "CNAME", name: "x._domainkey.example.com", value: "x.dkim.amazonses.com", why: "" }, fetch), true);
});

test("waitFor asks again until the records answer, and says what is still missing", async () => {
  const records: Record<string, string[]> = {};
  const { fetch } = doh(records);
  const want = serverRecords("auth.example.com", "203.0.113.4");
  let rounds = 0;
  const left = await waitFor(want, {
    f: fetch,
    everyMs: 0,
    sleep: async () => {
      rounds += 1;
      if (rounds === 2) records["auth.example.com A"] = ["203.0.113.4"];
    },
  });
  assert.deepEqual(left, []);
  assert.equal(rounds, 2);
  const stopped = await waitFor([{ type: "A", name: "nope.example.com", value: "1.2.3.4", why: "" }], { f: fetch, stop: () => true });
  assert.equal(stopped.length, 1);
});

test("Resend's records come from Resend, with DMARC added", async () => {
  const f = (async (url: string) => {
    if (url === "https://api.resend.com/domains") return Response.json({ data: [{ id: "d1", name: "example.com" }] });
    return Response.json({
      records: [
        { record: "SPF", name: "send", type: "MX", value: "feedback-smtp.us-east-1.amazonses.com", priority: 10 },
        { record: "SPF", name: "send", type: "TXT", value: "v=spf1 include:amazonses.com ~all" },
        { record: "DKIM", name: "resend._domainkey", type: "TXT", value: "p=MIGf" },
      ],
    });
  }) as unknown as typeof fetch;
  const r = await mailRecords("resend", "example.com", { RESEND_API_KEY: "re_x" }, f);
  assert.deepEqual(r.records.map((x) => `${x.type} ${x.name}`), ["MX send.example.com", "TXT send.example.com", "TXT resend._domainkey.example.com", "TXT _dmarc.example.com"]);
  assert.equal(r.note, undefined);
  const none = await mailRecords("resend", "other.com", { RESEND_API_KEY: "re_x" }, f);
  assert.match(none.note!, /isn't in your Resend account/);
});

test("Cloudflare: the zone found from a subdomain, what is right kept, SPF merged, a missing one made", async () => {
  const calls: string[] = [];
  const existing: Record<string, { id: string; content: string }[]> = {
    "TXT example.com": [{ id: "spf1", content: '"v=spf1 include:_spf.google.com ~all"' }],
    "TXT _dmarc.example.com": [{ id: "dm1", content: '"v=DMARC1; p=none"' }],
    "A auth.example.com": [{ id: "a1", content: "198.51.100.1" }],
  };
  const f = (async (url: string, init: RequestInit) => {
    const u = new URL(url);
    calls.push(`${init.method} ${u.pathname}${u.search}`);
    if (u.pathname === "/client/v4/zones") return Response.json({ success: true, result: u.searchParams.get("name") === "example.com" ? [{ id: "z1", name: "example.com" }] : [] });
    if (init.method === "GET") return Response.json({ success: true, result: existing[`${u.searchParams.get("type")} ${u.searchParams.get("name")}`] ?? [] });
    return Response.json({ success: true, result: {} });
  }) as unknown as typeof fetch;
  const cf = cloudflare("token", f);
  const zone = await cf.zoneOf("auth.example.com");
  assert.deepEqual(zone, { id: "z1", name: "example.com" });
  const plan = await planCloudflare(cf, "z1", [
    ...serverRecords("auth.example.com", "203.0.113.4"),
    { type: "TXT", name: "example.com", value: "v=spf1 include:amazonses.com ~all", why: "", match: "spf" },
    { type: "TXT", name: "_dmarc.example.com", value: "v=DMARC1; p=none", why: "", match: "dmarc" },
    { type: "CNAME", name: "t1._domainkey.example.com", value: "t1.dkim.amazonses.com", why: "" },
  ]);
  assert.deepEqual(plan.map((p) => `${p.action} ${p.record.name} ${p.record.value}`), [
    "update auth.example.com 203.0.113.4",
    "update example.com v=spf1 include:_spf.google.com include:amazonses.com ~all",
    "keep _dmarc.example.com v=DMARC1; p=none",
    "create t1._domainkey.example.com t1.dkim.amazonses.com",
  ]);
  await cf.create("z1", plan[3]!.record);
  assert.ok(calls.includes("POST /client/v4/zones/z1/dns_records"));
});

test("the proxy Worker: its files, and the server trusting its IP only with the shared secret", async () => {
  const files = proxyFiles({ domain: "auth.example.com", target: "https://abc.supabase.co/functions/v1/auth" });
  assert.match(files["wrangler.toml"]!, /routes = \[\{ pattern = "auth\.example\.com", custom_domain = true \}\]/);
  assert.match(files["wrangler.toml"]!, /TARGET = "https:\/\/abc\.supabase\.co\/functions\/v1\/auth"/);
  assert.match(files["src/index.js"]!, /x-direct-auth-proxy/);

  const server = await createAuthServer({
    sql: await openSqlite(":memory:"),
    issuer: "https://auth.example.com/auth",
    keys: await keysText(),
    app: "X",
    email: { send: inbox() },
    proxySecret: "s3cret-shared",
    limits: { perIp: { max: 1, window: 3_600_000 } },
  });
  const start = (email: string, headers: Record<string, string>) =>
    server.fetch(new Request("https://auth.example.com/auth/email/start", { method: "POST", headers: { "content-type": "application/json", ...headers }, body: JSON.stringify({ email }) }), { remoteAddr: { hostname: "10.0.0.1" } });
  // Through the proxy: each caller its own IP.
  assert.equal((await start("a@example.com", { "x-direct-auth-proxy": "s3cret-shared", "x-direct-auth-ip": "198.51.100.1" })).status, 200);
  assert.equal((await start("b@example.com", { "x-direct-auth-proxy": "s3cret-shared", "x-direct-auth-ip": "198.51.100.2" })).status, 200);
  // A wrong secret: the header is ignored, and the hop's own IP counts.
  assert.equal((await start("c@example.com", { "x-direct-auth-proxy": "guess", "x-direct-auth-ip": "198.51.100.3" })).status, 200);
  assert.equal((await start("d@example.com", { "x-direct-auth-proxy": "guess", "x-direct-auth-ip": "198.51.100.4" })).status, 429);
});
