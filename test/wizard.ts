import assert from "node:assert/strict";
import { DOH_URL } from "../src/dns.ts";
import { base64 } from "../src/base64.ts";

/** What the wizard's tests share: a DNS-over-HTTPS server in a function, and a Sign in with Apple key. */

type Records = Record<string, string[]>;
const TYPES: Record<string, number> = { A: 1, NS: 2, CNAME: 5, MX: 15, TXT: 16, AAAA: 28 };

/** A DNS-over-HTTPS server in a function: `records` by "name TYPE", TXT given as the wire's quoted strings. */
export function doh(records: Records) {
  const asked: string[] = [];
  const f = (async (input: string | URL, init?: RequestInit) => {
    const url = new URL(String(input));
    assert.equal(`${url.origin}${url.pathname}`, DOH_URL);
    assert.equal(new Headers(init?.headers).get("accept"), "application/dns-json");
    const name = url.searchParams.get("name")!;
    const type = url.searchParams.get("type")!;
    asked.push(`${name} ${type}`);
    const data = records[`${name} ${type}`];
    if (!data) return Response.json({ Status: 3 });
    return Response.json({ Status: 0, Answer: data.map((d) => ({ name, type: TYPES[type], TTL: 300, data: d })) });
  }) as typeof fetch;
  return { fetch: f, asked };
}

/** A new P-256 key as Apple's .p8 is: PKCS #8 in PEM, 64 characters a line. */
export async function p8(): Promise<string> {
  const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const der = new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey));
  const body = base64(der).match(/.{1,64}/g)!.join("\n");
  return `-----BEGIN PRIVATE KEY-----\n${body}\n-----END PRIVATE KEY-----\n`;
}
