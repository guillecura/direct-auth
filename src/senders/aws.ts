/**
 * AWS Signature Version 4 with WebCrypto, enough for the two calls the senders make (SES's SendEmail, SNS's Publish):
 * a POST with a body, signed with an access key. No SDK.
 */

import { utf8 } from "../base64.ts";

export interface AwsCredentials {
  region: string;
  accessKeyId: string;
  secretAccessKey: string;
  /** For temporary credentials (a role's). */
  sessionToken?: string;
}

const hex = (b: ArrayBuffer) => Array.from(new Uint8Array(b), (x) => x.toString(16).padStart(2, "0")).join("");
const sha256 = async (s: string) => hex(await crypto.subtle.digest("SHA-256", utf8(s)));

async function hmac(key: ArrayBuffer | Uint8Array, s: string): Promise<ArrayBuffer> {
  const k = await crypto.subtle.importKey("raw", key as BufferSource, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return crypto.subtle.sign("HMAC", k, utf8(s));
}

/** The headers that sign a POST of `body` to `url` for `service`. */
export async function signAws(
  c: AwsCredentials,
  service: string,
  url: string,
  body: string,
  contentType: string,
  now = new Date(),
  method = "POST",
): Promise<Record<string, string>> {
  const u = new URL(url);
  const amzDate = now.toISOString().replace(/[-:]/g, "").replace(/\.\d{3}/, "");
  const day = amzDate.slice(0, 8);
  const payloadHash = await sha256(body);
  const headers: Record<string, string> = {
    "content-type": contentType,
    host: u.host,
    "x-amz-content-sha256": payloadHash,
    "x-amz-date": amzDate,
    ...(c.sessionToken ? { "x-amz-security-token": c.sessionToken } : {}),
  };
  const names = Object.keys(headers).sort();
  const canonical = [
    method,
    u.pathname || "/",
    u.searchParams.toString(),
    ...names.map((n) => `${n}:${headers[n]!.trim()}`),
    "",
    names.join(";"),
    payloadHash,
  ].join("\n");
  const scope = `${day}/${c.region}/${service}/aws4_request`;
  const toSign = ["AWS4-HMAC-SHA256", amzDate, scope, await sha256(canonical)].join("\n");
  let key = await hmac(utf8(`AWS4${c.secretAccessKey}`), day);
  key = await hmac(key, c.region);
  key = await hmac(key, service);
  key = await hmac(key, "aws4_request");
  const signature = hex(await hmac(key, toSign));
  const { host: _host, ...rest } = headers;
  return {
    ...rest,
    authorization: `AWS4-HMAC-SHA256 Credential=${c.accessKeyId}/${scope}, SignedHeaders=${names.join(";")}, Signature=${signature}`,
  };
}
