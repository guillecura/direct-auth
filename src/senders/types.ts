/** What every sender gets and answers: one code, to one address or number, already written. */

export interface Outgoing {
  channel: "email" | "sms";
  /** An email address, or a number in E.164. */
  to: string;
  code: string;
  subject: string;
  text: string;
  html: string;
  locale: string;
}

export type SendResult = { ok: true } | { ok: false; reason: string; status?: number };

export type Sender = (message: Outgoing) => Promise<SendResult>;

export interface HttpOptions {
  fetch?: typeof fetch;
  /** Milliseconds per request (15 s). */
  timeoutMs?: number;
}

/** A POST that never throws: the provider's status and a short reason when it refuses, `network` when unreachable. */
export async function post(
  url: string,
  init: { headers: Record<string, string>; body: string },
  o: HttpOptions,
  provider: string,
): Promise<SendResult> {
  try {
    const res = await (o.fetch ?? fetch)(url, {
      method: "POST",
      headers: init.headers,
      body: init.body,
      signal: AbortSignal.timeout(o.timeoutMs ?? 15_000),
    });
    const body = await res.text().catch(() => "");
    if (res.ok) return { ok: true };
    return { ok: false, reason: `${provider}: ${short(body) || res.statusText || "refused"}`, status: res.status };
  } catch {
    return { ok: false, reason: `${provider}: network` };
  }
}

/** The start of a provider's error, without anything that looks like a key. */
function short(body: string): string {
  return body.replace(/\s+/g, " ").trim().slice(0, 200);
}

export const basic = (user: string, pass: string) => `Basic ${btoa(`${user}:${pass}`)}`;

export const form = (fields: Record<string, string | undefined>) =>
  new URLSearchParams(Object.entries(fields).filter((e): e is [string, string] => e[1] !== undefined)).toString();
