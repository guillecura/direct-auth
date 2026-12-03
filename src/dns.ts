/**
 * `direct-auth dns <domain>`: whether a domain's DNS has what mail from it needs to land in the inbox rather than in
 * spam, asked over DNS-over-HTTPS (Cloudflare's JSON API), so it works the same on every machine with no `dig`.
 *
 *   SPF     a TXT `v=spf1 …` on the domain: which servers may send as it
 *   DMARC   a TXT `v=DMARC1; …` on `_dmarc.<domain>`: what receivers do with mail that fails SPF and DKIM
 *   DKIM    the sender's public key under `<selector>._domainkey.<domain>`, where the selector is the sender's
 *
 * Gmail and Yahoo turn down or bin mail with no SPF or no DMARC, so those two are what make it exit 1. DKIM is
 * checked where the sender's selector has a fixed name; SES's and Postmark's are random, and are said as such.
 * An MX on the domain is for receiving mail: sending codes doesn't need one.
 */

export const DOH_URL = "https://cloudflare-dns.com/dns-query";

export type MailService = "resend" | "postmark" | "mailgun" | "sendgrid" | "ses" | "smtp";

export const MAIL_SERVICES: readonly MailService[] = ["resend", "postmark", "mailgun", "sendgrid", "ses", "smtp"];

export interface DnsLine {
  /** `ok`: there and right. `missing`: not there, or wrong. `info`: what can't be checked, or worth knowing. */
  state: "ok" | "missing" | "info";
  text: string;
}

export interface DnsReport {
  domain: string;
  lines: DnsLine[];
  spf: boolean;
  dmarc: boolean;
}

export class DnsError extends Error {
  override name = "DnsError";
}

const TYPE = { A: 1, NS: 2, CNAME: 5, MX: 15, TXT: 16, AAAA: 28 } as const;

/** The records of one type at a name, as their text: TXT without its quotes (its strings joined), MX and CNAME as given. */
export async function lookup(name: string, type: keyof typeof TYPE, f: typeof fetch = fetch): Promise<string[]> {
  let body: { Status?: number; Answer?: { type: number; data: string }[] };
  try {
    const res = await f(`${DOH_URL}?name=${encodeURIComponent(name)}&type=${type}`, {
      headers: { accept: "application/dns-json" },
      signal: AbortSignal.timeout(10_000),
    });
    if (!res.ok) throw new DnsError(`DNS-over-HTTPS answered ${res.status} for ${name}`);
    body = (await res.json()) as typeof body;
  } catch (error) {
    if (error instanceof DnsError) throw error;
    throw new DnsError(`couldn't ask ${new URL(DOH_URL).host} about ${name}: ${error instanceof Error ? error.message : String(error)}`);
  }
  // 3 is NXDOMAIN: the name isn't there, so neither is any record.
  if (body.Status !== 0) return [];
  return (body.Answer ?? [])
    .filter((a) => a.type === TYPE[type])
    .map((a) => (type === "TXT" ? a.data.replace(/^"|"$/g, "").replace(/"\s*"/g, "") : a.data).trim());
}

const spfOf = (records: string[]) => records.filter((r) => /^v=spf1(\s|$)/i.test(r));

/** The domain of a from address: `Acme <hello@acme.com>` or `hello@acme.com`. */
export function domainOf(from: string): string | undefined {
  const address = /<([^>]+)>/.exec(from)?.[1] ?? from;
  return /@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\s*$/.exec(address.trim())?.[1]?.toLowerCase();
}

export async function checkMailDns(domain: string, o: { sender?: MailService; fetch?: typeof fetch } = {}): Promise<DnsReport> {
  const f = o.fetch ?? fetch;
  const d = domain.trim().toLowerCase().replace(/\.$/, "");
  const lines: DnsLine[] = [];
  const say = (state: DnsLine["state"], text: string) => lines.push({ state, text });

  // SPF. Resend sends with a return path on send.<domain>, and asks for the SPF there; the root's is then optional.
  const rootSpf = spfOf(await lookup(d, "TXT", f));
  const sendSpf = o.sender === "resend" ? spfOf(await lookup(`send.${d}`, "TXT", f)) : [];
  let spf = false;
  if (rootSpf.length > 1) say("missing", `SPF     ${d} has ${rootSpf.length} SPF records: only one may exist, merge them into one.`);
  else if (rootSpf.length === 1) {
    spf = true;
    say("ok", `SPF     ${d}: ${rootSpf[0]}`);
    if (o.sender === "mailgun" && !/include:mailgun\.org/i.test(rootSpf[0]!)) say("missing", "        It doesn't include Mailgun: add include:mailgun.org before the all.");
  }
  if (o.sender === "resend") {
    if (sendSpf.length) {
      spf = rootSpf.length <= 1;
      say("ok", `SPF     send.${d}: ${sendSpf[0]}`);
    } else say("missing", `SPF     send.${d}: none. Add the TXT Resend shows for it.`);
  } else if (!rootSpf.length) say("missing", `SPF     ${d}: none. Add a TXT on ${d} like v=spf1 include:<your sender's> ~all (your sender's DNS page has it).`);

  // DMARC.
  const dmarc = (await lookup(`_dmarc.${d}`, "TXT", f)).find((r) => /^v=DMARC1\b/i.test(r));
  if (dmarc) say("ok", `DMARC   _dmarc.${d}: ${dmarc}`);
  else say("missing", `DMARC   _dmarc.${d}: none. Add a TXT there: v=DMARC1; p=none (quarantine later, once reports are clean).`);

  // DKIM, where the sender's selector has a name to ask for.
  const dkimTxt = async (selectors: string[]) => {
    for (const s of selectors) {
      const name = `${s}._domainkey.${d}`;
      const found = (await lookup(name, "TXT", f)).find((r) => /(^|;)\s*p=/.test(r) || /^v=DKIM1/i.test(r));
      if (found) return name;
    }
    return undefined;
  };
  switch (o.sender) {
    case "resend": {
      const name = await dkimTxt(["resend"]);
      say(name ? "ok" : "missing", name ? `DKIM    ${name}` : `DKIM    resend._domainkey.${d}: none. Add the TXT Resend shows.`);
      const mx = await lookup(`send.${d}`, "MX", f);
      say(mx.length ? "ok" : "missing", mx.length ? `MX      send.${d}: ${mx[0]} (Resend's bounces)` : `MX      send.${d}: none. Add the MX Resend shows for it: bounces come back there.`);
      break;
    }
    case "mailgun": {
      const name = await dkimTxt(["mx", "k1", "smtp"]);
      say(name ? "ok" : "missing", name ? `DKIM    ${name}` : `DKIM    none at mx, k1 or smtp._domainkey.${d}. Add the TXT Mailgun shows under Sending › Domains.`);
      break;
    }
    case "sendgrid":
      for (const s of ["s1", "s2"]) {
        const name = `${s}._domainkey.${d}`;
        const cname = await lookup(name, "CNAME", f);
        say(cname.length ? "ok" : "missing", cname.length ? `DKIM    ${name} → ${cname[0]}` : `DKIM    ${name}: no CNAME. Add the one SendGrid shows under Sender Authentication.`);
      }
      break;
    case "ses":
      say("info", "DKIM    SES uses three CNAMEs with random selectors (<token>._domainkey): they can't be checked by name. The SES console says whether it sees them.");
      break;
    case "postmark":
      say("info", "DKIM    Postmark's selector is a timestamp (<date>pm._domainkey): it can't be checked by name. Postmark's Sender Signatures page says whether it sees it.");
      break;
    case "smtp":
      say("info", "DKIM    your mail server's own selector (<selector>._domainkey): check it with the server's DKIM setup (OpenDKIM, say).");
      say("info", "PTR     the server's IP needs a reverse DNS name (PTR) that matches its HELO name: set it at your VPS provider.");
      say("info", "Port 25 many VPS providers block it to stop spam: use 587 to a relay, or ask them to open it.");
      break;
    default:
      say("info", "DKIM    not checked: give --sender (resend, postmark, mailgun, sendgrid, ses, smtp) to look for its selector.");
  }

  say("info", `MX      on ${d} it is for receiving mail. Sending codes doesn't need one.`);
  return { domain: d, lines, spf, dmarc: Boolean(dmarc) };
}

/** The report as lines to print: ✓ there, ✗ missing, i to know. */
export function dnsText(r: DnsReport): string[] {
  const mark = { ok: "✓", missing: "✗", info: "i" } as const;
  return r.lines.map((l) => `${mark[l.state]} ${l.text}`);
}
