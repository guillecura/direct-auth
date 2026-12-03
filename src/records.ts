/**
 * The DNS records a setup needs, ready to copy: the sign-in's own address, and what mail from the codes' sender
 * needs to land in the inbox. Each record is asked about over DNS-over-HTTPS (`present`), so the wizard can wait for
 * them; on a domain at Cloudflare, with a token the person gives (Zone DNS Edit), they can be made from here
 * (`cloudflare`). The token is only used for those calls: never printed, never written anywhere.
 */

import { lookup } from "./dns.ts";
import { base64 } from "./base64.ts";
import { signAws } from "./senders/aws.ts";

export type RecordType = "A" | "AAAA" | "CNAME" | "TXT" | "MX";

export interface DnsRecord {
  type: RecordType;
  /** The full name, `send.example.com`. */
  name: string;
  value: string;
  priority?: number;
  /** What it is for, a few words. */
  why: string;
  /**
   * How a record already there counts as this one: `exact` (the same value), `spf` (an SPF record that includes the
   * same mechanism), `dmarc` (any DMARC policy).
   */
  match?: "exact" | "spf" | "dmarc";
}

/** The records as aligned lines: type, name, value (priority before an MX's), and what for, dim. */
export function recordLines(records: readonly DnsRecord[], o: { dim?: (s: string) => string; code?: (s: string) => string; width?: number } = {}): string[] {
  const dim = o.dim ?? ((s: string) => s);
  const code = o.code ?? ((s: string) => s);
  const type = Math.max(4, ...records.map((r) => r.type.length)) + 2;
  const name = Math.max(4, ...records.map((r) => r.name.length)) + 2;
  const head = `${"Type".padEnd(type)}${"Name".padEnd(name)}Value`;
  const lines = [dim(head)];
  for (const r of records) {
    const value = r.type === "MX" ? `${r.priority ?? 10} ${r.value}` : r.value;
    lines.push(`${r.type.padEnd(type)}${code(r.name.padEnd(name))}${value}`);
    lines.push(dim(`${" ".repeat(type + name)}${r.why}`));
  }
  return lines;
}

const norm = (v: string) => v.trim().replace(/^"|"$/g, "").replace(/\.$/, "").toLowerCase();

/** Whether the record answers as it should over DNS-over-HTTPS. */
export async function present(r: DnsRecord, f: typeof fetch = fetch): Promise<boolean> {
  const found = await lookup(r.name, r.type, f);
  const want = norm(r.value);
  if (r.match === "dmarc") return found.some((v) => /^v=dmarc1\b/i.test(norm(v)));
  if (r.match === "spf") {
    const mechanism = want.split(/\s+/).find((m) => /^(include:|ip4:|ip6:|a:|mx)/.test(m));
    return found.some((v) => /^v=spf1\b/i.test(norm(v)) && (!mechanism || norm(v).split(/\s+/).includes(mechanism)));
  }
  if (r.type === "MX") return found.some((v) => norm(v).split(/\s+/).pop() === want);
  if (r.type === "TXT") return found.some((v) => norm(v).replace(/\s+/g, "") === want.replace(/\s+/g, ""));
  return found.some((v) => norm(v) === want);
}

/** Which of the records aren't there yet. */
export async function missing(records: readonly DnsRecord[], f: typeof fetch = fetch): Promise<DnsRecord[]> {
  const out: DnsRecord[] = [];
  for (const r of records) if (!(await present(r, f).catch(() => false))) out.push(r);
  return out;
}

/**
 * Asked again every `everyMs` until all answer, or `timeoutMs` passes, or `stop()` says so; `tick` hears what is
 * still missing each round. What is still missing at the end, or none.
 */
export async function waitFor(
  records: readonly DnsRecord[],
  o: { f?: typeof fetch; everyMs?: number; timeoutMs?: number; tick?: (left: DnsRecord[]) => void; stop?: () => boolean; sleep?: (ms: number) => Promise<void> } = {},
): Promise<DnsRecord[]> {
  const sleep = o.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const until = Date.now() + (o.timeoutMs ?? 5 * 60_000);
  let left = await missing(records, o.f);
  while (left.length && Date.now() < until && !o.stop?.()) {
    o.tick?.(left);
    await sleep(o.everyMs ?? 10_000);
    left = await missing(left, o.f);
  }
  return left;
}

const DMARC = (domain: string): DnsRecord => ({ type: "TXT", name: `_dmarc.${domain}`, value: "v=DMARC1; p=none", why: "DMARC: Gmail and Yahoo ask for one", match: "dmarc" });

/**
 * What the mail sender needs on `domain`, asked of the sender itself where its API says (Resend, Mailgun, SendGrid,
 * SES), or the parts that are always the same where it doesn't. `note` says what can't be known from here.
 */
export async function mailRecords(sender: string, domain: string, env: Record<string, string | undefined>, f: typeof fetch = fetch): Promise<{ records: DnsRecord[]; note?: string }> {
  const d = domain.toLowerCase();
  const full = (name: string) => (name === "@" || name === "" ? d : name.endsWith(`.${d}`) || name === d ? name : `${name}.${d}`);
  try {
    switch (sender) {
      case "resend": {
        const headers = { authorization: `Bearer ${env.RESEND_API_KEY}` };
        const list = (await (await f("https://api.resend.com/domains", { headers })).json()) as { data?: { id: string; name: string }[] };
        const found = list.data?.find((x) => x.name === d);
        if (!found) return { records: [DMARC(d)], note: `${d} isn't in your Resend account yet: add it under Domains, and its records show here.` };
        const one = (await (await f(`https://api.resend.com/domains/${found.id}`, { headers })).json()) as {
          records?: { record: string; name: string; type: RecordType; value: string; priority?: number }[];
        };
        const records: DnsRecord[] = (one.records ?? []).map((r) => ({
          type: r.type,
          name: full(r.name),
          value: r.value,
          priority: r.priority,
          why: r.record === "DKIM" ? "DKIM: Resend signs the mail" : r.type === "MX" ? "bounces come back to Resend" : "SPF: Resend may send for you",
          match: /^v=spf1/i.test(r.value) ? "spf" : "exact",
        }));
        return { records: [...records, DMARC(d)] };
      }
      case "mailgun": {
        const host = env.MAILGUN_REGION === "eu" ? "https://api.eu.mailgun.net" : "https://api.mailgun.net";
        const md = env.MAILGUN_DOMAIN || d;
        const r = await f(`${host}/v3/domains/${encodeURIComponent(md)}`, { headers: { authorization: `Basic ${base64(`api:${env.MAILGUN_API_KEY}`)}` } });
        if (!r.ok) return { records: [DMARC(d)], note: `Mailgun didn't answer for ${md} (${r.status}): its records are under Sending, Domains.` };
        const body = (await r.json()) as { sending_dns_records?: { record_type: RecordType; name: string; value: string }[] };
        const records: DnsRecord[] = (body.sending_dns_records ?? []).map((x) => ({
          type: x.record_type,
          name: x.name,
          value: x.value,
          why: x.record_type === "CNAME" ? "tracking links" : /^v=spf1/i.test(x.value) ? "SPF: Mailgun may send for you" : "DKIM: Mailgun signs the mail",
          match: /^v=spf1/i.test(x.value) ? "spf" : "exact",
        }));
        return { records: [...records, DMARC(d)] };
      }
      case "sendgrid": {
        const r = await f("https://api.sendgrid.com/v3/whitelabel/domains", { headers: { authorization: `Bearer ${env.SENDGRID_API_KEY}` } });
        if (!r.ok) return { records: [DMARC(d)], note: "SendGrid didn't list the domain (the key may lack Sender Authentication): its records are under Settings, Sender Authentication." };
        const list = (await r.json()) as { domain: string; dns: Record<string, { host: string; data: string; type: string }> }[];
        const found = list.find((x) => x.domain === d);
        if (!found) return { records: [DMARC(d)], note: `${d} isn't authenticated in SendGrid yet: Settings, Sender Authentication, Authenticate Your Domain.` };
        const records: DnsRecord[] = Object.entries(found.dns).map(([k, x]) => ({
          type: x.type.toUpperCase() as RecordType,
          name: x.host,
          value: x.data,
          why: k.startsWith("dkim") ? "DKIM: SendGrid signs the mail" : "SPF and bounces, through SendGrid",
        }));
        return { records: [...records, DMARC(d)] };
      }
      case "ses": {
        const region = env.AWS_REGION ?? "us-east-1";
        const url = `https://email.${region}.amazonaws.com/v2/email/identities/${encodeURIComponent(d)}`;
        const creds = { region, accessKeyId: env.AWS_ACCESS_KEY_ID ?? "", secretAccessKey: env.AWS_SECRET_ACCESS_KEY ?? "", sessionToken: env.AWS_SESSION_TOKEN };
        const headers = await signAws(creds, "ses", url, "", "application/json", new Date(), "GET");
        const r = await f(url, { headers });
        if (!r.ok) return { records: [{ type: "TXT", name: d, value: "v=spf1 include:amazonses.com ~all", why: "SPF: SES may send for you", match: "spf" }, DMARC(d)], note: `SES didn't answer for ${d} (${r.status}): verify the domain in the SES console, and its DKIM records show here.` };
        const body = (await r.json()) as { DkimAttributes?: { Tokens?: string[] } };
        const dkim: DnsRecord[] = (body.DkimAttributes?.Tokens ?? []).map((t) => ({ type: "CNAME", name: `${t}._domainkey.${d}`, value: `${t}.dkim.amazonses.com`, why: "DKIM: SES signs the mail" }));
        return { records: [...dkim, { type: "TXT", name: d, value: "v=spf1 include:amazonses.com ~all", why: "SPF: SES may send for you", match: "spf" }, DMARC(d)] };
      }
      case "postmark":
        return { records: [DMARC(d)], note: "Postmark's DKIM and Return-Path records are on its Sender Signatures page (a server token can't read them)." };
      default:
        return { records: [DMARC(d)], note: "Your mail server's own SPF and DKIM: from its setup." };
    }
  } catch (error) {
    return { records: [DMARC(d)], note: `The sender couldn't be asked for its records: ${error instanceof Error ? error.message : String(error)}.` };
  }
}

/** The record that points the sign-in's address at a server of one's own. */
export function serverRecords(domain: string, ip: string): DnsRecord[] {
  return [{ type: ip.includes(":") ? "AAAA" : "A", name: domain, value: ip, why: "the sign-in's address, at your server", match: "exact" }];
}

// --- Cloudflare's API, for a domain there ---

export interface Cloudflare {
  /** The zone `name` is in (its id and name), or null when the token can't see one. */
  zoneOf(name: string): Promise<{ id: string; name: string } | null>;
  /** The records of `type` at `name`. */
  list(zone: string, type: RecordType, name: string): Promise<{ id: string; content: string }[]>;
  create(zone: string, r: DnsRecord): Promise<void>;
  update(zone: string, id: string, r: DnsRecord): Promise<void>;
  /** Whether the token works at all (Cloudflare's own check). */
  verify(): Promise<boolean>;
}

export class CloudflareError extends Error {
  override name = "CloudflareError";
}

export function cloudflare(token: string, f: typeof fetch = fetch): Cloudflare {
  const api = async <T>(method: string, path: string, body?: unknown): Promise<T> => {
    const r = await f(`https://api.cloudflare.com/client/v4${path}`, {
      method,
      headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const json = (await r.json().catch(() => ({}))) as { success?: boolean; result?: T; errors?: { message: string }[] };
    if (!r.ok || !json.success) throw new CloudflareError(json.errors?.map((e) => e.message).join("; ") || `Cloudflare answered ${r.status}`);
    return json.result as T;
  };
  const content = (r: DnsRecord) => (r.type === "TXT" && !/^".*"$/.test(r.value) ? `"${r.value}"` : r.value);
  const payload = (r: DnsRecord) => ({ type: r.type, name: r.name, content: content(r), ttl: 1, proxied: false, ...(r.type === "MX" ? { priority: r.priority ?? 10 } : {}) });
  return {
    async verify() {
      try {
        const r = await api<{ status: string }>("GET", "/user/tokens/verify");
        return r.status === "active";
      } catch {
        return false;
      }
    },
    async zoneOf(name) {
      const labels = name.toLowerCase().replace(/\.$/, "").split(".");
      for (let i = 0; i < labels.length - 1; i += 1) {
        const candidate = labels.slice(i).join(".");
        const zones = await api<{ id: string; name: string }[]>("GET", `/zones?name=${encodeURIComponent(candidate)}`);
        if (zones.length) return { id: zones[0]!.id, name: zones[0]!.name };
      }
      return null;
    },
    list: (zone, type, name) => api("GET", `/zones/${zone}/dns_records?type=${type}&name=${encodeURIComponent(name)}`),
    create: async (zone, r) => void (await api("POST", `/zones/${zone}/dns_records`, payload(r))),
    update: async (zone, id, r) => void (await api("PUT", `/zones/${zone}/dns_records/${id}`, payload(r))),
  };
}

/**
 * What to do at Cloudflare to have `records`: those already right are left alone; a record of the same type and name
 * with another value is replaced only for an exact one (an A, a CNAME, a DKIM key), and an SPF one gets the
 * mechanism added; the rest are made.
 */
export async function planCloudflare(cf: Cloudflare, zone: string, records: readonly DnsRecord[]): Promise<{ record: DnsRecord; action: "create" | "update" | "keep"; id?: string; value?: string }[]> {
  const plan: { record: DnsRecord; action: "create" | "update" | "keep"; id?: string; value?: string }[] = [];
  for (const r of records) {
    const there = await cf.list(zone, r.type, r.name);
    const values = there.map((x) => ({ id: x.id, v: norm(x.content) }));
    if (r.match === "dmarc" && values.some((x) => /^v=dmarc1\b/.test(x.v))) {
      plan.push({ record: r, action: "keep" });
      continue;
    }
    if (r.match === "spf") {
      const spf = values.find((x) => /^v=spf1\b/.test(x.v));
      const mechanism = norm(r.value).split(/\s+/).find((m) => /^(include:|ip4:|ip6:)/.test(m));
      if (spf && mechanism && !spf.v.split(/\s+/).includes(mechanism)) {
        const merged = spf.v.replace(/\s+([~?+-]?all)$/, ` ${mechanism} $1`);
        plan.push({ record: { ...r, value: merged.includes(mechanism) ? merged : `${spf.v} ${mechanism}` }, action: "update", id: spf.id });
        continue;
      }
      if (spf) {
        plan.push({ record: r, action: "keep" });
        continue;
      }
    }
    const want = norm(r.type === "MX" ? r.value : r.value);
    if (values.some((x) => (r.type === "TXT" ? x.v.replace(/\s+/g, "") === want.replace(/\s+/g, "") : x.v === want))) {
      plan.push({ record: r, action: "keep" });
      continue;
    }
    const replaceable = (r.type === "A" || r.type === "AAAA" || r.type === "CNAME") && values.length === 1;
    plan.push(replaceable ? { record: r, action: "update", id: values[0]!.id } : { record: r, action: "create" });
  }
  return plan;
}

/** Whether the domain's DNS is at Cloudflare: the zone's name servers, found walking up from `name`. */
export async function onCloudflare(name: string, f: typeof fetch = fetch): Promise<boolean> {
  const labels = name.toLowerCase().replace(/\.$/, "").split(".");
  for (let i = 0; i < labels.length - 1; i += 1) {
    const ns = await lookup(labels.slice(i).join("."), "NS", f).catch(() => [] as string[]);
    if (ns.length) return ns.every((n) => /\.ns\.cloudflare\.com\.?$/i.test(n));
  }
  return false;
}

/**
 * Whether the sign-in answers at its own address: the name resolves (over DNS-over-HTTPS, so a cache here doesn't
 * fool it), and `<issuer>/.well-known/openid-configuration` says that issuer. What is wrong, or nothing.
 */
export async function issuerProblem(issuer: string, f: typeof fetch = fetch): Promise<string | undefined> {
  const url = new URL(issuer);
  if (url.hostname !== "localhost" && !/^[\d.]+$|:/.test(url.hostname)) {
    const [a, aaaa, cname] = await Promise.all([lookup(url.hostname, "A", f), lookup(url.hostname, "AAAA", f), lookup(url.hostname, "CNAME", f)]).catch(
      () => [[], [], []] as string[][],
    );
    if (!a.length && !aaaa.length && !cname.length) return `${url.hostname} has no DNS record yet`;
  }
  const at = `${issuer.replace(/\/+$/, "")}/.well-known/openid-configuration`;
  let r: Response;
  try {
    r = await f(at, { headers: { accept: "application/json" }, signal: AbortSignal.timeout(10_000) });
  } catch (error) {
    return `${at} didn't answer (${error instanceof Error ? error.message : String(error)})`;
  }
  if (!r.ok) return `${at} answered ${r.status}`;
  const said = ((await r.json().catch(() => ({}))) as { issuer?: string }).issuer;
  if (said !== issuer) return `${at} names another issuer: ${said ?? "none"}`;
  return undefined;
}
