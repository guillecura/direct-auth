/**
 * One-time codes by email or SMS: six digits, ten minutes, five tries, kept as an HMAC (never the code), the newest
 * one the only one that works. Asking for one is limited per address or number, per IP, and for SMS per calling
 * code and per day, with the counters in the database so they hold across instances.
 */

import { hmac, randomCode, same } from "./crypto.ts";
import { count, hit, type Limit } from "./db/limits.ts";
import { num, type Sql } from "./db/sql.ts";

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

export interface CodeLimits {
  /** Codes one address or number may ask for (5 an hour). */
  perTarget: Limit;
  /** Codes one IP may ask for, any channel (20 an hour). */
  perIp: Limit;
  /** Seconds between two codes to the same target (30). */
  resendAfter: number;
  /** SMS per calling code (50 an hour). */
  perPrefix: Limit;
  /** SMS in all (500 a day). */
  smsPerDay: Limit;
  /** Codes one IP may try, right or wrong, any address (60 an hour): guessing across many addresses. */
  verifyPerIp: Limit;
  /** Password sign-ins one IP may try (30 an hour). */
  passwordPerIp: Limit;
  /** Password sign-ins one IP may try on one address (10 an hour). */
  passwordPerIpAccount: Limit;
  /**
   * Password sign-ins one address may be tried with from anywhere (100 a day): loose enough that someone else can't
   * easily lock the owner out, tight enough against guessing from many IPs. A code still gets the owner in.
   */
  passwordPerAccount: Limit;
  /** Passwords one signed-in user may set (10 an hour): each is a long hash to make. */
  passwordSetPerUser: Limit;
  /** Guests one IP may make (30 an hour). */
  guestPerIp: Limit;
  /** GitHub sign-ins per IP (each is three calls to GitHub). */
  githubPerIp: Limit;
  /** Guests made in all when the caller's IP isn't known (300 an hour). */
  guestWithoutIp: Limit;
  /** Refreshes one IP may make (1,000 an hour: many apps can share one address). */
  refreshPerIp: Limit;
}

export const DEFAULT_LIMITS: CodeLimits = {
  perTarget: { max: 5, window: HOUR },
  perIp: { max: 20, window: HOUR },
  resendAfter: 30,
  perPrefix: { max: 50, window: HOUR },
  smsPerDay: { max: 500, window: DAY },
  verifyPerIp: { max: 60, window: HOUR },
  passwordPerIp: { max: 30, window: HOUR },
  passwordPerIpAccount: { max: 10, window: HOUR },
  passwordPerAccount: { max: 100, window: DAY },
  passwordSetPerUser: { max: 10, window: HOUR },
  guestPerIp: { max: 30, window: HOUR },
  githubPerIp: { max: 60, window: HOUR },
  guestWithoutIp: { max: 300, window: HOUR },
  refreshPerIp: { max: 1000, window: HOUR },
};

export interface CodeOptions {
  digits?: number;
  /** Minutes a code lasts (10). */
  minutes?: number;
  /** Wrong tries before a code stops working (5). */
  attempts?: number;
}

export type StartFailure = "rate_limited" | "too_soon";

export async function createCode(
  sql: Sql,
  key: CryptoKey,
  a: { channel: "email" | "sms"; target: string; ip?: string; prefix?: string; limits: CodeLimits; options: CodeOptions; now?: number },
): Promise<{ ok: true; code: string; minutes: number } | { ok: false; reason: StartFailure }> {
  const now = a.now ?? Date.now();
  const [last] = await sql.all<{ created_at: unknown }>(
    `select created_at from {codes} where channel = ? and target = ? order by created_at desc limit 1`,
    [a.channel, a.target],
  );
  if (last && now - num(last.created_at) < a.limits.resendAfter * 1000) return { ok: false, reason: "too_soon" };

  // The IP first, and nothing counted unless every limit has room: a request refused by one limit doesn't use up
  // another (the victim's address, the day's SMS).
  const checks: [string, Limit][] = [];
  if (a.ip) checks.push([`code-ip:${a.ip}`, a.limits.perIp]);
  checks.push([`code:${a.channel}:${a.target}`, a.limits.perTarget]);
  if (a.channel === "sms") {
    if (a.prefix) checks.push([`sms-prefix:${a.prefix}`, a.limits.perPrefix]);
    checks.push(["sms-day", a.limits.smsPerDay]);
  }
  for (const [k, limit] of checks) {
    if ((await count(sql, k, limit, now)) >= limit.max) return { ok: false, reason: "rate_limited" };
  }
  for (const [k, limit] of checks) {
    if (!(await hit(sql, k, limit, now))) return { ok: false, reason: "rate_limited" };
  }

  const minutes = a.options.minutes ?? 10;
  const code = randomCode(a.options.digits ?? 6);
  const id = crypto.randomUUID();
  await sql.batch([
    // Only the newest code works: the ones before it are spent.
    [`update {codes} set used_at = ? where channel = ? and target = ? and used_at is null`, [now, a.channel, a.target]],
    [
      `insert into {codes} (id, channel, target, hash, attempts, created_at, expires_at) values (?, ?, ?, ?, 0, ?, ?)`,
      [id, a.channel, a.target, await hmac(key, `${id}:${a.channel}:${a.target}:${code}`), now, now + minutes * MINUTE],
    ],
  ]);
  return { ok: true, code, minutes };
}

export type CheckFailure = "invalid_code" | "expired" | "too_many_attempts";

export async function checkCode(
  sql: Sql,
  key: CryptoKey,
  a: { channel: "email" | "sms"; target: string; code: string; options: CodeOptions; ip?: string; limits?: CodeLimits; now?: number },
): Promise<{ ok: true } | { ok: false; reason: CheckFailure | "rate_limited" }> {
  const now = a.now ?? Date.now();
  if (a.ip && a.limits && !(await hit(sql, `verify-ip:${a.ip}`, a.limits.verifyPerIp, now))) return { ok: false, reason: "rate_limited" };
  const [row] = await sql.all<{ id: string; hash: string; attempts: unknown; expires_at: unknown }>(
    `select id, hash, attempts, expires_at from {codes}
     where channel = ? and target = ? and used_at is null order by created_at desc limit 1`,
    [a.channel, a.target],
  );
  if (!row) return { ok: false, reason: "invalid_code" };
  if (num(row.expires_at) < now) return { ok: false, reason: "expired" };
  const max = a.options.attempts ?? 5;
  // A try is taken before the code is compared, in one statement: many guesses at once can't all get in under the
  // limit, since only `max` of them find a try left.
  const { changes: reserved } = await sql.run(
    `update {codes} set attempts = attempts + 1 where id = ? and used_at is null and attempts < ? and expires_at >= ?`,
    [row.id, max, now],
  );
  if (!reserved) return { ok: false, reason: num(row.attempts) >= max ? "too_many_attempts" : "invalid_code" };

  const code = a.code.replace(/\D/g, "");
  const good = same(await hmac(key, `${row.id}:${a.channel}:${a.target}:${code}`), row.hash);
  if (!good) return { ok: false, reason: num(row.attempts) + 1 >= max ? "too_many_attempts" : "invalid_code" };
  // Spent once: two requests with the same code can't both sign in.
  const { changes } = await sql.run(`update {codes} set used_at = ? where id = ? and used_at is null`, [now, row.id]);
  return changes ? { ok: true } : { ok: false, reason: "invalid_code" };
}

export async function pruneCodes(sql: Sql, now = Date.now()): Promise<void> {
  await sql.run(`delete from {codes} where expires_at < ?`, [now - DAY]);
}
