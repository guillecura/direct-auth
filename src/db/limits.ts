/**
 * Fixed-window counters in the database, so the limits hold across instances (several Workers, several Node
 * processes): one row per key and window, gone once the window is.
 */

import { num, type Sql } from "./sql.ts";

export interface Limit {
  /** How many in one window. */
  max: number;
  /** The window, in milliseconds. */
  window: number;
}

/** Counts one more for `key`; true while the window's count is within `limit.max`. */
export async function hit(sql: Sql, key: string, limit: Limit, now = Date.now()): Promise<boolean> {
  const start = Math.floor(now / limit.window) * limit.window;
  const id = `${key}@${start}`;
  await sql.run(
    `insert into {limits} (key, count, expires_at) values (?, 1, ?)
     on conflict (key) do update set count = {limits}.count + 1`,
    [id, start + limit.window],
  );
  const [row] = await sql.all<{ count: unknown }>(`select count from {limits} where key = ?`, [id]);
  return num(row?.count) <= limit.max;
}

/** How many `key` has had in this window, without counting one more. */
export async function count(sql: Sql, key: string, limit: Limit, now = Date.now()): Promise<number> {
  const start = Math.floor(now / limit.window) * limit.window;
  const [row] = await sql.all<{ count: unknown }>(`select count from {limits} where key = ?`, [`${key}@${start}`]);
  return num(row?.count);
}

export async function pruneLimits(sql: Sql, now = Date.now()): Promise<void> {
  await sql.run(`delete from {limits} where expires_at < ?`, [now]);
}
