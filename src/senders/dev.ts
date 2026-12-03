/**
 * For development: the code is written to the server's log instead of being sent. It refuses to run in production
 * (`NODE_ENV=production`, or `DIRECT_AUTH_DEV` not set to 1), so a deployment never logs a working code.
 */

import type { Sender } from "./types.ts";

export function devSender(env: Record<string, string | undefined> = globalThis.process?.env ?? {}, log: (line: string) => void = console.log): Sender {
  if (env.NODE_ENV === "production" || env.DIRECT_AUTH_DEV !== "1") {
    throw new Error("devSender only runs with DIRECT_AUTH_DEV=1 and outside production");
  }
  return async (m) => {
    log(`[direct-auth] ${m.channel} code for ${m.to}: ${m.code}`);
    return { ok: true };
  };
}
