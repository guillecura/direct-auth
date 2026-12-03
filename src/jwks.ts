/**
 * A provider's published keys (Apple's, Google's), fetched once and kept as long as the provider's `Cache-Control`
 * says (an hour when it says nothing, a day at most). A `kid` that isn't there makes one fetch, at most once a
 * minute: providers rotate keys, and a token signed with a new one shouldn't wait out the cache. Single-flight, so a
 * cold start with many sign-ins at once fetches once.
 */

import type { Algorithm, PublicJwk } from "./jwt.ts";

export interface JwksOptions {
  fetch?: typeof fetch;
  /** Milliseconds per request (10 s). */
  timeoutMs?: number;
}

export interface Jwks {
  key(kid: string | undefined, alg: Algorithm): Promise<PublicJwk | null | "unavailable">;
}

const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const MINUTE = 60_000;

function maxAge(res: Response): number {
  const m = /max-age=(\d+)/.exec(res.headers.get("cache-control") ?? "");
  return m ? Math.min(Number(m[1]) * 1000, DAY) : HOUR;
}

const kty = (alg: Algorithm) => (alg === "ES256" ? "EC" : "RSA");

export function remoteJwks(url: string, o: JwksOptions = {}): Jwks {
  let keys: PublicJwk[] = [];
  let until = 0;
  let lastFetch = 0;
  let flight: Promise<boolean> | null = null;

  const refresh = () =>
    (flight ??= (async () => {
      lastFetch = Date.now();
      try {
        const res = await (o.fetch ?? fetch)(url, { signal: AbortSignal.timeout(o.timeoutMs ?? 10_000) });
        if (!res.ok) return false;
        const body = (await res.json()) as { keys?: unknown };
        if (!Array.isArray(body.keys)) return false;
        keys = body.keys.filter((k): k is PublicJwk => typeof k === "object" && k !== null);
        until = Date.now() + maxAge(res);
        return true;
      } catch {
        return false;
      } finally {
        flight = null;
      }
    })());

  const find = (kid: string | undefined, alg: Algorithm) =>
    keys.find((k) => k.kty === kty(alg) && (k.alg === undefined || k.alg === alg) && (kid === undefined || k.kid === kid)) ?? null;

  return {
    async key(kid, alg) {
      if (Date.now() >= until) {
        const ok = await refresh();
        if (!ok && !keys.length) return "unavailable";
      }
      const found = find(kid, alg);
      if (found || Date.now() - lastFetch < MINUTE) return found;
      await refresh();
      return find(kid, alg);
    },
  };
}

/** Keys held in memory: this server's own, or a test's. */
export function staticJwks(keys: readonly PublicJwk[]): Jwks {
  return {
    async key(kid, alg) {
      return keys.find((k) => k.kty === kty(alg) && (kid === undefined || k.kid === kid)) ?? null;
    },
  };
}
