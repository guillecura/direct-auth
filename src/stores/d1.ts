import type { Sql } from "../db/sql.ts";

/** The parts of Cloudflare's D1 binding the store uses, so this needs no types package. */
export interface D1Like {
  prepare(sql: string): {
    bind(...values: unknown[]): {
      all<T>(): Promise<{ results: T[] }>;
      run(): Promise<{ meta: { changes?: number } }>;
    };
  };
  batch(statements: unknown[]): Promise<unknown>;
}

/** What D1 binds: numbers for booleans, null for nothing (it refuses `undefined`). */
const values = (params: readonly unknown[]) => params.map((v) => (typeof v === "boolean" ? Number(v) : v === undefined ? null : v));

/**
 * A store on a D1 database (the binding from `wrangler.toml`). D1 takes at most 100
 * values in one statement; the server's statements stay under it.
 */
export function d1Sql(db: D1Like): Sql {
  return {
    dialect: "sqlite",
    async all<T>(sql: string, params: readonly unknown[] = []) {
      return (await db.prepare(sql).bind(...values(params)).all<T>()).results;
    },
    async run(sql, params = []) {
      const { meta } = await db.prepare(sql).bind(...values(params)).run();
      return { changes: meta.changes ?? 0 };
    },
    async batch(statements) {
      // D1 runs a batch as one transaction.
      if (statements.length) await db.batch(statements.map(([sql, params]) => db.prepare(sql).bind(...values(params))));
    },
  };
}
