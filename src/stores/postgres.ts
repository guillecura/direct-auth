import { outsideQuotes, type Sql } from "../db/sql.ts";

/**
 * A Postgres client as node-postgres has it (`Pool` or `Client`), which is also
 * Neon's serverless driver, `@vercel/postgres`, and PGlite: `query(text, values)`
 * answering the rows and how many it touched.
 */
export interface PgLike {
  query(text: string, values?: unknown[]): Promise<{ rows: unknown[]; rowCount?: number | null; affectedRows?: number }>;
}

/** postgres.js (`import postgres from "postgres"`), which Supabase's Edge Functions use. */
export interface PostgresJsLike {
  unsafe(text: string, values?: unknown[]): Promise<unknown[] & { count?: number }>;
  begin<T>(fn: (tx: PostgresJsLike) => Promise<T>): Promise<T>;
}

/**
 * `?, ?, ?` as Postgres writes them, `$1, $2, $3`. A `?` inside a string, a quoted name, a comment or a dollar quote
 * is left alone; one in the SQL itself is always a value (so Postgres' jsonb `?` operators are written as functions,
 * `jsonb_exists(…)`, in a query that goes through here).
 */
export function numbered(sql: string): string {
  let n = 0;
  return outsideQuotes(sql, (code) => code.replace(/\?/g, () => `$${(n += 1)}`));
}

/** What every driver takes: null for nothing (postgres.js refuses `undefined`). */
const values = (params: readonly unknown[]) => params.map((v) => (v === undefined ? null : v));

/**
 * A pool (node-postgres', Neon's, Vercel's) gives each query to whichever connection is free, so `begin` and `commit`
 * sent to it could land on two. Pools count their connections; a client doesn't.
 */
interface Pool extends PgLike {
  connect(): Promise<PgLike & { release(): void }>;
  totalCount: number;
}
const isPool = (c: PgLike): c is Pool =>
  typeof (c as Partial<Pool>).connect === "function" && typeof (c as Partial<Pool>).totalCount === "number";

/**
 * A store on Postgres through a node-postgres–style client. Numbers that Postgres keeps as `bigint` come back as
 * the driver gives them (text, with node-postgres); the server reads every one with `Number`.
 */
export function pgSql(client: PgLike): Sql {
  return {
    dialect: "postgres",
    async all<T>(sql: string, params: readonly unknown[] = []) {
      return (await client.query(numbered(sql), values(params))).rows as T[];
    },
    async run(sql, params = []) {
      const r = await client.query(numbered(sql), values(params));
      return { changes: Number(r.rowCount ?? r.affectedRows ?? 0) };
    },
    async batch(statements) {
      if (!statements.length) return;
      const own = isPool(client) ? await client.connect() : null;
      const db: PgLike = own ?? client;
      try {
        await db.query("begin");
        try {
          for (const [sql, params] of statements) await db.query(numbered(sql), values(params));
          await db.query("commit");
        } catch (e) {
          await db.query("rollback").catch(() => undefined);
          throw e;
        }
      } finally {
        own?.release();
      }
    },
  };
}

/** A store on Postgres through postgres.js. */
export function postgresJsSql(sql: PostgresJsLike): Sql {
  return {
    dialect: "postgres",
    async all<T>(text: string, params: readonly unknown[] = []) {
      return [...(await sql.unsafe(numbered(text), values(params)))] as T[];
    },
    async run(text, params = []) {
      const r = await sql.unsafe(numbered(text), values(params));
      return { changes: Number(r.count ?? 0) };
    },
    async batch(statements) {
      if (!statements.length) return;
      await sql.begin(async (tx) => {
        for (const [text, params] of statements) await tx.unsafe(numbered(text), values(params));
      });
    },
  };
}
