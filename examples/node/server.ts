// direct-auth on Node with a SQLite file: `node --env-file=.env server.ts`. For Postgres, `pgSql(new Pool())` from
// "direct-auth/postgres" in place of openSqlite.
import { authFromEnv, createAuthServer } from "direct-auth";
import { openSqlite } from "direct-auth/sqlite";
import { serve } from "direct-auth/node";

const server = await createAuthServer({ sql: await openSqlite(process.env.DATABASE_PATH ?? "auth.db"), ...authFromEnv(process.env) });

// Spent codes and old counters, once an hour.
setInterval(() => void server.auth.prune(), 60 * 60 * 1000).unref();

// Behind nginx, Caddy or Traefik, which set x-forwarded-for: true. Facing the internet directly: false.
serve(server, { port: Number(process.env.PORT ?? 8787), behindProxy: process.env.BEHIND_PROXY === "1" });
