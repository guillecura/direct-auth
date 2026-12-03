// direct-auth on a VPS with Postgres, in a container. The proxy in front (Caddy, Traefik, nginx) sets
// x-forwarded-for and terminates TLS.
import pg from "pg";
import { authFromEnv, createAuthServer } from "direct-auth";
import { pgSql } from "direct-auth/postgres";
import { serve } from "direct-auth/node";

const server = await createAuthServer({ sql: pgSql(new pg.Pool({ connectionString: process.env.DATABASE_URL })), ...authFromEnv(process.env) });
setInterval(() => void server.auth.prune(), 60 * 60 * 1000).unref();
serve(server, { port: 8787, behindProxy: true });
