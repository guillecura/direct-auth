// direct-auth as a Cloudflare Worker with D1. The issuer is the Worker's URL with /auth (DIRECT_AUTH_ISSUER).
// SMTP needs sockets a Worker doesn't have here: use one of the HTTP mail senders (MAIL_SENDER=resend, …).
import { authFromEnv, createAuthServer, type AuthServer } from "direct-auth";
import { d1Sql, type D1Like } from "direct-auth/d1";

interface Env extends Record<string, unknown> {
  DB: D1Like;
}

let server: Promise<AuthServer> | null = null;

const strings = (env: Env) => Object.fromEntries(Object.entries(env).filter((e): e is [string, string] => typeof e[1] === "string"));

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    server ??= createAuthServer({ sql: d1Sql(env.DB), ...authFromEnv(strings(env)) });
    return (await server).fetch(req);
  },
  async scheduled(_event: unknown, env: Env): Promise<void> {
    server ??= createAuthServer({ sql: d1Sql(env.DB), ...authFromEnv(strings(env)) });
    await (await server).auth.prune();
  },
};
