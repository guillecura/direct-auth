// direct-auth as a Supabase Edge Function: `supabase functions deploy auth --no-verify-jwt` (the routes check their
// own tokens; a sign-in has none yet).
//
// The issuer is https://<project-ref>.supabase.co/functions/v1/auth: set it as DIRECT_AUTH_ISSUER, and add it in the
// dashboard under Authentication > Third-Party Auth, so the project's Data API and auth.uid() trust its tokens.
// The tables go in the project's own Postgres (auth_users, auth_identities…), beside the app's.
import postgres from "npm:postgres@3";
import { authFromEnv, createAuthServer } from "npm:direct-auth@0.1.1";
import { postgresJsSql } from "npm:direct-auth@0.1.1/postgres";

// The pooler takes no prepared statements.
const sql = postgres(Deno.env.get("SUPABASE_DB_URL")!, { prepare: false });

const server = await createAuthServer({
  sql: postgresJsSql(sql),
  // DIRECT_AUTH_*, APPLE_*, GOOGLE_CLIENT_IDS, MAIL_*, SMS_*: whatever `npx direct-auth init` uploaded.
  ...authFromEnv(Deno.env.toObject()),
  observe: (e) => console.error("auth", JSON.stringify(e)),
});

Deno.serve((req) => server.fetch(req));
