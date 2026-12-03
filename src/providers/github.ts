/**
 * GitHub: not OpenID Connect, so the server finishes the OAuth flow itself. The app sends the code GitHub gave its
 * redirect, the redirect URI and the PKCE verifier; the server trades them for an access token (with the client
 * secret), reads who it is (`/user`) and the addresses GitHub checked (`/user/emails`), and keeps nothing of
 * GitHub's: the token is used for those two reads and dropped. The subject is GitHub's numeric id, which never
 * changes (a login name can).
 */

import { text, type IdentityResult } from "./identity.ts";

export interface GitHubOptions {
  /** The OAuth app's client ID (GitHub › Settings › Developer settings › OAuth Apps). */
  clientId: string;
  clientSecret: string;
  fetch?: typeof fetch;
  /** Where GitHub lives (`https://github.com`, `https://api.github.com`): a test's own. */
  web?: string;
  api?: string;
  /** How long each of GitHub's answers may take: 10 s, then `github_unavailable`. */
  timeoutMs?: number;
}

export interface GitHubExchange {
  code: string;
  redirectUri?: string;
  codeVerifier?: string;
}

export interface GitHubVerifier {
  exchange(a: GitHubExchange): Promise<IdentityResult>;
}

export function github(o: GitHubOptions): GitHubVerifier {
  if (!o.clientId || !o.clientSecret) throw new Error("github: clientId and clientSecret are both needed");
  const web = (o.web ?? "https://github.com").replace(/\/+$/, "");
  const api = (o.api ?? "https://api.github.com").replace(/\/+$/, "");
  // Each call waits a while at most: a GitHub that never answers can't hold the sign-in, or the server, forever.
  const f = (url: string, init: RequestInit) => (o.fetch ?? globalThis.fetch)(url, { ...init, signal: AbortSignal.timeout(o.timeoutMs ?? 10_000) });
  const headers = (token: string) => ({
    authorization: `Bearer ${token}`,
    accept: "application/vnd.github+json",
    "x-github-api-version": "2022-11-28",
    "user-agent": "direct-auth",
  });
  return {
    async exchange(a) {
      let token: string | undefined;
      try {
        const r = await f(`${web}/login/oauth/access_token`, {
          method: "POST",
          headers: { accept: "application/json", "content-type": "application/json", "user-agent": "direct-auth" },
          body: JSON.stringify({ client_id: o.clientId, client_secret: o.clientSecret, code: a.code, redirect_uri: a.redirectUri, code_verifier: a.codeVerifier }),
        });
        if (r.status >= 500) return { ok: false, reason: "github_unavailable" };
        const j = (await r.json().catch(() => ({}))) as { access_token?: unknown };
        token = text(j.access_token);
        // GitHub answers 200 with { error: "bad_verification_code" } and the like.
        if (!token) return { ok: false, reason: "github_invalid_code" };
        const [u, e] = await Promise.all([f(`${api}/user`, { headers: headers(token) }), f(`${api}/user/emails`, { headers: headers(token) })]);
        if (u.status >= 500 || e.status >= 500) return { ok: false, reason: "github_unavailable" };
        if (!u.ok) return { ok: false, reason: "github_invalid_code" };
        const user = (await u.json()) as { id?: unknown; name?: unknown; login?: unknown; avatar_url?: unknown };
        if (typeof user.id !== "number" && typeof user.id !== "string") return { ok: false, reason: "github_malformed" };
        // The primary address, only when GitHub checked it (the user:email scope lists them; without it, none).
        const emails = e.ok ? ((await e.json().catch(() => [])) as { email?: unknown; primary?: unknown; verified?: unknown }[]) : [];
        const primary = Array.isArray(emails) ? emails.find((m) => m.primary === true && m.verified === true) : undefined;
        const email = text(primary?.email)?.toLowerCase();
        return {
          ok: true,
          identity: {
            provider: "github",
            subject: String(user.id),
            email,
            emailVerified: !!email,
            name: text(user.name) ?? text(user.login),
            picture: text(user.avatar_url),
          },
        };
      } catch {
        return { ok: false, reason: "github_unavailable" };
      }
    },
  };
}
