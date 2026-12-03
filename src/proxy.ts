/**
 * The sign-in on an address of your own while the server runs on Supabase: a small Cloudflare Worker on that
 * address (`auth.example.com`) that passes `/auth/…` to the Edge Function. The issuer is then
 * `https://auth.example.com/auth`, in every token and every app, and moving the server later (a VPS, a container) is
 * pointing that address somewhere else: nobody signs in again.
 *
 * The Worker tells the server who is asking (`x-direct-auth-ip`, for the rate limits), with a secret only the two
 * share (`DIRECT_AUTH_PROXY_SECRET`): a request that reaches the function another way can't claim an IP.
 */

export interface ProxyOptions {
  /** The address, `auth.example.com`. */
  domain: string;
  /** Where the requests go: `https://<ref>.supabase.co/functions/v1/auth`. */
  target: string;
  /** The Worker's name (`direct-auth-proxy`). */
  name?: string;
}

export const PROXY_WORKER = `// direct-auth's proxy: ${"`"}https://<your domain>/auth/...${"`"} to the server (made by npx direct-auth init).
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname !== "/auth" && !url.pathname.startsWith("/auth/")) return new Response("Not found", { status: 404 });
    const target = new URL(env.TARGET.replace(/\\/+$/, "") + url.pathname.slice("/auth".length) + url.search);
    const headers = new Headers(request.headers);
    headers.delete("host");
    // Who is asking, vouched for with the secret the server shares: what a client sends under these names goes.
    headers.set("x-direct-auth-ip", request.headers.get("cf-connecting-ip") ?? "");
    headers.set("x-direct-auth-proxy", env.DIRECT_AUTH_PROXY_SECRET ?? "");
    const body = request.method === "GET" || request.method === "HEAD" ? undefined : await request.arrayBuffer();
    return fetch(target, { method: request.method, headers, body, redirect: "manual" });
  },
};
`;

export function proxyFiles(o: ProxyOptions): Record<string, string> {
  return {
    "src/index.js": PROXY_WORKER,
    "wrangler.toml": [
      `name = "${o.name ?? "direct-auth-proxy"}"`,
      `main = "src/index.js"`,
      `compatibility_date = "2026-11-01"`,
      // A custom domain: Cloudflare makes its DNS record and certificate when the Worker is deployed.
      `routes = [{ pattern = "${o.domain}", custom_domain = true }]`,
      "",
      "[vars]",
      `TARGET = "${o.target}"`,
      "",
      "# The secret the server shares (DIRECT_AUTH_PROXY_SECRET): npx wrangler secret put DIRECT_AUTH_PROXY_SECRET",
      "",
    ].join("\n"),
  };
}
