/**
 * Node's own HTTP server in front of `createAuthServer`: for a VPS, a container, a laptop. Bun and Deno serve
 * `server.fetch` as it is (`Bun.serve({ fetch: server.fetch })`, `Deno.serve(server.fetch)`).
 *
 *   const server = await createAuthServer({ … });
 *   serve(server, { port: 8787 });
 */

import { createServer, type IncomingMessage, type Server } from "node:http";
import type { AuthServer } from "./server.ts";

export interface ServeOptions {
  port?: number;
  host?: string;
  /** Behind a proxy that sets `x-forwarded-for` (nginx, Caddy, Traefik): true takes the client's IP from it. */
  behindProxy?: boolean;
}

async function toRequest(req: IncomingMessage, behindProxy: boolean): Promise<Request> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    size += (chunk as Buffer).length;
    if (size > 256 * 1024) throw new Error("body too large");
    chunks.push(chunk as Buffer);
  }
  const headers = new Headers();
  for (const [k, v] of Object.entries(req.headers)) {
    if (v === undefined) continue;
    // Only what this process saw, or what its own proxy wrote: a client's own forwarding headers are dropped.
    if (k === "cf-connecting-ip") continue;
    if (!behindProxy && (k === "x-forwarded-for" || k === "x-real-ip")) continue;
    headers.set(k, Array.isArray(v) ? v.join(", ") : v);
  }
  if (!behindProxy && req.socket.remoteAddress) headers.set("x-real-ip", req.socket.remoteAddress);
  const proto = behindProxy ? String(req.headers["x-forwarded-proto"] ?? "http").split(",")[0] : "http";
  const url = `${proto}://${req.headers.host ?? "localhost"}${req.url ?? "/"}`;
  const body = req.method === "GET" || req.method === "HEAD" ? undefined : Buffer.concat(chunks);
  return new Request(url, { method: req.method, headers, body });
}

export function serve(server: Pick<AuthServer, "fetch">, o: ServeOptions = {}): Server {
  const http = createServer(async (req, res) => {
    try {
      const behind = o.behindProxy ?? false;
      // The caller's address, handed over as Deno.serve hands it: the socket's, or what the proxy in front says.
      const forwarded = String(req.headers["x-forwarded-for"] ?? "").split(",").map((s) => s.trim()).filter(Boolean);
      const ip = behind ? (forwarded.at(-1) ?? String(req.headers["x-real-ip"] ?? "")) : req.socket.remoteAddress;
      const response = await server.fetch(await toRequest(req, behind), { remoteAddr: { hostname: ip || undefined } });
      const headers: Record<string, string | string[]> = {};
      response.headers.forEach((v, k) => {
        if (k === "set-cookie") return;
        headers[k] = v;
      });
      const cookies = response.headers.getSetCookie?.() ?? [];
      if (cookies.length) headers["set-cookie"] = cookies;
      res.writeHead(response.status, headers);
      res.end(Buffer.from(await response.arrayBuffer()));
    } catch {
      res.writeHead(400, { "content-type": "application/json" });
      res.end('{"error":"bad_request"}');
    }
  });
  http.listen(o.port ?? 8787, o.host ?? "0.0.0.0");
  return http;
}
