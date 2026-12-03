/**
 * Google: the ID token from Credential Manager (Android), Google Sign-In (iOS) or Google Identity Services (the web),
 * checked against Google's published keys. Its audience is the OAuth client it was asked for: on Android that is the
 * web client ID given as `serverClientId`, on iOS the iOS client ID, on the web the web client ID.
 */

import { remoteJwks, type Jwks, type JwksOptions } from "../jwks.ts";
import { verifyJwt } from "../jwt.ts";
import { text, truthy, type IdentityResult } from "./identity.ts";

export const GOOGLE_ISSUERS = ["https://accounts.google.com", "accounts.google.com"] as const;
export const GOOGLE_JWKS = "https://www.googleapis.com/oauth2/v3/certs";

export interface GoogleOptions extends JwksOptions {
  /** The OAuth client IDs whose tokens are accepted. */
  clientIds: readonly string[];
  /** Only accounts of these Google Workspace domains (the token's `hd`), when given. */
  domains?: readonly string[];
  jwks?: Jwks;
}

export interface GoogleVerifier {
  verify(idToken: string, o?: { nonce?: string; now?: number }): Promise<IdentityResult>;
}

export function google(options: GoogleOptions): GoogleVerifier {
  if (!options.clientIds.length) throw new Error("google: clientIds needs at least one OAuth client ID");
  const jwks = options.jwks ?? remoteJwks(GOOGLE_JWKS, options);
  return {
    async verify(idToken, o = {}) {
      const r = await verifyJwt(idToken, {
        key: (kid, alg) => jwks.key(kid, alg),
        issuer: GOOGLE_ISSUERS,
        audience: options.clientIds,
        algorithms: ["RS256"],
        nonce: o.nonce,
        now: o.now,
      });
      if (!r.ok) return { ok: false, reason: `google_${r.reason}` };
      const sub = text(r.claims.sub);
      if (!sub) return { ok: false, reason: "google_malformed" };
      if (options.domains?.length && !options.domains.includes(String(r.claims.hd ?? ""))) {
        return { ok: false, reason: "google_domain" };
      }
      const email = text(r.claims.email)?.toLowerCase();
      return {
        ok: true,
        identity: {
          provider: "google",
          subject: sub,
          email,
          emailVerified: !!email && truthy(r.claims.email_verified),
          name: text(r.claims.name),
          picture: text(r.claims.picture),
        },
      };
    },
  };
}
