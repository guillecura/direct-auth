/**
 * Sign in with Apple: the identity token an app gets from `ASAuthorizationAppleIDCredential` (or a website from
 * Sign in with Apple JS), checked against Apple's published keys. Its audience is the client that asked: an app's
 * bundle ID, a website's Services ID.
 *
 * The app gives Apple the SHA-256 hex of a random nonce and sends the raw one here: only the hash is in the token.
 * (A website with Sign in with Apple JS hashes it the same way before handing it to `AppleID.auth.init`.)
 *
 * Apple gives the person's name only to the app, and only the first time: the app sends it along, and it is taken
 * as given (it is a display name, nothing more).
 */

import { remoteJwks, type Jwks, type JwksOptions } from "../jwks.ts";
import { verifyJwt } from "../jwt.ts";
import { text, truthy, type IdentityResult } from "./identity.ts";

export const APPLE_ISSUER = "https://appleid.apple.com";
export const APPLE_JWKS = "https://appleid.apple.com/auth/keys";

export interface AppleOptions extends JwksOptions {
  /** The bundle IDs and Services IDs whose tokens are accepted. */
  clientIds: readonly string[];
  jwks?: Jwks;
}

export interface AppleVerifier {
  verify(idToken: string, o?: { nonce?: string; name?: string; now?: number }): Promise<IdentityResult>;
}

export function apple(options: AppleOptions): AppleVerifier {
  if (!options.clientIds.length) throw new Error("apple: clientIds needs the app's bundle ID or the website's Services ID");
  const jwks = options.jwks ?? remoteJwks(APPLE_JWKS, options);
  return {
    async verify(idToken, o = {}) {
      const r = await verifyJwt(idToken, {
        key: (kid, alg) => jwks.key(kid, alg),
        issuer: APPLE_ISSUER,
        audience: options.clientIds,
        algorithms: ["RS256"],
        nonce: o.nonce,
        nonceHashed: true,
        now: o.now,
      });
      if (!r.ok) return { ok: false, reason: `apple_${r.reason}` };
      const sub = text(r.claims.sub);
      if (!sub) return { ok: false, reason: "apple_malformed" };
      const email = text(r.claims.email)?.toLowerCase();
      return {
        ok: true,
        identity: {
          provider: "apple",
          subject: sub,
          email,
          emailVerified: !!email && truthy(r.claims.email_verified),
          name: text(o.name),
          clientId: typeof r.claims.aud === "string" ? r.claims.aud : undefined,
        },
      };
    },
  };
}
