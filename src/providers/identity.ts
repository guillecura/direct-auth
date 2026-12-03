/** Who a provider says someone is: the provider's own id for them, and what it vouches for. */
export interface Identity {
  provider: "apple" | "google" | "github" | "email" | "phone" | "passkey";
  /** The provider's stable id for the person (Apple's and Google's `sub`, GitHub's numeric id, the address, the number). */
  subject: string;
  email?: string;
  /** True only when the provider checked the address itself. */
  emailVerified: boolean;
  phone?: string;
  name?: string;
  picture?: string;
  /** The client the provider's token was for (its `aud`): an app's bundle ID, a Services ID, an OAuth client. */
  clientId?: string;
}

export type IdentityResult =
  | { ok: true; identity: Identity }
  | { ok: false; reason: string };

/** Apple and Google write a claim as a boolean or as the text "true". */
export const truthy = (v: unknown) => v === true || v === "true";

export const text = (v: unknown) => (typeof v === "string" && v.trim() ? v.trim() : undefined);
