/**
 * The browser's client: signing in against a direct-auth server, keeping the session, and handing a fresh access
 * token to whatever calls the API.
 *
 * ```ts
 * import { createAuthClient } from "direct-auth/client";
 *
 * const auth = createAuthClient({ url: "https://api.example.com/auth" });
 * await auth.startEmail("ana@example.com");
 * await auth.verifyEmail("ana@example.com", code);
 *
 * // supabase-js, with direct-auth as the project's Third-Party Auth issuer:
 * const supabase = createClient(url, anonKey, { accessToken: () => auth.accessToken() });
 * ```
 *
 * Where the refresh token lives:
 *
 * - `cookie: true` (a site on the same site as the server): in an HttpOnly cookie the server sets, which page
 *   scripts can't read. The access token stays in memory; a reload gets a new one from the cookie.
 * - Otherwise in `localStorage` (or the `storage` given), which scripts on the page can read: fine for a site
 *   whose every script is its own, and the only way when the server is on another site.
 *
 * Sign in with Apple and Google on the web give an ID token through their own scripts (Sign in with Apple JS,
 * Google Identity Services); hand it here. Nothing runs on import, and every call is safe where there is no browser.
 */

import { b64url, fromBase64 } from "./base64.ts";

export interface ClientUser {
  id: string;
  email: string | null;
  phone: string | null;
  name: string | null;
  picture: string | null;
  createdAt: number;
  /** Made with `signInAsGuest`: nothing to sign in with yet, until a way in is linked. */
  isGuest?: boolean;
  hasPassword?: boolean;
}

export interface ClientSession {
  user: ClientUser;
  accessToken: string;
  /** Absent in cookie mode. */
  refreshToken?: string;
  /** Milliseconds since 1970 when the access token stops working. */
  expiresAt: number;
  sessionId: string;
}

export interface KeyValueStorage {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

export interface AuthClientOptions {
  /** The server's URL with its base path (`https://api.example.com/auth`). */
  url: string;
  /** The refresh token in an HttpOnly cookie (same-site servers). */
  cookie?: boolean;
  /** Where the session is kept when not in cookie mode (`localStorage`). */
  storage?: KeyValueStorage;
  /** The storage key (`direct-auth`). */
  key?: string;
  fetch?: typeof fetch;
}

export interface GitHubStart {
  /** The OAuth app's client ID (public). */
  clientId: string;
  /** Where GitHub sends the browser back: a page of the app that calls `finishGitHub()`. One of the app's callback URLs. */
  redirectUri: string;
  /** `read:user user:email` by default: the name and picture, and the addresses GitHub checked. */
  scope?: string;
}

export class AuthClientError extends Error {
  override name = "AuthClientError";
  readonly reason: string;
  readonly status: number;
  constructor(reason: string, status: number) {
    super(reason);
    this.reason = reason;
    this.status = status;
  }
}

const ENDED = new Set(["session_ended", "token_reused", "invalid_token"]);

export function createAuthClient(o: AuthClientOptions) {
  const base = o.url.replace(/\/+$/, "");
  const key = o.key ?? "direct-auth";
  const http = (...a: Parameters<typeof fetch>) => (o.fetch ?? globalThis.fetch)(...a);
  const storage = (): KeyValueStorage | null => {
    if (o.cookie) return null;
    if (o.storage) return o.storage;
    try {
      return globalThis.localStorage ?? null;
    } catch {
      return null;
    }
  };

  let session: ClientSession | null = null;
  // The text last read from storage or written to it: another tab's write shows as a change.
  let seen: string | null | undefined;
  let refreshing: Promise<ClientSession | null> | null = null;
  const listeners = new Set<(s: ClientSession | null) => void>();

  /**
   * The session as storage has it now: tabs of one app share it, and another may have refreshed it, signed out or
   * signed in since this one last looked. True when it changed.
   */
  const load = (): boolean => {
    const st = storage();
    if (!st) return false;
    let text: string | null;
    try {
      text = st.getItem(key);
    } catch {
      return false;
    }
    if (text === seen) return false;
    seen = text;
    let next: ClientSession | null = null;
    if (text) {
      try {
        next = JSON.parse(text) as ClientSession;
      } catch {
        st.removeItem(key);
        seen = null;
      }
    }
    session = next;
    return true;
  };

  const set = (s: ClientSession | null) => {
    session = s;
    const st = storage();
    if (st) {
      seen = s ? JSON.stringify(s) : null;
      if (seen) st.setItem(key, seen);
      else st.removeItem(key);
    }
    for (const l of listeners) l(s);
  };

  // Another tab's sign-in, refresh or sign-out, as it happens.
  if (!o.cookie && typeof globalThis.addEventListener === "function") {
    globalThis.addEventListener("storage", (e: Event) => {
      const k = (e as StorageEvent).key;
      if ((k === key || k === null) && load()) for (const l of listeners) l(session);
    });
  }

  const call = async (method: string, path: string, body?: unknown, token?: string): Promise<Record<string, unknown>> => {
    const headers: Record<string, string> = { "content-type": "application/json" };
    if (o.cookie) headers["x-direct-auth-cookie"] = "1";
    if (token) headers.authorization = `Bearer ${token}`;
    let res: Response;
    try {
      res = await http(`${base}${path}`, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        credentials: o.cookie ? "include" : "same-origin",
      });
    } catch {
      throw new AuthClientError("network", 0);
    }
    const json = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    if (!res.ok) throw new AuthClientError(typeof json.error === "string" ? json.error : "bad_response", res.status);
    return json;
  };

  const accept = (json: Record<string, unknown>, keepRefresh?: string): ClientSession => {
    const s: ClientSession = {
      user: json.user as ClientUser,
      accessToken: String(json.accessToken),
      refreshToken: typeof json.refreshToken === "string" ? json.refreshToken : keepRefresh,
      expiresAt: Date.now() + Number(json.expiresIn ?? 3600) * 1000,
      sessionId: String(json.sessionId),
    };
    set(s);
    return s;
  };

  const signIn = async (path: string, body: unknown) => accept(await call("POST", path, body));

  // GitHub's redirect flow: the state and the PKCE verifier wait in sessionStorage (this tab's) for the way back.
  const pending = (): KeyValueStorage | null => {
    try {
      return (globalThis as { sessionStorage?: KeyValueStorage }).sessionStorage ?? o.storage ?? null;
    } catch {
      return o.storage ?? null;
    }
  };
  const githubKey = `${key}:github`;
  const githubBack = async (url: string): Promise<{ code: string; redirectUri: string; codeVerifier: string }> => {
    const back = new URL(url);
    const st = pending();
    const saved = st?.getItem(githubKey);
    st?.removeItem(githubKey);
    type Kept = { state?: unknown; verifier: string; redirectUri: string };
    let p: Kept | null = null;
    try {
      p = saved ? (JSON.parse(saved) as Kept | null) : null;
    } catch {
      // Not what startGitHub kept: no request of this tab's to answer.
    }
    if (back.searchParams.get("error")) throw new AuthClientError(back.searchParams.get("error") === "access_denied" ? "cancelled" : "github_failed", 0);
    const code = back.searchParams.get("code");
    // Only an answer to the request this tab made: a link someone else sent carries another state, or none.
    if (!p || typeof p !== "object" || typeof p.state !== "string" || !code || back.searchParams.get("state") !== p.state) throw new AuthClientError("github_state", 0);
    return { code, redirectUri: p.redirectUri, codeVerifier: p.verifier };
  };

  /**
   * A change to the signed-in account: the same session, with the user and the access token it answers. Signed out,
   * or signed in as someone else, while it was on its way: the answer is for a session that is no longer this one,
   * and is dropped.
   */
  const change = async (method: string, path: string, body?: unknown): Promise<ClientSession> => {
    load();
    const before = session?.sessionId;
    const json = await authed(method, path, body);
    load();
    if (!session || session.sessionId !== before) throw new AuthClientError("signed_out", 0);
    const s: ClientSession = {
      ...session,
      user: json.user as ClientUser,
      accessToken: String(json.accessToken),
      expiresAt: Date.now() + Number(json.expiresIn ?? 3600) * 1000,
    };
    set(s);
    return s;
  };

  // One refresh at a time: callers meanwhile share it, and tabs take turns (Web Locks, where there are). Cleared once
  // it settles (a `.finally` after the assignment, so even a refresh that ends at once, signed out, doesn't stay
  // behind as the answer for good).
  const refresh = (): Promise<ClientSession | null> => {
    if (refreshing) return refreshing;
    load();
    const had = session?.refreshToken;
    const go = async (): Promise<ClientSession | null> => {
      // Another tab may have refreshed (or signed out) while this one waited: its token is the one that works now.
      load();
      if (!o.cookie && !session?.refreshToken) return null;
      if (!o.cookie && session!.refreshToken !== had && session!.expiresAt - 60_000 > Date.now()) return session;
      const used = session?.refreshToken;
      try {
        return accept(await call("POST", "/refresh", o.cookie ? {} : { refreshToken: used }));
      } catch (e) {
        if (e instanceof AuthClientError && (ENDED.has(e.reason) || e.status === 401)) {
          // Ended for this token; a tab that signed in again meanwhile keeps its own.
          load();
          if (o.cookie || session?.refreshToken === used) set(null);
          else return session;
        }
        if (e instanceof AuthClientError && e.reason !== "network" && !ENDED.has(e.reason) && e.status !== 401) throw e;
        return null;
      }
    };
    const locks = (globalThis.navigator as { locks?: { request<T>(name: string, f: () => Promise<T>): Promise<T> } } | undefined)?.locks;
    const run = typeof locks?.request === "function" ? locks.request(`direct-auth ${base} ${key}`, go) : go();
    const shared: Promise<ClientSession | null> = run.finally(() => {
      if (refreshing === shared) refreshing = null;
    });
    refreshing = shared;
    return shared;
  };

  /** A token good for at least a minute, refreshed if needed; null when signed out. */
  const accessToken = async (): Promise<string | null> => {
    load();
    if (session && session.expiresAt - 60_000 > Date.now()) return session.accessToken;
    if (!session && !o.cookie) return null;
    return (await refresh())?.accessToken ?? null;
  };

  /** A signed-in call: refreshes once and tries again when the server says the token is no good. */
  const authed = async (method: string, path: string, body?: unknown) => {
    const token = await accessToken();
    if (!token) throw new AuthClientError("signed_out", 0);
    try {
      return await call(method, path, body, token);
    } catch (e) {
      if (!(e instanceof AuthClientError) || e.reason !== "unauthorized") throw e;
      const again = (await refresh())?.accessToken;
      if (!again) throw new AuthClientError("signed_out", 0);
      return call(method, path, body, again);
    }
  };

  return {
    /** The session kept, or null (in cookie mode, null until `accessToken()` or a sign-in). */
    get session(): ClientSession | null {
      load();
      return session;
    },
    get user(): ClientUser | null {
      load();
      return session?.user ?? null;
    },
    /** Called with the session on every change (sign-in, refresh, sign-out); answers a function that stops it. */
    onChange(listener: (s: ClientSession | null) => void): () => void {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    accessToken,
    refresh,

    signInWithApple: (a: { idToken: string; nonce?: string; name?: string; authorizationCode?: string; redirectUri?: string }) => signIn("/apple", a),
    signInWithGoogle: (a: { idToken: string; nonce?: string }) => signIn("/google", a),
    /**
     * GitHub, step one: the address to send the browser to (`location.assign(await auth.startGitHub({...}))`). The
     * state and the PKCE verifier wait in this tab's sessionStorage.
     */
    async startGitHub(g: GitHubStart): Promise<string> {
      const verifier = b64url(crypto.getRandomValues(new Uint8Array(32)));
      const challenge = b64url(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))));
      const state = b64url(crypto.getRandomValues(new Uint8Array(16)));
      pending()?.setItem(githubKey, JSON.stringify({ state, verifier, redirectUri: g.redirectUri }));
      const u = new URL("https://github.com/login/oauth/authorize");
      u.searchParams.set("client_id", g.clientId);
      u.searchParams.set("redirect_uri", g.redirectUri);
      u.searchParams.set("scope", g.scope ?? "read:user user:email");
      u.searchParams.set("state", state);
      u.searchParams.set("code_challenge", challenge);
      u.searchParams.set("code_challenge_method", "S256");
      u.searchParams.set("allow_signup", "true");
      return u.toString();
    },
    /** GitHub, step two, on the redirect page: signs in with the code GitHub put in the URL (`location.href`). */
    finishGitHub: async (url: string = globalThis.location?.href ?? "") => signIn("/github", await githubBack(url)),
    /** Like `finishGitHub`, adding GitHub to the signed-in account. `identity_in_use` (409) when it signs someone else in. */
    linkGitHub: async (url: string = globalThis.location?.href ?? "") => change("POST", "/link/github", await githubBack(url)),

    startEmail: async (email: string, locale = globalThis.navigator?.language) => void (await call("POST", "/email/start", { email, locale })),
    verifyEmail: (email: string, code: string) => signIn("/email/verify", { email, code }),
    /** A guest: an account with nothing to sign in with yet. Linking a way in later keeps its id and its data. */
    signInAsGuest: (name?: string) => signIn("/guest", name ? { name } : {}),
    /**
     * A guest moved from Supabase Auth: the refresh token of the anonymous session supabase-js kept. Once, at the new
     * version's first start, before anything else; then forget the Supabase session. `invalid_token` when it can't.
     */
    claimGuest: (supabaseRefreshToken: string) => signIn("/guest/claim", { supabaseRefreshToken }),

    signInWithPassword: (email: string, password: string) => signIn("/password/signin", { email, password }),
    /** After `startEmail(email)`: the code proves the address, and the account is made with this password. */
    signUpWithPassword: (email: string, code: string, password: string) => signIn("/password/signup", { email, code, password }),
    /** After `startEmail(email)`: a new password, and every other device signed out. */
    resetPassword: (email: string, code: string, password: string) => signIn("/password/reset", { email, code, password }),
    /** Sets or changes the signed-in user's password (needs a recent sign-in: `reauth_needed` otherwise). */
    setPassword: async (password: string) => change("POST", "/password", { password }),
    removePassword: async () => change("DELETE", "/password"),

    /**
     * Adds a way in to the signed-in account (a guest's included, which then stops being one). `identity_in_use`
     * (409) when it signs someone else in: offer to switch to that account instead.
     */
    linkApple: async (a: { idToken: string; nonce: string; name?: string; authorizationCode?: string; redirectUri?: string }) => change("POST", "/link/apple", a),
    linkGoogle: async (a: { idToken: string; nonce: string }) => change("POST", "/link/google", a),
    /** After `startEmail(email)`. */
    linkEmail: async (email: string, code: string) => change("POST", "/link/email", { email, code }),
    /** After `startEmail(newEmail)`: the account's address becomes this one. */
    changeEmail: async (email: string, code: string) => change("POST", "/email/change", { email, code }),
    /** Removes a way in (`fetchUser()`'s `identities[].id`); never the last (`last_way_in`). */
    unlink: async (identityId: string) => change("DELETE", `/identity/${encodeURIComponent(identityId)}`),

    startSms: async (phone: string, locale = globalThis.navigator?.language) => void (await call("POST", "/sms/start", { phone, locale })),
    verifySms: (phone: string, code: string) => signIn("/sms/verify", { phone, code }),

    /** Signs in with a passkey the browser or the password manager offers. */
    async signInWithPasskey(): Promise<ClientSession> {
      const start = await call("POST", "/passkey/signin/start", {});
      const options = requestOptions(start.options as Record<string, unknown>);
      const credential = (await navigator.credentials.get({ publicKey: options })) as PublicKeyCredential | null;
      if (!credential) throw new AuthClientError("cancelled", 0);
      return signIn("/passkey/signin/finish", { challengeId: start.challengeId, credential: assertionJson(credential) });
    },

    /** Makes a passkey for the signed-in user. */
    async registerPasskey(name?: string): Promise<{ id: string; name: string | null; createdAt: number }> {
      const start = await authed("POST", "/passkey/register/start", {});
      const options = creationOptions(start.options as Record<string, unknown>);
      const credential = (await navigator.credentials.create({ publicKey: options })) as PublicKeyCredential | null;
      if (!credential) throw new AuthClientError("cancelled", 0);
      const r = await authed("POST", "/passkey/register/finish", { challengeId: start.challengeId, credential: registrationJson(credential), name });
      return r.passkey as { id: string; name: string | null; createdAt: number };
    },

    deletePasskey: async (id: string) => void (await authed("DELETE", `/passkey/${encodeURIComponent(id)}`)),
    fetchUser: () => authed("GET", "/user"),

    async signOut(everywhere = false): Promise<void> {
      load();
      try {
        if (session || o.cookie) await authed("POST", "/signout", { everywhere });
      } catch {
        // Signed out here whatever the server said.
      }
      set(null);
    },

    /**
     * Deletes the account. Needs a recent sign-in (`reauth_needed`, status 401, otherwise: sign in again, then call
     * this). A user who signed in with Apple may get `apple_code_needed` (status 409): run Sign in with Apple JS
     * again and call this with its authorization code.
     */
    async deleteAccount(appleAuthorizationCode?: string): Promise<void> {
      await authed("DELETE", "/user", appleAuthorizationCode ? { appleAuthorizationCode } : {});
      set(null);
    },
  };
}

export type AuthClient = ReturnType<typeof createAuthClient>;

/**
 * A nonce for Sign in with Apple JS: give `hashed` to `AppleID.auth.init({ nonce })` and `raw` to `signInWithApple`.
 * Only the hash is in Apple's token, so the token alone can't be sent again by whoever sees it.
 */
export async function appleNonce(): Promise<{ raw: string; hashed: string }> {
  const raw = b64url(crypto.getRandomValues(new Uint8Array(32)));
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(raw)));
  return { raw, hashed: Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("") };
}

// --- WebAuthn JSON, for browsers without PublicKeyCredential.parse*FromJSON ---

const buf = (s: string) => fromBase64(s).buffer as ArrayBuffer;
const str = (b: ArrayBuffer | null | undefined) => (b ? b64url(new Uint8Array(b)) : undefined);

function creationOptions(j: Record<string, unknown>): PublicKeyCredentialCreationOptions {
  const user = j.user as { id: string; name: string; displayName: string };
  const exclude = (j.excludeCredentials as { id: string; type: "public-key"; transports?: AuthenticatorTransport[] }[]) ?? [];
  return {
    ...(j as object),
    challenge: buf(j.challenge as string),
    user: { ...user, id: buf(user.id) },
    excludeCredentials: exclude.map((c) => ({ ...c, id: buf(c.id) })),
  } as PublicKeyCredentialCreationOptions;
}

function requestOptions(j: Record<string, unknown>): PublicKeyCredentialRequestOptions {
  const allow = (j.allowCredentials as { id: string; type: "public-key" }[]) ?? [];
  return { ...(j as object), challenge: buf(j.challenge as string), allowCredentials: allow.map((c) => ({ ...c, id: buf(c.id) })) } as PublicKeyCredentialRequestOptions;
}

function registrationJson(c: PublicKeyCredential) {
  const r = c.response as AuthenticatorAttestationResponse;
  return {
    id: c.id,
    rawId: str(c.rawId),
    type: c.type,
    response: {
      clientDataJSON: str(r.clientDataJSON),
      attestationObject: str(r.attestationObject),
      transports: typeof r.getTransports === "function" ? r.getTransports() : undefined,
    },
    authenticatorAttachment: c.authenticatorAttachment ?? undefined,
    clientExtensionResults: {},
  };
}

function assertionJson(c: PublicKeyCredential) {
  const r = c.response as AuthenticatorAssertionResponse;
  return {
    id: c.id,
    rawId: str(c.rawId),
    type: c.type,
    response: {
      clientDataJSON: str(r.clientDataJSON),
      authenticatorData: str(r.authenticatorData),
      signature: str(r.signature),
      userHandle: str(r.userHandle),
    },
    authenticatorAttachment: c.authenticatorAttachment ?? undefined,
    clientExtensionResults: {},
  };
}
