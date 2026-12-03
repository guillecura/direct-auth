import Foundation

/// Sign-in on iOS and macOS against a direct-auth server (github.com/guillecura/direct-auth): Sign in with Apple,
/// Google, email and SMS codes and passkeys, with the session kept in the Keychain and refreshed before it ends.
///
/// One instance for the app, given the server's address with its base path:
///
///     let auth = DirectAuth(url: URL(string: "https://api.example.com/auth")!)
///
///     try await auth.signInWithApple(presentationAnchor: window)
///
///     try await auth.startEmail("ana@example.com")              // sends a six-digit code
///     try await auth.verifyEmail("ana@example.com", code: "123456")
///
///     for await user in auth.changes() { … }                   // the user now, then on every change; nil signed out
///
/// Whatever calls the API asks `accessToken()` for each request: it answers from memory while the token has more
/// than a minute left, and refreshes it otherwise. supabase-swift takes it as its `accessToken` option, and Supabase
/// trusts the server as a Third-Party Auth issuer (`auth.uid()` is the user's id):
///
///     let supabase = SupabaseClient(
///         supabaseURL: URL(string: "https://<ref>.supabase.co")!, supabaseKey: anonKey,
///         options: .init(auth: .init(accessToken: { try await auth.accessToken() }))
///     )
///
/// Signing out, `try? await auth.signOut()`; the account's settings screen, `fetchUser()` for its identities and
/// passkeys, `registerPasskey(anchor:)`, and `deleteAccount(anchor:)`, which App Store guideline 5.1.1(v) asks for.
public actor DirectAuth {
    /// The server's address with its base path, the issuer: `https://api.example.com/auth`.
    public nonisolated let url: URL
    /// How long before it expires the access token is refreshed.
    public nonisolated let refreshMargin: TimeInterval
    nonisolated let store: any SessionStore
    nonisolated let urlSession: URLSession
    nonisolated let now: @Sendable () -> Date
    nonisolated let observers = Observers()

    private var session: StoredSession?
    /// The refresh on its way, which every caller that needs a new token waits for instead of starting another.
    private var refreshing: Task<StoredSession, any Error>?
    /// Counts sign-ins and sign-outs, so an answer that arrives after one of them doesn't bring back the session that
    /// was replaced.
    private var generation = 0
    /// The store couldn't be read at launch (the Keychain locked before the first unlock): not signed out, read later.
    private var unread = false

    /// `store` keeps the session between launches (the Keychain unless told otherwise); `session` is the URLSession
    /// requests go through.
    public init(url: URL, store: any SessionStore = KeychainStore(), session: URLSession = .shared,
                refreshMargin: TimeInterval = 60) {
        self.init(url: url, store: store, session: session, refreshMargin: refreshMargin, now: { Date() })
    }

    init(url: URL, store: any SessionStore, session: URLSession, refreshMargin: TimeInterval,
         now: @escaping @Sendable () -> Date) {
        self.url = url
        self.store = store
        self.urlSession = session
        self.refreshMargin = refreshMargin
        self.now = now
        // A blob this version can't read is a signed-out app, not a crash. A store that can't be read now (a locked
        // Keychain) is read again when a token is asked for.
        do {
            if let data = try store.load(), let stored = try? JSONDecoder().decode(StoredSession.self, from: data) {
                self.session = stored
                observers.set(stored.user)
            }
        } catch {
            self.unread = true
        }
    }

    /// The session as the store has it now. An app extension or another app of the access group sharing the item may
    /// have refreshed it since this one read it: a newer session there replaces the one in memory (its refresh token
    /// is the one that works). A store that can't be read leaves memory as it is.
    private func reload() {
        guard let data = try? store.load() else { return }
        unread = false
        guard let stored = try? JSONDecoder().decode(StoredSession.self, from: data) else { return }
        if let session {
            guard stored.refreshToken != session.refreshToken, stored.expiresAt > session.expiresAt,
                  stored.user.id == session.user.id else { return }
        }
        session = stored
        observers.set(stored.user)
    }

    // MARK: The session

    /// The signed-in user, from the last session or `fetchUser()`; nil signed out.
    public nonisolated var user: User? { observers.current }

    public nonisolated var isSignedIn: Bool { user != nil }

    /// The user now, then again each time it changes: signed in, updated by a refresh or `fetchUser()`, and nil once
    /// signed out or the server ends the session. Each call makes a new stream; a slow reader gets the latest value.
    public nonisolated func changes() -> AsyncStream<User?> {
        observers.stream()
    }

    /// An access token that works for at least `refreshMargin` more: the one in memory, or a new one from
    /// `POST /refresh`. Callers that ask while a refresh is on its way share it. With `refresh` true it refreshes
    /// whatever is left, for when an API answered 401.
    ///
    /// Throws `DirectAuthError.signedOut` with no session. A refresh the server refuses for good (`session_ended`,
    /// `token_reused`, `invalid_token`) signs out and throws that reason; one that fails for a passing reason (no
    /// network, a 5xx) throws too, unless the token in memory hasn't expired yet, which is returned instead.
    public func accessToken(refresh: Bool = false) async throws -> String {
        try await token(refresh: refresh, replacing: nil)
    }

    /// With `stale`, the token an API just refused: a different one that is still fresh (another caller refreshed
    /// meanwhile) is the answer, rather than a refresh of its own.
    func token(refresh: Bool, replacing stale: String?) async throws -> String {
        if session == nil, unread { reload() }
        guard let current = session else { throw DirectAuthError.signedOut }
        let fresh = current.expiresAt.timeIntervalSince(now()) > refreshMargin
        if fresh && (!refresh || (stale != nil && current.accessToken != stale)) { return current.accessToken }
        do {
            return try await refreshed().accessToken
        } catch let error as DirectAuthError where error.endsSession || error == .signedOut {
            throw error
        } catch {
            if !refresh, let current = session, current.expiresAt > now() { return current.accessToken }
            throw error
        }
    }

    /// The refresh on its way, or a new one; first the store is read again, in case another process refreshed.
    private func refreshed() async throws -> StoredSession {
        if let refreshing { return try await refreshing.value }
        let before = session?.accessToken
        reload()
        guard let current = session else { throw DirectAuthError.signedOut }
        if current.accessToken != before, current.expiresAt.timeIntervalSince(now()) > refreshMargin { return current }
        let ticket = generation
        let task = Task { try await self.refresh(with: current.refreshToken, ticket: ticket) }
        refreshing = task
        defer { if refreshing == task { refreshing = nil } }
        return try await task.value
    }

    /// A refresh's wait: 4 s. Tried once more when no answer came, the second try is on its way within 8 s of the first
    /// reaching the server, inside the server's 10 s in which one refresh token, used again, gets the same successor.
    /// Longer, and the retry would look like a stolen token's copy, and end the session.
    nonisolated static let refreshTimeout: TimeInterval = 4

    /// `POST /refresh`. The server answers with a new refresh token and the old one stops working, so the new one is
    /// stored before anything else uses the session.
    private func refresh(with refreshToken: String, ticket: Int) async throws -> StoredSession {
        struct Body: Encodable { let refreshToken: String }
        let body = try Self.json(Body(refreshToken: refreshToken))
        do {
            // Short waits, one more try when no answer came, and time to finish if the app goes to the background:
            // once the server answers, the old token is spent, and the new one has to reach the store.
            let data = try await Self.finishing {
                do {
                    return try await self.send("POST", "refresh", body: body, timeout: Self.refreshTimeout)
                } catch is URLError {
                    return try await self.send("POST", "refresh", body: body, timeout: Self.refreshTimeout)
                }
            }
            let renewed = StoredSession(try Self.decode(ServerSession.self, from: data), receivedAt: now())
            // Signed out, or in as someone else, while it was on its way: that session is gone.
            guard ticket == generation else {
                guard let session else { throw DirectAuthError.signedOut }
                return session
            }
            adopt(renewed)
            return renewed
        } catch let error as DirectAuthError where error.endsSession {
            if ticket == generation { end() }
            throw error
        }
    }

    /// Keeps a session: in memory, in the store, and for `user` and `changes()`.
    private func adopt(_ new: StoredSession) {
        session = new
        // A store that refuses (a Keychain error) leaves the session in memory for this launch. The next launch then
        // starts from the refresh token saved before, which the server has replaced: it answers `token_reused` and the
        // person signs in again, the safe way for this to fail.
        try? store.save(JSONEncoder().encode(new))
        observers.set(new.user)
    }

    /// Forgets the session here; the server isn't told.
    private func end() {
        generation += 1
        session = nil
        try? store.clear()
        observers.set(nil)
    }

    /// Any of the routes that answer with a session: the person is signed in from here on.
    func signIn(_ path: String, body: Data) async throws -> SignIn {
        let data = try await send("POST", path, body: body)
        let server = try Self.decode(ServerSession.self, from: data)
        generation += 1
        adopt(StoredSession(server, receivedAt: now()))
        return SignIn(user: server.user, created: server.created ?? false)
    }

    /// A request as the signed-in user. A 401 `unauthorized` (a token the server no longer takes, a clock that is
    /// off) refreshes the token and tries once more.
    @discardableResult
    func authorized(_ method: String, _ path: String, body: Data? = nil) async throws -> Data {
        let token = try await accessToken()
        do {
            return try await send(method, path, body: body, bearer: token)
        } catch let error as DirectAuthError where error.status == 401 && error.reason == "unauthorized" {
            return try await send(method, path, body: body, bearer: try await self.token(refresh: true, replacing: token))
        }
    }

    /// A change to the signed-in account (`POST /link/…`, `/password`, `/email/change`, `DELETE /identity/…`): the
    /// same session, with the user and the access token the server answers.
    @discardableResult
    func change(_ method: String, _ path: String, body: Data? = nil) async throws -> User {
        let ticket = generation
        let changed = try Self.decode(AccountChange.self, from: try await authorized(method, path, body: body))
        guard ticket == generation, var current = session else { throw DirectAuthError.signedOut }
        current.user = changed.user
        current.accessToken = changed.accessToken
        current.expiresAt = now().addingTimeInterval(changed.expiresIn)
        adopt(current)
        return changed.user
    }

    // MARK: Guests

    /// An account with nothing to sign in with yet, for an app that lets people in first. Linking a way in later
    /// (`linkApple`, `linkGoogle`, `linkEmail`, `setPassword`) keeps its id and everything the app stored under it.
    @discardableResult
    public func signInAsGuest(name: String? = nil) async throws -> SignIn {
        struct Body: Encodable { let name: String? }
        return try await signIn("guest", body: Self.json(Body(name: name)))
    }

    /// A guest moved from Supabase Auth, back in: `supabaseRefreshToken` is the refresh token of the anonymous session
    /// supabase-swift kept. Call it once, at the new version's first start and before anything else, then forget the
    /// Supabase session: same user id, same data. `invalid_token` (401) when it can't (claimed already, expired, or no
    /// longer a guest).
    @discardableResult
    public func claimGuest(supabaseRefreshToken: String) async throws -> SignIn {
        struct Body: Encodable { let supabaseRefreshToken: String }
        return try await signIn("guest/claim", body: Self.json(Body(supabaseRefreshToken: supabaseRefreshToken)))
    }

    // MARK: Linking

    /// Adds Google to the signed-in account. `identity_in_use` (409) when that Google account signs someone else
    /// in: offer to switch to it instead. Needs a recent sign-in (`reauth_needed`), except for a guest, and the nonce
    /// the Google request was made with (GIDSignIn's `nonce:`).
    @discardableResult
    public func linkGoogle(idToken: String, nonce: String) async throws -> User {
        struct Body: Encodable { let idToken: String; let nonce: String }
        return try await change("POST", "link/google", body: Self.json(Body(idToken: idToken, nonce: nonce)))
    }

    /// Adds an address to the signed-in account, with the code `startEmail` sent to it.
    @discardableResult
    public func linkEmail(_ email: String, code: String) async throws -> User {
        struct Body: Encodable { let email: String; let code: String }
        return try await change("POST", "link/email", body: Self.json(Body(email: email, code: code)))
    }

    /// Changes the account's address to `email`, with the code `startEmail` sent to it: email sign-in and the
    /// password move to it.
    @discardableResult
    public func changeEmail(_ email: String, code: String) async throws -> User {
        struct Body: Encodable { let email: String; let code: String }
        return try await change("POST", "email/change", body: Self.json(Body(email: email, code: code)))
    }

    /// Removes a way in, an id from `fetchUser().identities`; never the last (`last_way_in`).
    @discardableResult
    public func unlink(identityId: String) async throws -> User {
        try await change("DELETE", "identity/\(identityId)")
    }

    // MARK: Passwords

    /// Email and password. A wrong password and an address with no account answer alike: `invalid_credentials`.
    @discardableResult
    public func signInWithPassword(email: String, password: String) async throws -> SignIn {
        struct Body: Encodable { let email: String; let password: String }
        return try await signIn("password/signin", body: Self.json(Body(email: email, password: password)))
    }

    /// After `startEmail(email)`: the code proves the address, and the account is made with this password.
    @discardableResult
    public func signUpWithPassword(email: String, code: String, password: String) async throws -> SignIn {
        struct Body: Encodable { let email: String; let code: String; let password: String }
        return try await signIn("password/signup", body: Self.json(Body(email: email, code: code, password: password)))
    }

    /// After `startEmail(email)`: a new password, and every other device signed out.
    @discardableResult
    public func resetPassword(email: String, code: String, password: String) async throws -> SignIn {
        struct Body: Encodable { let email: String; let code: String; let password: String }
        return try await signIn("password/reset", body: Self.json(Body(email: email, code: code, password: password)))
    }

    /// Sets or changes the signed-in user's password; the account's other sessions end.
    @discardableResult
    public func setPassword(_ password: String) async throws -> User {
        struct Body: Encodable { let password: String }
        return try await change("POST", "password", body: Self.json(Body(password: password)))
    }

    @discardableResult
    public func removePassword() async throws -> User {
        try await change("DELETE", "password")
    }

    // MARK: Google

    /// Signs in with the ID token Google's own SDK gave the app (GoogleSignIn's `user.idToken.tokenString`), and the
    /// nonce the app asked for it with, if any. The server checks it against the client IDs it was given.
    @discardableResult
    public func signInWithGoogle(idToken: String, nonce: String? = nil) async throws -> SignIn {
        struct Body: Encodable { let idToken: String; let nonce: String? }
        return try await signIn("google", body: Self.json(Body(idToken: idToken, nonce: nonce)))
    }

    // MARK: Email and SMS codes

    /// Sends a six-digit code to `email`, written in `locale`. The server answers the same whether or not the address
    /// has an account; a second request too soon throws `too_soon` with `retryAfter`.
    public func startEmail(_ email: String, locale: String? = Bundle.main.preferredLocalizations.first) async throws {
        struct Body: Encodable { let email: String; let locale: String? }
        try await send("POST", "email/start", body: Self.json(Body(email: email, locale: locale)))
    }

    /// Signs in with the code `startEmail` sent, making the account the first time. A wrong code throws
    /// `invalid_code`, an old one `expired`, the sixth try `too_many_attempts`.
    @discardableResult
    public func verifyEmail(_ email: String, code: String) async throws -> SignIn {
        struct Body: Encodable { let email: String; let code: String }
        return try await signIn("email/verify", body: Self.json(Body(email: email, code: code)))
    }

    /// Sends a six-digit code by SMS to `phone` as the person typed it (the server cleans it into E.164). Only to the
    /// countries the server allows: another throws `country_not_allowed`.
    public func startSMS(_ phone: String, locale: String? = Bundle.main.preferredLocalizations.first) async throws {
        struct Body: Encodable { let phone: String; let locale: String? }
        try await send("POST", "sms/start", body: Self.json(Body(phone: phone, locale: locale)))
    }

    /// Signs in with the code `startSMS` sent, `phone` written as it was there.
    @discardableResult
    public func verifySMS(_ phone: String, code: String) async throws -> SignIn {
        struct Body: Encodable { let phone: String; let code: String }
        return try await signIn("sms/verify", body: Self.json(Body(phone: phone, code: code)))
    }

    // MARK: The account

    /// The account as the server has it now (`GET /user`): the user, how they sign in, their passkeys. A user that
    /// changed since the session began replaces `user`.
    @discardableResult
    public func fetchUser() async throws -> Account {
        let account = try Self.decode(Account.self, from: try await authorized("GET", "user"))
        if var current = session, current.user.id == account.user.id, current.user != account.user {
            current.user = account.user
            adopt(current)
        }
        return account
    }

    /// Removes one of the account's passkeys (`DELETE /passkey/<id>`), an id from `fetchUser().passkeys`.
    public func deletePasskey(id: String) async throws {
        try await authorized("DELETE", "passkey/\(id)")
    }

    /// Signs out of this session (`POST /signout`), or with `everywhere` of every session of the account, on every
    /// device. The session here ends whatever the server answers; an error says only that the server may not have
    /// heard (no network), so the other devices may still be signed in.
    public func signOut(everywhere: Bool = false) async throws {
        guard session != nil else { return }
        let ticket = generation
        struct Body: Encodable { let everywhere: Bool }
        var failure: (any Error)?
        do {
            try await authorized("POST", "signout", body: Self.json(Body(everywhere: everywhere)))
        } catch let error as DirectAuthError where error.status == 401 || error == .signedOut {
            // The server had already ended it.
        } catch {
            failure = error
        }
        if ticket == generation { end() }
        if let failure { throw failure }
    }

    /// `DELETE /user`. Needs a recent sign-in: past it the server answers `401 reauth_needed`, and the app signs the
    /// user in again before asking once more. When the server needs a new Sign in with Apple authorization code to revoke the account's
    /// Apple token (`409 apple_code_needed`), `appleCode` gets one and the request goes once more with it; with no
    /// `appleCode` that 409 is thrown.
    func deleteAccount(appleCode: (@Sendable () async throws -> String)?) async throws {
        struct Body: Encodable { let appleAuthorizationCode: String? }
        let ticket = generation
        do {
            try await authorized("DELETE", "user", body: Self.json(Body(appleAuthorizationCode: nil)))
        } catch let error as DirectAuthError where error.reason == "apple_code_needed" {
            guard let appleCode else { throw error }
            let code = try await appleCode()
            try await authorized("DELETE", "user", body: Self.json(Body(appleAuthorizationCode: code)))
        }
        if ticket == generation { end() }
    }
}

/// The user as `user` and `changes()` give it, readable from any thread.
final class Observers: @unchecked Sendable {
    private let lock = NSLock()
    private var user: User?
    private var continuations: [UUID: AsyncStream<User?>.Continuation] = [:]

    var current: User? { lock.withLock { user } }

    func set(_ new: User?) {
        lock.withLock {
            guard new != user else { return }
            user = new
            for continuation in continuations.values { continuation.yield(new) }
        }
    }

    func stream() -> AsyncStream<User?> {
        let (stream, continuation) = AsyncStream.makeStream(of: User?.self, bufferingPolicy: .bufferingNewest(1))
        let id = UUID()
        continuation.onTermination = { [weak self] _ in
            guard let self else { return }
            _ = self.lock.withLock { self.continuations.removeValue(forKey: id) }
        }
        lock.withLock {
            continuations[id] = continuation
            continuation.yield(user)
        }
        return stream
    }
}
