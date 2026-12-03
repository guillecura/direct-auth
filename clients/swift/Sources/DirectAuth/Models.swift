import Foundation

/// A signed-in person as the server keeps them: the `user` of every session and of `GET /user`.
///
/// The server's `createdAt` is milliseconds since 1970; it comes here as a Date, and goes back out the same way when
/// the session is stored.
public struct User: Codable, Hashable, Identifiable, Sendable {
    /// A UUID: the access token's `sub`, what Supabase's `auth.uid()` reads.
    public let id: String
    public let email: String?
    /// In E.164 form (`+59899123456`).
    public let phone: String?
    public let name: String?
    /// An image URL, from Google; nil for the others.
    public let picture: String?
    public let createdAt: Date
    /// Made with `signInAsGuest`: nothing to sign in with yet, until a way in is linked (the id stays).
    public let isGuest: Bool
    public let hasPassword: Bool

    public init(id: String, email: String? = nil, phone: String? = nil, name: String? = nil, picture: String? = nil,
                createdAt: Date, isGuest: Bool = false, hasPassword: Bool = false) {
        self.id = id
        self.email = email
        self.phone = phone
        self.name = name
        self.picture = picture
        self.createdAt = createdAt
        self.isGuest = isGuest
        self.hasPassword = hasPassword
    }

    enum CodingKeys: String, CodingKey {
        case id, email, phone, name, picture, createdAt, isGuest, hasPassword
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        email = try c.decodeIfPresent(String.self, forKey: .email)
        phone = try c.decodeIfPresent(String.self, forKey: .phone)
        name = try c.decodeIfPresent(String.self, forKey: .name)
        picture = try c.decodeIfPresent(String.self, forKey: .picture)
        createdAt = Date(milliseconds: try c.decode(Double.self, forKey: .createdAt))
        isGuest = try c.decodeIfPresent(Bool.self, forKey: .isGuest) ?? false
        hasPassword = try c.decodeIfPresent(Bool.self, forKey: .hasPassword) ?? false
    }

    public func encode(to encoder: any Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(isGuest, forKey: .isGuest)
        try c.encode(hasPassword, forKey: .hasPassword)
        try c.encode(id, forKey: .id)
        try c.encode(email, forKey: .email)
        try c.encode(phone, forKey: .phone)
        try c.encode(name, forKey: .name)
        try c.encode(picture, forKey: .picture)
        try c.encode(createdAt.milliseconds, forKey: .createdAt)
    }
}

/// What a sign-in gives back: who signed in, and whether the account was made just now (to show a first-run screen).
public struct SignIn: Hashable, Sendable {
    public let user: User
    public let created: Bool

    public init(user: User, created: Bool) {
        self.user = user
        self.created = created
    }
}

/// The signed-in account as `GET /user` answers it: the user, the ways they sign in, and their passkeys.
public struct Account: Decodable, Hashable, Sendable {
    public let user: User
    public let identities: [Identity]
    public let passkeys: [Passkey]

    public init(user: User, identities: [Identity] = [], passkeys: [Passkey] = []) {
        self.user = user
        self.identities = identities
        self.passkeys = passkeys
    }

    enum CodingKeys: String, CodingKey {
        case user, identities, passkeys
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        user = try c.decode(User.self, forKey: .user)
        identities = try c.decodeIfPresent([Identity].self, forKey: .identities) ?? []
        passkeys = try c.decodeIfPresent([Passkey].self, forKey: .passkeys) ?? []
    }
}

/// One way the account signs in: `apple`, `google`, `email` or `phone`. `id` is what `unlink(identityId:)` takes.
public struct Identity: Decodable, Hashable, Identifiable, Sendable {
    public let id: String
    public let provider: String
    public let email: String?
    public let createdAt: Date
    public let lastUsedAt: Date?

    public init(id: String = "", provider: String, email: String? = nil, createdAt: Date, lastUsedAt: Date? = nil) {
        self.id = id
        self.provider = provider
        self.email = email
        self.createdAt = createdAt
        self.lastUsedAt = lastUsedAt
    }

    enum CodingKeys: String, CodingKey {
        case id, provider, email, createdAt, lastUsedAt
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(String.self, forKey: .id) ?? ""
        provider = try c.decode(String.self, forKey: .provider)
        email = try c.decodeIfPresent(String.self, forKey: .email)
        createdAt = Date(milliseconds: try c.decode(Double.self, forKey: .createdAt))
        lastUsedAt = try c.decodeIfPresent(Double.self, forKey: .lastUsedAt).map(Date.init(milliseconds:))
    }
}

/// A passkey of the account, as `GET /user` lists them and `registerPasskey` answers.
public struct Passkey: Decodable, Hashable, Identifiable, Sendable {
    public let id: String
    public let name: String?
    public let createdAt: Date
    /// Nil until it signs in once.
    public let lastUsedAt: Date?

    public init(id: String, name: String? = nil, createdAt: Date, lastUsedAt: Date? = nil) {
        self.id = id
        self.name = name
        self.createdAt = createdAt
        self.lastUsedAt = lastUsedAt
    }

    enum CodingKeys: String, CodingKey {
        case id, name, createdAt, lastUsedAt
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        name = try c.decodeIfPresent(String.self, forKey: .name)
        createdAt = Date(milliseconds: try c.decode(Double.self, forKey: .createdAt))
        lastUsedAt = try c.decodeIfPresent(Double.self, forKey: .lastUsedAt).map(Date.init(milliseconds:))
    }
}

/// Why a call failed: the server's `{"error": "<reason>"}` and its HTTP status, or one of the client's own reasons
/// (status 0). Network failures come as the URLError URLSession throws, and Sign in with Apple's and the passkey
/// sheet's own failures as ASAuthorizationError, except the person closing the sheet, which is `.canceled`.
///
///     catch let error as DirectAuthError where error.reason == "invalid_code" { … }
public struct DirectAuthError: Error, Hashable, LocalizedError, Sendable {
    /// The server's reason (`invalid_code`, `too_soon`, `apple_code_needed`…, listed in docs/API.md), or the client's.
    public let reason: String
    /// The HTTP status the server answered with; 0 for the client's own reasons.
    public let status: Int
    /// Seconds to wait, from `Retry-After`, on a 429.
    public let retryAfter: TimeInterval?

    public init(reason: String, status: Int = 0, retryAfter: TimeInterval? = nil) {
        self.reason = reason
        self.status = status
        self.retryAfter = retryAfter
    }

    /// No session: never signed in, signed out, or ended by the server.
    public static let signedOut = DirectAuthError(reason: "signed_out")
    /// The person closed the Sign in with Apple or passkey sheet.
    public static let canceled = DirectAuthError(reason: "canceled")
    /// The server answered with something that isn't what docs/API.md says it answers.
    public static let badResponse = DirectAuthError(reason: "bad_response")
    /// The server's passkey options can't be used: no relying party, or a value that isn't base64url.
    public static let badPasskeyOptions = DirectAuthError(reason: "bad_passkey_options")

    /// The refresh token no longer works (the session was ended, or a copy of the token was used twice), so the
    /// session is gone and the person has to sign in again.
    public var endsSession: Bool {
        status == 401 && ["session_ended", "token_reused", "invalid_token"].contains(reason)
    }

    public var errorDescription: String? {
        status == 0 ? reason : "\(reason) (HTTP \(status))"
    }
}

// MARK: The wire

/// A session as every sign-in route and `POST /refresh` answer it.
struct ServerSession: Decodable, Sendable {
    let user: User
    let accessToken: String
    let refreshToken: String
    let expiresIn: Double
    let sessionId: String
    let created: Bool?
}

/// What a change to the signed-in account answers: the user now, and an access token for the same session.
struct AccountChange: Decodable, Sendable {
    let user: User
    let accessToken: String
    let expiresIn: Double
}

/// The session as it is kept: the tokens, when the access token expires by this device's clock, and the user.
struct StoredSession: Codable, Hashable, Sendable {
    var user: User
    var accessToken: String
    var refreshToken: String
    var expiresAt: Date
    var sessionId: String

    /// `expiresIn` counted from when the answer arrived, so a device clock that is off doesn't matter.
    init(_ server: ServerSession, receivedAt now: Date) {
        user = server.user
        accessToken = server.accessToken
        refreshToken = server.refreshToken
        expiresAt = now.addingTimeInterval(server.expiresIn)
        sessionId = server.sessionId
    }

    init(user: User, accessToken: String, refreshToken: String, expiresAt: Date, sessionId: String) {
        self.user = user
        self.accessToken = accessToken
        self.refreshToken = refreshToken
        self.expiresAt = expiresAt
        self.sessionId = sessionId
    }

    enum CodingKeys: String, CodingKey {
        case user, accessToken, refreshToken, expiresAt, sessionId
    }

    init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        user = try c.decode(User.self, forKey: .user)
        accessToken = try c.decode(String.self, forKey: .accessToken)
        refreshToken = try c.decode(String.self, forKey: .refreshToken)
        expiresAt = Date(milliseconds: try c.decode(Double.self, forKey: .expiresAt))
        sessionId = try c.decode(String.self, forKey: .sessionId)
    }

    func encode(to encoder: any Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(user, forKey: .user)
        try c.encode(accessToken, forKey: .accessToken)
        try c.encode(refreshToken, forKey: .refreshToken)
        try c.encode(expiresAt.milliseconds, forKey: .expiresAt)
        try c.encode(sessionId, forKey: .sessionId)
    }
}

extension Date {
    init(milliseconds: Double) {
        self.init(timeIntervalSince1970: milliseconds / 1000)
    }

    var milliseconds: Double {
        (timeIntervalSince1970 * 1000).rounded()
    }
}
