import Foundation

/// Base64url without padding (RFC 4648 section 5), the way WebAuthn's JSON writes bytes.
enum Base64URL {
    static func encode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    /// The bytes, or nil for a string that isn't base64url. Padding is accepted, not required.
    static func decode(_ string: String) -> Data? {
        var base64 = string
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        while base64.hasSuffix("=") { base64.removeLast() }
        guard base64.count % 4 != 1 else { return nil }
        base64 += String(repeating: "=", count: (4 - base64.count % 4) % 4)
        return Data(base64Encoded: base64)
    }
}

// MARK: The server's options

/// What both `passkey/*/start` routes answer: the challenge's id, to send back with the credential, and WebAuthn's
/// options.
struct PasskeyStart<Options: Decodable & Sendable>: Decodable, Sendable {
    let challengeId: String
    let options: Options
}

/// A credential the options name: one to exclude from registration, or one allowed to sign in.
struct CredentialDescriptor: Decodable, Hashable, Sendable {
    let id: Data

    enum CodingKeys: String, CodingKey { case id }

    init(id: Data) {
        self.id = id
    }

    init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.base64URL(.id)
    }
}

/// WebAuthn's `PublicKeyCredentialCreationOptionsJSON`, the parts the platform's registration request takes.
struct CreationOptions: Decodable, Hashable, Sendable {
    /// The relying party's domain; nil when the server leaves it out.
    let rpId: String?
    let userId: Data
    let userName: String
    let userDisplayName: String?
    let challenge: Data
    let excludeCredentials: [CredentialDescriptor]
    /// `required`, `preferred` or `discouraged`.
    let userVerification: String?
    /// `none`, `indirect`, `direct` or `enterprise`.
    let attestation: String?

    enum CodingKeys: String, CodingKey { case rp, user, challenge, excludeCredentials, authenticatorSelection, attestation }
    enum RelyingPartyKeys: String, CodingKey { case id }
    enum UserKeys: String, CodingKey { case id, name, displayName }
    enum SelectionKeys: String, CodingKey { case userVerification }

    init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        rpId = try c.nestedContainer(keyedBy: RelyingPartyKeys.self, forKey: .rp).decodeIfPresent(String.self, forKey: .id)
        let user = try c.nestedContainer(keyedBy: UserKeys.self, forKey: .user)
        userId = try user.base64URL(.id)
        userName = try user.decode(String.self, forKey: .name)
        userDisplayName = try user.decodeIfPresent(String.self, forKey: .displayName)
        challenge = try c.base64URL(.challenge)
        excludeCredentials = try c.decodeIfPresent([CredentialDescriptor].self, forKey: .excludeCredentials) ?? []
        userVerification = c.contains(.authenticatorSelection)
            ? try c.nestedContainer(keyedBy: SelectionKeys.self, forKey: .authenticatorSelection)
                .decodeIfPresent(String.self, forKey: .userVerification)
            : nil
        attestation = try c.decodeIfPresent(String.self, forKey: .attestation)
    }
}

/// WebAuthn's `PublicKeyCredentialRequestOptionsJSON`, the parts the platform's assertion request takes.
struct RequestOptions: Decodable, Hashable, Sendable {
    let rpId: String?
    let challenge: Data
    /// Empty to let the person pick any passkey they have for the relying party.
    let allowCredentials: [CredentialDescriptor]
    let userVerification: String?

    enum CodingKeys: String, CodingKey { case rpId, challenge, allowCredentials, userVerification }

    init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        rpId = try c.decodeIfPresent(String.self, forKey: .rpId)
        challenge = try c.base64URL(.challenge)
        allowCredentials = try c.decodeIfPresent([CredentialDescriptor].self, forKey: .allowCredentials) ?? []
        userVerification = try c.decodeIfPresent(String.self, forKey: .userVerification)
    }
}

extension KeyedDecodingContainer {
    /// Bytes written as a base64url string.
    func base64URL(_ key: Key) throws -> Data {
        let string = try decode(String.self, forKey: key)
        guard let data = Base64URL.decode(string) else {
            throw DecodingError.dataCorruptedError(forKey: key, in: self, debugDescription: "not base64url")
        }
        return data
    }
}

// MARK: What goes back

/// WebAuthn's `RegistrationResponseJSON`, which `passkey/register/finish` takes.
struct RegistrationResponseJSON: Encodable, Hashable, Sendable {
    struct Response: Encodable, Hashable, Sendable {
        let clientDataJSON: String
        let attestationObject: String
        let transports: [String]
    }

    let id: String
    let rawId: String
    let type: String
    let response: Response
    let authenticatorAttachment: String
    let clientExtensionResults: [String: String]

    /// The platform's raw bytes in base64url. A passkey made on this device is `platform` and reachable here and from
    /// other devices nearby (`internal`, `hybrid`); one made on a phone through the QR code is `cross-platform`.
    init(credentialID: Data, clientDataJSON: Data, attestationObject: Data, crossPlatform: Bool = false) {
        id = Base64URL.encode(credentialID)
        rawId = id
        type = "public-key"
        response = Response(clientDataJSON: Base64URL.encode(clientDataJSON),
                            attestationObject: Base64URL.encode(attestationObject),
                            transports: crossPlatform ? ["hybrid"] : ["hybrid", "internal"])
        authenticatorAttachment = crossPlatform ? "cross-platform" : "platform"
        clientExtensionResults = [:]
    }
}

/// WebAuthn's `AuthenticationResponseJSON`, which `passkey/signin/finish` takes.
struct AuthenticationResponseJSON: Encodable, Hashable, Sendable {
    struct Response: Encodable, Hashable, Sendable {
        let clientDataJSON: String
        let authenticatorData: String
        let signature: String
        /// The user's id the passkey was made with; left out when the platform gives none.
        let userHandle: String?
    }

    let id: String
    let rawId: String
    let type: String
    let response: Response
    let authenticatorAttachment: String
    let clientExtensionResults: [String: String]

    init(credentialID: Data, clientDataJSON: Data, authenticatorData: Data, signature: Data, userHandle: Data?,
         crossPlatform: Bool = false) {
        id = Base64URL.encode(credentialID)
        rawId = id
        type = "public-key"
        response = Response(clientDataJSON: Base64URL.encode(clientDataJSON),
                            authenticatorData: Base64URL.encode(authenticatorData),
                            signature: Base64URL.encode(signature),
                            userHandle: userHandle.flatMap { $0.isEmpty ? nil : Base64URL.encode($0) })
        authenticatorAttachment = crossPlatform ? "cross-platform" : "platform"
        clientExtensionResults = [:]
    }
}

extension DirectAuth {
    /// Reads a `passkey/*/start` answer; options the platform can't use throw `DirectAuthError.badPasskeyOptions`.
    nonisolated static func passkeyStart<Options>(_ type: Options.Type, from data: Data) throws -> PasskeyStart<Options> {
        do {
            return try JSONDecoder().decode(PasskeyStart<Options>.self, from: data)
        } catch {
            throw DirectAuthError.badPasskeyOptions
        }
    }

    /// The relying party the options name, or the server's host when they leave it out.
    nonisolated func relyingParty(_ rpId: String?) throws -> String {
        guard let rp = rpId ?? url.host(percentEncoded: false), !rp.isEmpty else { throw DirectAuthError.badPasskeyOptions }
        return rp
    }
}

#if canImport(AuthenticationServices)
import AuthenticationServices

extension DirectAuth {
    // MARK: Passkeys

    /// Makes a passkey for the signed-in account (`passkey/register/start`, the system sheet, `passkey/register/finish`)
    /// over `anchor`, named `name` in the account's list (nil lets the server name it). Closing the sheet throws
    /// `DirectAuthError.canceled`.
    ///
    /// The app needs the Associated Domains entitlement with `webcredentials:<the relying party>`, and that domain's
    /// apple-app-site-association file the app's ID under `webcredentials`.
    @discardableResult
    public func registerPasskey(anchor: ASPresentationAnchor, name: String? = nil) async throws -> Passkey {
        let start = try Self.passkeyStart(CreationOptions.self,
                                          from: try await authorized("POST", "passkey/register/start", body: Data("{}".utf8)))
        let rp = try relyingParty(start.options.rpId)
        let credential = try await PasskeySheet.register(start.options, relyingParty: rp, anchor: anchor)
        struct Body: Encodable { let challengeId: String; let credential: RegistrationResponseJSON; let name: String? }
        let data = try await authorized("POST", "passkey/register/finish",
                                        body: Self.json(Body(challengeId: start.challengeId, credential: credential, name: name)))
        struct Answer: Decodable { let passkey: Passkey }
        return try Self.decode(Answer.self, from: data).passkey
    }

    /// Signs in with a passkey (`passkey/signin/start`, the system sheet, `passkey/signin/finish`) over `anchor`.
    /// Closing the sheet throws `DirectAuthError.canceled`.
    @discardableResult
    public func signInWithPasskey(anchor: ASPresentationAnchor) async throws -> SignIn {
        let start = try Self.passkeyStart(RequestOptions.self,
                                          from: try await send("POST", "passkey/signin/start", body: Data("{}".utf8)))
        let rp = try relyingParty(start.options.rpId)
        let credential = try await PasskeySheet.assert(start.options, relyingParty: rp, anchor: anchor)
        struct Body: Encodable { let challengeId: String; let credential: AuthenticationResponseJSON }
        return try await signIn("passkey/signin/finish", body: Self.json(Body(challengeId: start.challengeId, credential: credential)))
    }
}

@MainActor
enum PasskeySheet {
    static func register(_ options: CreationOptions, relyingParty: String, anchor: ASPresentationAnchor) async throws
        -> RegistrationResponseJSON {
        let provider = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: relyingParty)
        let request = provider.createCredentialRegistrationRequest(challenge: options.challenge, name: options.userName,
                                                                   userID: options.userId)
        if let displayName = options.userDisplayName { request.displayName = displayName }
        if let preference = options.userVerification {
            request.userVerificationPreference = .init(rawValue: preference)
        }
        #if !os(tvOS)
        if let attestation = options.attestation {
            request.attestationPreference = .init(rawValue: attestation)
        }
        #endif
        #if os(iOS) || os(macOS)
        if #available(iOS 17.4, macOS 13.5, *), !options.excludeCredentials.isEmpty {
            // A passkey this account already has on the person's devices: the sheet says so instead of making another.
            request.excludedCredentials = options.excludeCredentials.map {
                ASAuthorizationPlatformPublicKeyCredentialDescriptor(credentialID: $0.id)
            }
        }
        #endif
        return try await AuthorizationSheet.perform([request], anchor: anchor) { authorization in
            guard let credential = authorization.credential as? ASAuthorizationPlatformPublicKeyCredentialRegistration,
                  let attestationObject = credential.rawAttestationObject
            else { throw DirectAuthError(reason: "passkey_no_credential") }
            return RegistrationResponseJSON(credentialID: credential.credentialID, clientDataJSON: credential.rawClientDataJSON,
                                            attestationObject: attestationObject, crossPlatform: crossPlatform(credential))
        }
    }

    static func assert(_ options: RequestOptions, relyingParty: String, anchor: ASPresentationAnchor) async throws
        -> AuthenticationResponseJSON {
        let provider = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: relyingParty)
        let request = provider.createCredentialAssertionRequest(challenge: options.challenge)
        request.allowedCredentials = options.allowCredentials.map {
            ASAuthorizationPlatformPublicKeyCredentialDescriptor(credentialID: $0.id)
        }
        if let preference = options.userVerification {
            request.userVerificationPreference = .init(rawValue: preference)
        }
        return try await AuthorizationSheet.perform([request], anchor: anchor) { authorization in
            guard let credential = authorization.credential as? ASAuthorizationPlatformPublicKeyCredentialAssertion
            else { throw DirectAuthError(reason: "passkey_no_credential") }
            return AuthenticationResponseJSON(credentialID: credential.credentialID, clientDataJSON: credential.rawClientDataJSON,
                                              authenticatorData: credential.rawAuthenticatorData, signature: credential.signature,
                                              userHandle: credential.userID, crossPlatform: crossPlatform(credential))
        }
    }

    /// The passkey came from another device through the QR code, not from this one.
    static func crossPlatform(_ credential: ASAuthorizationPlatformPublicKeyCredentialRegistration) -> Bool {
        #if os(iOS) || os(macOS) || os(visionOS)
        if #available(iOS 16.6, macOS 13.5, *) { return credential.attachment == .crossPlatform }
        #endif
        return false
    }

    static func crossPlatform(_ credential: ASAuthorizationPlatformPublicKeyCredentialAssertion) -> Bool {
        #if os(iOS) || os(macOS) || os(visionOS)
        if #available(iOS 16.6, macOS 13.5, *) { return credential.attachment == .crossPlatform }
        #endif
        return false
    }
}
#endif
