import CryptoKit
import Foundation

extension DirectAuth {
    // MARK: Sign in with Apple, the parts without a screen

    /// A nonce for Sign in with Apple or Google: 32 random bytes in base64url, 43 characters. Apple gets its
    /// SHA-256 (`sha256Hex`) and puts that in the identity token; the server gets the raw nonce and checks the two match,
    /// so a token taken from another sign-in can't be replayed.
    public nonisolated static func nonce() -> String {
        var generator = SystemRandomNumberGenerator()
        return Base64URL.encode(Data((0..<32).map { _ in UInt8.random(in: .min ... .max, using: &generator) }))
    }

    /// SHA-256 of the string's UTF-8 bytes, in lowercase hex: what Apple's `request.nonce` takes.
    public nonisolated static func sha256Hex(_ string: String) -> String {
        SHA256.hash(data: Data(string.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    /// The full name Apple gives the first time, as the person's locale writes it; nil when Apple gave none.
    nonisolated static func fullName(_ components: PersonNameComponents?) -> String? {
        guard let components else { return nil }
        let name = PersonNameComponentsFormatter.localizedString(from: components, style: .default)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return name.isEmpty ? nil : name
    }

    /// Signs in with what Sign in with Apple gave the app, for an app that runs it itself (SwiftUI's
    /// `SignInWithAppleButton`): the identity token and authorization code as UTF-8 strings, the raw `nonce` whose
    /// `sha256Hex` the request carried, and the full name the first time.
    @discardableResult
    public func signInWithApple(idToken: String, nonce: String?, name: String? = nil,
                                authorizationCode: String? = nil) async throws -> SignIn {
        struct Body: Encodable { let idToken: String; let nonce: String?; let name: String?; let authorizationCode: String? }
        let body = Body(idToken: idToken, nonce: nonce, name: name, authorizationCode: authorizationCode)
        return try await signIn("apple", body: Self.json(body))
    }

    /// Adds Sign in with Apple to the signed-in account (a guest's included, which keeps its id). `identity_in_use`
    /// (409) when that Apple ID signs someone else in. The raw nonce the request was made with is required: a token
    /// that isn't this request's can't add a way in.
    @discardableResult
    public func linkApple(idToken: String, nonce: String, name: String? = nil,
                          authorizationCode: String? = nil) async throws -> User {
        struct Body: Encodable { let idToken: String; let nonce: String; let name: String?; let authorizationCode: String? }
        let body = Body(idToken: idToken, nonce: nonce, name: name, authorizationCode: authorizationCode)
        return try await change("POST", "link/apple", body: Self.json(body))
    }
}

#if canImport(AuthenticationServices)
import AuthenticationServices

extension DirectAuth {
    // MARK: Sign in with Apple

    /// Runs Sign in with Apple over `presentationAnchor` (the window it shows on) and signs in with what it gives:
    /// the identity token, a nonce made for this request, the full name (Apple gives it the first time only, so it
    /// goes up then) and the authorization code, which the server exchanges and keeps so deleting the account can
    /// revoke it. Closing the sheet throws `DirectAuthError.canceled`.
    ///
    /// The app needs the Sign in with Apple capability, and the server its bundle ID as an audience.
    @discardableResult
    public func signInWithApple(presentationAnchor: ASPresentationAnchor) async throws -> SignIn {
        let nonce = Self.nonce()
        let apple = try await AppleSheet.run(anchor: presentationAnchor, hashedNonce: Self.sha256Hex(nonce), askName: true)
        return try await signInWithApple(idToken: apple.idToken, nonce: nonce, name: apple.name,
                                         authorizationCode: apple.authorizationCode)
    }

    /// Runs Sign in with Apple and adds it to the signed-in account (`linkApple(idToken:…)`).
    @discardableResult
    public func linkApple(presentationAnchor: ASPresentationAnchor) async throws -> User {
        let nonce = Self.nonce()
        let apple = try await AppleSheet.run(anchor: presentationAnchor, hashedNonce: Self.sha256Hex(nonce), askName: true)
        return try await linkApple(idToken: apple.idToken, nonce: nonce, name: apple.name, authorizationCode: apple.authorizationCode)
    }

    /// Deletes the account (`DELETE /user`) and signs out. The server revokes the account's Sign in with Apple
    /// token; when it keeps none (an account moved from elsewhere) it asks for a new authorization code, and with an
    /// `anchor` Sign in with Apple runs once more to get one. Without an anchor that request throws
    /// `apple_code_needed`.
    public func deleteAccount(anchor: ASPresentationAnchor? = nil) async throws {
        guard let anchor else { return try await deleteAccount(appleCode: nil) }
        try await deleteAccount(appleCode: { try await Self.appleCode(anchor: anchor) })
    }

    /// A new authorization code from Sign in with Apple, for the server to revoke the account's Apple token with.
    private static func appleCode(anchor: ASPresentationAnchor) async throws -> String {
        let apple = try await AppleSheet.run(anchor: anchor, hashedNonce: nil, askName: false)
        guard let code = apple.authorizationCode else { throw DirectAuthError(reason: "apple_no_code") }
        return code
    }
}

/// What Sign in with Apple gave, read on the main actor.
struct AppleCredential: Sendable {
    let idToken: String
    let authorizationCode: String?
    let name: String?
}

@MainActor
enum AppleSheet {
    static func run(anchor: ASPresentationAnchor, hashedNonce: String?, askName: Bool) async throws -> AppleCredential {
        let request = ASAuthorizationAppleIDProvider().createRequest()
        request.nonce = hashedNonce
        request.requestedScopes = askName ? [.fullName, .email] : []
        return try await AuthorizationSheet.perform([request], anchor: anchor) { authorization in
            guard let credential = authorization.credential as? ASAuthorizationAppleIDCredential,
                  let token = credential.identityToken.flatMap({ String(data: $0, encoding: .utf8) })
            else { throw DirectAuthError(reason: "apple_no_token") }
            return AppleCredential(idToken: token,
                                   authorizationCode: credential.authorizationCode.flatMap { String(data: $0, encoding: .utf8) },
                                   name: DirectAuth.fullName(credential.fullName))
        }
    }
}

/// Runs an ASAuthorizationController (Sign in with Apple, passkeys) and waits for it. What it gives is read on the
/// main actor by `read`, so only Sendable values leave.
@MainActor
final class AuthorizationSheet: NSObject, ASAuthorizationControllerDelegate, ASAuthorizationControllerPresentationContextProviding {
    private let anchor: ASPresentationAnchor
    private var finish: ((Result<ASAuthorization, any Error>) -> Void)?

    private init(anchor: ASPresentationAnchor) {
        self.anchor = anchor
    }

    static func perform<T: Sendable>(_ requests: [ASAuthorizationRequest], anchor: ASPresentationAnchor,
                                     read: @escaping @MainActor (ASAuthorization) throws -> T) async throws -> T {
        let sheet = AuthorizationSheet(anchor: anchor)
        let controller = ASAuthorizationController(authorizationRequests: requests)
        controller.delegate = sheet
        controller.presentationContextProvider = sheet
        // The controller keeps its delegate weakly: both stay alive until it answers.
        defer { withExtendedLifetime((sheet, controller)) {} }
        do {
            return try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<T, any Error>) in
                sheet.finish = { result in
                    continuation.resume(with: result.flatMap { authorization in Result { try read(authorization) } })
                }
                controller.performRequests()
            }
        } catch let error as ASAuthorizationError where error.code == .canceled {
            throw DirectAuthError.canceled
        }
    }

    func presentationAnchor(for controller: ASAuthorizationController) -> ASPresentationAnchor {
        anchor
    }

    func authorizationController(controller: ASAuthorizationController, didCompleteWithAuthorization authorization: ASAuthorization) {
        finish?(.success(authorization))
        finish = nil
    }

    func authorizationController(controller: ASAuthorizationController, didCompleteWithError error: any Error) {
        finish?(.failure(error))
        finish = nil
    }
}
#endif
