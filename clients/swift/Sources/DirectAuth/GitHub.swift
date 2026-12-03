import CryptoKit
import Foundation

extension DirectAuth {
    // MARK: GitHub, the parts without a screen

    /// What GitHub's authorize page needs, and what the way back is checked against: a state and a PKCE verifier,
    /// made for one sign-in.
    public struct GitHubRequest: Sendable, Hashable {
        public let url: URL
        public let state: String
        public let codeVerifier: String
        public let redirectURI: URL
    }

    /// The address of GitHub's authorize page for the OAuth app `clientID` (its callback URL being `redirectURI`),
    /// with a new state and PKCE challenge (S256).
    public nonisolated static func gitHubRequest(clientID: String, redirectURI: URL, scope: String = "read:user user:email") -> GitHubRequest {
        let verifier = nonce()
        let challenge = Base64URL.encode(Data(SHA256.hash(data: Data(verifier.utf8))))
        let state = nonce()
        var parts = URLComponents(string: "https://github.com/login/oauth/authorize")!
        parts.queryItems = [
            URLQueryItem(name: "client_id", value: clientID),
            URLQueryItem(name: "redirect_uri", value: redirectURI.absoluteString),
            URLQueryItem(name: "scope", value: scope),
            URLQueryItem(name: "state", value: state),
            URLQueryItem(name: "code_challenge", value: challenge),
            URLQueryItem(name: "code_challenge_method", value: "S256"),
        ]
        return GitHubRequest(url: parts.url!, state: state, codeVerifier: verifier, redirectURI: redirectURI)
    }

    /// The code GitHub sent back to `callback`, if it answers `request` (its state); `canceled` when the person said
    /// no, `github_state` for an answer to another request.
    nonisolated static func gitHubCode(_ callback: URL, for request: GitHubRequest) throws -> String {
        let items = URLComponents(url: callback, resolvingAgainstBaseURL: false)?.queryItems ?? []
        let value = { (name: String) in items.first { $0.name == name }?.value }
        if value("error") == "access_denied" { throw DirectAuthError.canceled }
        guard value("state") == request.state, let code = value("code"), !code.isEmpty else {
            throw DirectAuthError(reason: "github_state")
        }
        return code
    }

    /// Signs in with what GitHub's redirect gave (`callback`, the URL it opened) for `request`.
    @discardableResult
    public func signInWithGitHub(callback: URL, request: GitHubRequest) async throws -> SignIn {
        struct Body: Encodable { let code: String; let redirectUri: String; let codeVerifier: String }
        let code = try Self.gitHubCode(callback, for: request)
        return try await signIn("github", body: Self.json(Body(code: code, redirectUri: request.redirectURI.absoluteString, codeVerifier: request.codeVerifier)))
    }

    /// Adds GitHub to the signed-in account. `identity_in_use` (409) when that GitHub account signs someone else in.
    @discardableResult
    public func linkGitHub(callback: URL, request: GitHubRequest) async throws -> User {
        struct Body: Encodable { let code: String; let redirectUri: String; let codeVerifier: String }
        let code = try Self.gitHubCode(callback, for: request)
        return try await change("POST", "link/github", body: Self.json(Body(code: code, redirectUri: request.redirectURI.absoluteString, codeVerifier: request.codeVerifier)))
    }
}

#if canImport(AuthenticationServices) && !os(watchOS)
import AuthenticationServices

extension DirectAuth {
    // MARK: GitHub

    /// Runs GitHub's sign-in in an ASWebAuthenticationSession over `anchor` and signs in with its code. The OAuth
    /// app's callback URL is `redirectURI`, in a scheme of the app's own (`myapp://github`), which the session
    /// catches. Closing the sheet throws `DirectAuthError.canceled`.
    @discardableResult
    public func signInWithGitHub(clientID: String, redirectURI: URL, anchor: ASPresentationAnchor) async throws -> SignIn {
        let request = Self.gitHubRequest(clientID: clientID, redirectURI: redirectURI)
        let callback = try await WebSheet.run(request.url, scheme: redirectURI.scheme ?? "", anchor: anchor)
        return try await signInWithGitHub(callback: callback, request: request)
    }

    /// Runs GitHub's sign-in and adds it to the signed-in account.
    @discardableResult
    public func linkGitHub(clientID: String, redirectURI: URL, anchor: ASPresentationAnchor) async throws -> User {
        let request = Self.gitHubRequest(clientID: clientID, redirectURI: redirectURI)
        let callback = try await WebSheet.run(request.url, scheme: redirectURI.scheme ?? "", anchor: anchor)
        return try await linkGitHub(callback: callback, request: request)
    }
}

/// An ASWebAuthenticationSession, waited for: the URL it was sent back to.
@MainActor
final class WebSheet: NSObject, ASWebAuthenticationPresentationContextProviding {
    private let anchor: ASPresentationAnchor

    private init(anchor: ASPresentationAnchor) {
        self.anchor = anchor
    }

    static func run(_ url: URL, scheme: String, anchor: ASPresentationAnchor) async throws -> URL {
        let sheet = WebSheet(anchor: anchor)
        var session: ASWebAuthenticationSession?
        defer { withExtendedLifetime((sheet, session)) {} }
        return try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<URL, any Error>) in
            let web = ASWebAuthenticationSession(url: url, callbackURLScheme: scheme) { callback, error in
                if let callback { return continuation.resume(returning: callback) }
                if let error = error as? ASWebAuthenticationSessionError, error.code == .canceledLogin {
                    return continuation.resume(throwing: DirectAuthError.canceled)
                }
                continuation.resume(throwing: error ?? DirectAuthError.badResponse)
            }
            web.presentationContextProvider = sheet
            session = web
            if !web.start() { continuation.resume(throwing: DirectAuthError(reason: "github_failed")) }
        }
    }

    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        anchor
    }
}
#endif
