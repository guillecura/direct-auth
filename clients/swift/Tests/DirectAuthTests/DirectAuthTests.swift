import CryptoKit
import XCTest
@testable import DirectAuth

/// Answers every request from a function and keeps what was asked, so the client is tested against the server's shapes.
final class Stub: URLProtocol, @unchecked Sendable {
    struct Asked: Sendable {
        let method: String
        let path: String
        let body: String
        let authorization: String?
    }

    /// Sendable: URLSession calls it from its own thread, never the test's actor.
    nonisolated(unsafe) static var answer: @Sendable (Asked) -> (Int, String, [String: String]) = { _ in (404, "{}", [:]) }
    static let log = Log()

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let asked = Asked(method: request.httpMethod ?? "GET", path: request.url!.path,
                          body: String(decoding: Stub.body(of: request), as: UTF8.self),
                          authorization: request.value(forHTTPHeaderField: "Authorization"))
        Stub.log.add(asked)
        let (status, body, headers) = Stub.answer(asked)
        // Status 0: no answer at all, as when the network drops.
        if status == 0 {
            client?.urlProtocol(self, didFailWithError: URLError(.networkConnectionLost))
            return
        }
        var fields = headers
        fields["Content-Type"] = "application/json"
        client?.urlProtocol(self, didReceive: HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: fields)!,
                            cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}

    /// URLSession hands a protocol the body as a stream, not `httpBody`.
    static func body(of request: URLRequest) -> Data {
        if let body = request.httpBody { return body }
        guard let stream = request.httpBodyStream else { return Data() }
        stream.open()
        defer { stream.close() }
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 4096)
        while stream.hasBytesAvailable {
            let n = stream.read(&buffer, maxLength: buffer.count)
            if n <= 0 { break }
            data.append(buffer, count: n)
        }
        return data
    }

    /// What was asked, from URLSession's thread.
    final class Log: @unchecked Sendable {
        private let lock = NSLock()
        private var items: [Asked] = []
        func add(_ asked: Asked) { lock.withLock { items.append(asked) } }
        func reset() { lock.withLock { items = [] } }
        var all: [Asked] { lock.withLock { items } }
        func paths(_ path: String) -> [Asked] { all.filter { $0.path == path } }
    }

    static var session: URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [Stub.self]
        return URLSession(configuration: config)
    }
}

/// A clock the test moves.
final class Clock: @unchecked Sendable {
    private let lock = NSLock()
    private var date: Date
    init(_ date: Date) { self.date = date }
    var now: Date { lock.withLock { date } }
    func advance(_ seconds: TimeInterval) { lock.withLock { date = date.addingTimeInterval(seconds) } }
}

/// A session as the server answers it, with tokens that say which one it is.
func sessionJSON(_ n: Int, created: Bool = false, name: String = "Ana") -> String {
    """
    {"user":{"id":"7d1f3c2e-0b7e-4e2b-9a49-3c1b8e7e2f10","email":"ana@example.com","phone":null,"name":"\(name)","picture":null,"createdAt":1764700000000},\
    "accessToken":"access-\(n)","refreshToken":"refresh-\(n)","expiresIn":3600,"tokenType":"Bearer","sessionId":"s1","created":\(created)}
    """
}

final class DirectAuthTests: XCTestCase {
    let base = URL(string: "https://api.example.com/auth")!
    let start = Date(timeIntervalSince1970: 1_764_700_000)
    var clock: Clock!
    var store: MemoryStore!

    override func setUp() {
        reset()
    }

    func reset() {
        clock = Clock(start)
        store = MemoryStore()
        Stub.log.reset()
        Stub.answer = { _ in (404, #"{"error":"not_found"}"#, [:]) }
    }

    func client() -> DirectAuth {
        let clock = clock!
        return DirectAuth(url: base, store: store, session: Stub.session, refreshMargin: 60, now: { clock.now })
    }

    /// A client signed in with an email code, its session `access-1` / `refresh-1`, expiring an hour from `start`.
    func signedIn() async throws -> DirectAuth {
        Stub.answer = { asked in asked.path == "/auth/email/verify" ? (200, sessionJSON(1), [:]) : (404, "{}", [:]) }
        let auth = client()
        try await auth.verifyEmail("ana@example.com", code: "123456")
        Stub.log.reset()
        return auth
    }

    func stored() throws -> StoredSession? {
        try store.load().map { try JSONDecoder().decode(StoredSession.self, from: $0) }
    }

    // MARK: Signing in

    func testSignInParsesAndKeepsTheSession() async throws {
        Stub.answer = { _ in (200, sessionJSON(1, created: true), [:]) }
        let auth = client()
        XCTAssertNil(auth.user)
        let signIn = try await auth.verifyEmail("ana@example.com", code: "123456")

        let asked = try XCTUnwrap(Stub.log.all.first)
        XCTAssertEqual(asked.method, "POST")
        XCTAssertEqual(asked.path, "/auth/email/verify")
        XCTAssertEqual(asked.body, #"{"code":"123456","email":"ana@example.com"}"#)
        XCTAssertNil(asked.authorization)

        XCTAssertTrue(signIn.created)
        XCTAssertEqual(signIn.user.id, "7d1f3c2e-0b7e-4e2b-9a49-3c1b8e7e2f10")
        XCTAssertEqual(signIn.user.email, "ana@example.com")
        XCTAssertNil(signIn.user.phone)
        XCTAssertEqual(signIn.user.name, "Ana")
        XCTAssertEqual(signIn.user.createdAt, Date(timeIntervalSince1970: 1_764_700_000))
        XCTAssertEqual(auth.user, signIn.user)
        XCTAssertTrue(auth.isSignedIn)

        let kept = try XCTUnwrap(try stored())
        XCTAssertEqual(kept.accessToken, "access-1")
        XCTAssertEqual(kept.refreshToken, "refresh-1")
        XCTAssertEqual(kept.expiresAt, start.addingTimeInterval(3600))
        XCTAssertEqual(kept.user, signIn.user)

        // The next launch starts signed in, from the store alone.
        let relaunched = client()
        XCTAssertEqual(relaunched.user, signIn.user)
        let token = try await relaunched.accessToken()
        XCTAssertEqual(token, "access-1")
        XCTAssertEqual(Stub.log.all.count, 1, "no request to read the stored session")
    }

    func testAGuestLinksAnEmailAndKeepsItsSession() async throws {
        Stub.answer = { asked in
            switch asked.path {
            case "/auth/guest":
                return (200, #"{"user":{"id":"g1","email":null,"phone":null,"name":"Gia","picture":null,"createdAt":1764700000000,"isGuest":true,"hasPassword":false},"accessToken":"access-g","refreshToken":"refresh-g","expiresIn":3600,"tokenType":"Bearer","sessionId":"sg","created":true}"#, [:])
            case "/auth/link/email", "/auth/password":
                let pw = asked.path == "/auth/password"
                return (200, #"{"user":{"id":"g1","email":"gia@example.com","phone":null,"name":"Gia","picture":null,"createdAt":1764700000000,"isGuest":false,"hasPassword":\#(pw)},"accessToken":"access-l","expiresIn":3600,"tokenType":"Bearer"}"#, [:])
            case "/auth/identity/id-1":
                return (409, #"{"error":"last_way_in"}"#, [:])
            default:
                return (404, "{}", [:])
            }
        }
        let auth = client()
        let guest = try await auth.signInAsGuest(name: "Gia")
        XCTAssertTrue(guest.user.isGuest)
        XCTAssertEqual(Stub.log.all.last?.body, #"{"name":"Gia"}"#)
        let linked = try await auth.linkEmail("gia@example.com", code: "123456")
        XCTAssertFalse(linked.isGuest)
        XCTAssertEqual(Stub.log.all.last?.authorization, "Bearer access-g")
        XCTAssertEqual(auth.user?.email, "gia@example.com")
        let kept = try XCTUnwrap(try stored())
        XCTAssertEqual(kept.accessToken, "access-l")
        XCTAssertEqual(kept.refreshToken, "refresh-g", "the same session: its refresh token stays")
        XCTAssertEqual(kept.sessionId, "sg")
        let withPassword = try await auth.setPassword("a long password")
        XCTAssertTrue(withPassword.hasPassword)
        do {
            try await auth.unlink(identityId: "id-1")
            XCTFail("the last way in can't go")
        } catch let error as DirectAuthError {
            XCTAssertEqual(error.reason, "last_way_in")
            XCTAssertEqual(error.status, 409)
        }
    }

    // Built with -warnings-as-errors: a result an app may ignore must be marked so (`@discardableResult`).
    func testResultsAnAppMayIgnore() async throws {
        Stub.answer = { _ in (200, sessionJSON(1), [:]) }
        let auth = client()
        try await auth.signInAsGuest()
        XCTAssertEqual(Stub.log.all.last?.body, "{}")
    }

    func testPasswordBodies() async throws {
        Stub.answer = { _ in (200, sessionJSON(1), [:]) }
        let auth = client()
        try await auth.signInWithPassword(email: "ana@example.com", password: "pw one")
        try await auth.signUpWithPassword(email: "ana@example.com", code: "111111", password: "pw two")
        try await auth.resetPassword(email: "ana@example.com", code: "222222", password: "pw three")
        XCTAssertEqual(Stub.log.all.map { "\($0.path) \($0.body)" }, [
            #"/auth/password/signin {"email":"ana@example.com","password":"pw one"}"#,
            #"/auth/password/signup {"code":"111111","email":"ana@example.com","password":"pw two"}"#,
            #"/auth/password/reset {"code":"222222","email":"ana@example.com","password":"pw three"}"#,
        ])
    }

    func testRequestBodies() async throws {
        Stub.answer = { asked in
            asked.path.hasSuffix("/start") ? (200, #"{"ok":true}"#, [:]) : (200, sessionJSON(1), [:])
        }
        let auth = client()
        try await auth.startEmail("ana@example.com", locale: "es")
        try await auth.startSMS("099 123 456", locale: nil)
        try await auth.verifySMS("099 123 456", code: "654321")
        try await auth.signInWithGoogle(idToken: "g.token", nonce: "n1")
        try await auth.signInWithApple(idToken: "a.token", nonce: "raw", name: "Ana García", authorizationCode: "c0de")
        try await auth.signInWithApple(idToken: "a.token", nonce: nil)
        let asked = Stub.log.all.map { "\($0.path) \($0.body)" }
        XCTAssertEqual(asked, [
            #"/auth/email/start {"email":"ana@example.com","locale":"es"}"#,
            #"/auth/sms/start {"phone":"099 123 456"}"#,
            #"/auth/sms/verify {"code":"654321","phone":"099 123 456"}"#,
            #"/auth/google {"idToken":"g.token","nonce":"n1"}"#,
            #"/auth/apple {"authorizationCode":"c0de","idToken":"a.token","name":"Ana García","nonce":"raw"}"#,
            #"/auth/apple {"idToken":"a.token"}"#,
        ])
    }

    func testErrorsCarryTheReasonAndStatus() async throws {
        Stub.answer = { _ in (429, #"{"error":"too_soon"}"#, ["Retry-After": "30"]) }
        let auth = client()
        do {
            try await auth.startEmail("ana@example.com")
            XCTFail("a 429 throws")
        } catch let error as DirectAuthError {
            XCTAssertEqual(error.reason, "too_soon")
            XCTAssertEqual(error.status, 429)
            XCTAssertEqual(error.retryAfter, 30)
            XCTAssertFalse(error.endsSession)
        }

        Stub.answer = { _ in (502, "<html>Bad Gateway</html>", [:]) }
        do {
            try await auth.verifyEmail("ana@example.com", code: "1")
            XCTFail("a 502 throws")
        } catch let error as DirectAuthError {
            XCTAssertEqual(error, DirectAuthError(reason: "http_502", status: 502))
        }

        Stub.answer = { _ in (200, #"{"user":{}}"#, [:]) }
        do {
            try await auth.verifyEmail("ana@example.com", code: "1")
            XCTFail("a session without its fields throws")
        } catch let error as DirectAuthError {
            XCTAssertEqual(error, .badResponse)
        }
        XCTAssertNil(auth.user)

        do {
            _ = try await auth.accessToken()
            XCTFail("signed out")
        } catch let error as DirectAuthError {
            XCTAssertEqual(error, .signedOut)
        }
    }

    // MARK: Refreshing

    /// A refresh whose answer never comes is tried once more, and the second try has to reach the server inside its
    /// 10 s grace, counted from the first: the wait, plus a reconnect as long at worst, plus the way there.
    func testARetriedRefreshReachesTheServerInsideItsGrace() async throws {
        _ = try await signedIn()
        let silent = try SilentServer()
        defer { silent.stop() }
        let clock = clock!
        let auth = DirectAuth(url: URL(string: "http://127.0.0.1:\(silent.port)/auth")!, store: store,
                              session: URLSession(configuration: .ephemeral), refreshMargin: 60, now: { clock.now })
        _ = try? await auth.accessToken(refresh: true)
        let arrived = silent.arrived()
        XCTAssertEqual(arrived.count, 2, "tried once more")
        let gap = arrived[1] - arrived[0]
        XCTAssertLessThan(2 * gap + 1.5, 10, "the retry \(gap) s after the first")
    }


    func testRefreshesAMinuteBeforeExpiry() async throws {
        let auth = try await signedIn()
        Stub.answer = { asked in asked.path == "/auth/refresh" ? (200, sessionJSON(2), [:]) : (404, "{}", [:]) }

        clock.advance(3600 - 61)
        var token = try await auth.accessToken()
        XCTAssertEqual(token, "access-1")
        XCTAssertTrue(Stub.log.all.isEmpty, "more than a minute left: no refresh")

        clock.advance(2)
        token = try await auth.accessToken()
        XCTAssertEqual(token, "access-2")
        let refresh = try XCTUnwrap(Stub.log.paths("/auth/refresh").first)
        XCTAssertEqual(refresh.body, #"{"refreshToken":"refresh-1"}"#)
        XCTAssertNil(refresh.authorization)

        // The rotated refresh token is in the store before the token comes back.
        let kept = try XCTUnwrap(try stored())
        XCTAssertEqual(kept.refreshToken, "refresh-2")
        XCTAssertEqual(kept.accessToken, "access-2")
        XCTAssertEqual(kept.expiresAt, clock.now.addingTimeInterval(3600))

        token = try await auth.accessToken()
        XCTAssertEqual(token, "access-2")
        XCTAssertEqual(Stub.log.all.count, 1)

        token = try await auth.accessToken(refresh: true)
        XCTAssertEqual(token, "access-2")
        XCTAssertEqual(Stub.log.paths("/auth/refresh").last?.body, #"{"refreshToken":"refresh-2"}"#)
    }

    func testConcurrentCallersShareOneRefresh() async throws {
        let auth = try await signedIn()
        Stub.answer = { asked in
            guard asked.path == "/auth/refresh" else { return (404, "{}", [:]) }
            Thread.sleep(forTimeInterval: 0.3)
            return (200, sessionJSON(2), [:])
        }
        clock.advance(3600)
        let tokens = try await withThrowingTaskGroup(of: String.self) { group in
            for _ in 0..<8 { group.addTask { try await auth.accessToken() } }
            return try await group.reduce(into: []) { $0.append($1) }
        }
        XCTAssertEqual(tokens, Array(repeating: "access-2", count: 8))
        XCTAssertEqual(Stub.log.paths("/auth/refresh").count, 1)

        // The next one, once that ended, is a refresh of its own.
        clock.advance(3600)
        _ = try await auth.accessToken()
        XCTAssertEqual(Stub.log.paths("/auth/refresh").count, 2)
    }

    func testAReusedTokenSignsOut() async throws {
        for reason in ["token_reused", "session_ended", "invalid_token"] {
            reset()
            let auth = try await signedIn()
            var changes = auth.changes().makeAsyncIterator()
            let first = await changes.next()
            XCTAssertEqual(first??.email, "ana@example.com")

            Stub.answer = { _ in (401, #"{"error":"\#(reason)"}"#, [:]) }
            clock.advance(3600)
            do {
                _ = try await auth.accessToken()
                XCTFail("\(reason) throws")
            } catch let error as DirectAuthError {
                XCTAssertEqual(error.reason, reason)
                XCTAssertTrue(error.endsSession)
            }
            XCTAssertNil(auth.user, reason)
            XCTAssertNil(try store.load(), reason)
            let next = await changes.next()
            XCTAssertEqual(next, .some(nil), "the stream says signed out")
            do {
                _ = try await auth.accessToken()
                XCTFail("signed out")
            } catch let error as DirectAuthError {
                XCTAssertEqual(error, .signedOut)
            }
        }
    }

    func testAPassingFailureKeepsTheSession() async throws {
        let auth = try await signedIn()
        Stub.answer = { _ in (503, #"{"error":"unavailable"}"#, [:]) }

        // In the last minute, the token that still works is still given.
        clock.advance(3600 - 30)
        var token = try await auth.accessToken()
        XCTAssertEqual(token, "access-1")
        XCTAssertEqual(Stub.log.paths("/auth/refresh").count, 1)

        // Expired, the failure is thrown, and the session stays for the next try.
        clock.advance(60)
        do {
            _ = try await auth.accessToken()
            XCTFail("expired and no refresh")
        } catch let error as DirectAuthError {
            XCTAssertEqual(error.status, 503)
        }
        XCTAssertNotNil(auth.user)
        XCTAssertEqual(try stored()?.refreshToken, "refresh-1")

        Stub.answer = { _ in (200, sessionJSON(2), [:]) }
        token = try await auth.accessToken()
        XCTAssertEqual(token, "access-2")
    }

    // MARK: Signed in

    func testFetchUserRetriesOnceAfterUnauthorized() async throws {
        let auth = try await signedIn()
        Stub.answer = { asked in
            switch (asked.path, asked.authorization) {
            case ("/auth/user", "Bearer access-1"): return (401, #"{"error":"unauthorized"}"#, [:])
            case ("/auth/user", "Bearer access-2"):
                return (200, """
                {"user":{"id":"7d1f3c2e-0b7e-4e2b-9a49-3c1b8e7e2f10","email":"ana@example.com","phone":"+59899123456","name":"Ana G","picture":null,"createdAt":1764700000000},
                 "identities":[{"provider":"email","email":"ana@example.com","createdAt":1764700000000,"lastUsedAt":1764700500000}],
                 "passkeys":[{"id":"pk1","name":"iPhone","createdAt":1764700000000,"lastUsedAt":null}]}
                """, [:])
            case ("/auth/refresh", _): return (200, sessionJSON(2), [:])
            default: return (404, "{}", [:])
            }
        }
        let names = Task { () -> [String?] in
            var seen: [String?] = []
            for await user in auth.changes() {
                seen.append(user?.name)
                if seen.count == 2 { break }
            }
            return seen
        }
        let account = try await auth.fetchUser()
        XCTAssertEqual(Stub.log.all.map(\.path), ["/auth/user", "/auth/refresh", "/auth/user"])
        XCTAssertEqual(account.user.phone, "+59899123456")
        XCTAssertEqual(account.identities, [Identity(provider: "email", email: "ana@example.com",
                                                     createdAt: Date(timeIntervalSince1970: 1_764_700_000),
                                                     lastUsedAt: Date(timeIntervalSince1970: 1_764_700_500))])
        XCTAssertEqual(account.passkeys, [Passkey(id: "pk1", name: "iPhone", createdAt: Date(timeIntervalSince1970: 1_764_700_000))])
        XCTAssertEqual(auth.user?.name, "Ana G", "the newer user replaces the session's")
        XCTAssertEqual(try stored()?.user.name, "Ana G")
        let seen = await names.value
        XCTAssertEqual(seen.last, "Ana G")
    }

    func testSignOut() async throws {
        let auth = try await signedIn()
        Stub.answer = { _ in (200, #"{"ok":true}"#, [:]) }
        try await auth.signOut(everywhere: true)
        let asked = try XCTUnwrap(Stub.log.all.first)
        XCTAssertEqual(asked.path, "/auth/signout")
        XCTAssertEqual(asked.body, #"{"everywhere":true}"#)
        XCTAssertEqual(asked.authorization, "Bearer access-1")
        XCTAssertNil(auth.user)
        XCTAssertNil(try store.load())

        // Signed out here even when the server can't be reached; the error says so.
        let again = try await signedIn()
        Stub.answer = { _ in (500, "", [:]) }
        do {
            try await again.signOut()
            XCTFail("the server didn't hear")
        } catch let error as DirectAuthError {
            XCTAssertEqual(error.status, 500)
        }
        XCTAssertNil(again.user)

        // A session the server had already ended is simply gone.
        let ended = try await signedIn()
        Stub.answer = { _ in (401, #"{"error":"unauthorized"}"#, [:]) }
        try await ended.signOut()
        XCTAssertNil(ended.user)
    }

    func testDeleteAccountAsksAppleForACodeOnce() async throws {
        let auth = try await signedIn()
        Stub.answer = { asked in
            asked.body.contains("appleAuthorizationCode") ? (200, #"{"ok":true}"#, [:]) : (409, #"{"error":"apple_code_needed"}"#, [:])
        }
        let asks = Stub.Log()
        try await auth.deleteAccount(appleCode: {
            asks.add(.init(method: "", path: "apple", body: "", authorization: nil))
            return "new-code"
        })
        XCTAssertEqual(asks.all.count, 1)
        XCTAssertEqual(Stub.log.all.map { "\($0.method) \($0.path) \($0.body)" }, [
            "DELETE /auth/user {}",
            #"DELETE /auth/user {"appleAuthorizationCode":"new-code"}"#,
        ])
        XCTAssertNil(auth.user)
        XCTAssertNil(try store.load())

        // Without a way to ask Apple, the 409 is the app's, and the account stays signed in.
        let other = try await signedIn()
        Stub.answer = { _ in (409, #"{"error":"apple_code_needed"}"#, [:]) }
        do {
            try await other.deleteAccount(appleCode: nil)
            XCTFail("409")
        } catch let error as DirectAuthError {
            XCTAssertEqual(error, DirectAuthError(reason: "apple_code_needed", status: 409))
        }
        XCTAssertNotNil(other.user)
    }

    // MARK: Pure helpers

    func testBase64URL() {
        XCTAssertEqual(Base64URL.encode(Data([0xfb, 0xff])), "-_8")
        XCTAssertEqual(Base64URL.encode(Data([0xfb, 0xef, 0xbe])), "----")
        XCTAssertEqual(Base64URL.encode(Data()), "")
        XCTAssertEqual(Base64URL.encode(Data("hello".utf8)), "aGVsbG8")
        XCTAssertEqual(Base64URL.decode("-_8"), Data([0xfb, 0xff]))
        XCTAssertEqual(Base64URL.decode("aGVsbG8="), Data("hello".utf8), "padding accepted")
        XCTAssertEqual(Base64URL.decode(""), Data())
        XCTAssertNil(Base64URL.decode("a"), "one character is never whole bytes")
        XCTAssertNil(Base64URL.decode("ab!d"))
        for count in 0..<40 {
            let bytes = Data((0..<count).map { UInt8(truncatingIfNeeded: $0 * 53 + 7) })
            let encoded = Base64URL.encode(bytes)
            XCTAssertNil(encoded.rangeOfCharacter(from: CharacterSet(charactersIn: "+/=")))
            XCTAssertEqual(Base64URL.decode(encoded), bytes)
        }
    }

    func testNonce() {
        let nonce = DirectAuth.nonce()
        XCTAssertEqual(nonce.count, 43)
        XCTAssertEqual(Base64URL.decode(nonce)?.count, 32)
        XCTAssertNotEqual(nonce, DirectAuth.nonce())
        XCTAssertEqual(DirectAuth.sha256Hex("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    }

    func testFullName() {
        var name = PersonNameComponents()
        XCTAssertNil(DirectAuth.fullName(nil))
        XCTAssertNil(DirectAuth.fullName(name), "Apple gives empty components after the first time")
        name.givenName = "Ana"
        name.familyName = "García"
        let full = try? XCTUnwrap(DirectAuth.fullName(name))
        XCTAssertTrue(full?.contains("Ana") == true && full?.contains("García") == true, full ?? "nil")
    }

    // MARK: WebAuthn

    func testCreationOptions() throws {
        let json = """
        {"challengeId":"c1","options":{"rp":{"id":"example.com","name":"Example"},
         "user":{"id":"AQID","name":"ana@example.com","displayName":"Ana"},"challenge":"-_8",
         "pubKeyCredParams":[{"type":"public-key","alg":-7},{"type":"public-key","alg":-257}],"timeout":60000,
         "excludeCredentials":[{"id":"BAU","type":"public-key","transports":["internal"]}],
         "authenticatorSelection":{"residentKey":"required","userVerification":"preferred"},"attestation":"none"}}
        """
        let start = try DirectAuth.passkeyStart(CreationOptions.self, from: Data(json.utf8))
        XCTAssertEqual(start.challengeId, "c1")
        XCTAssertEqual(start.options.rpId, "example.com")
        XCTAssertEqual(start.options.userId, Data([1, 2, 3]))
        XCTAssertEqual(start.options.userName, "ana@example.com")
        XCTAssertEqual(start.options.userDisplayName, "Ana")
        XCTAssertEqual(start.options.challenge, Data([0xfb, 0xff]))
        XCTAssertEqual(start.options.excludeCredentials, [CredentialDescriptor(id: Data([4, 5]))])
        XCTAssertEqual(start.options.userVerification, "preferred")
        XCTAssertEqual(start.options.attestation, "none")

        let bare = try DirectAuth.passkeyStart(CreationOptions.self, from: Data(#"""
        {"challengeId":"c2","options":{"rp":{"name":"Example"},"user":{"id":"AQID","name":"ana"},"challenge":"AA"}}
        """#.utf8))
        XCTAssertNil(bare.options.rpId)
        XCTAssertEqual(bare.options.excludeCredentials, [])
        XCTAssertNil(bare.options.userVerification)

        XCTAssertThrowsError(try DirectAuth.passkeyStart(CreationOptions.self, from: Data(#"""
        {"challengeId":"c3","options":{"rp":{},"user":{"id":"not base64!","name":"ana"},"challenge":"AA"}}
        """#.utf8))) { XCTAssertEqual($0 as? DirectAuthError, .badPasskeyOptions) }
    }

    func testRequestOptionsAndRelyingParty() throws {
        let start = try DirectAuth.passkeyStart(RequestOptions.self, from: Data(#"""
        {"challengeId":"c1","options":{"challenge":"AQID","rpId":"example.com","timeout":60000,"userVerification":"required",
         "allowCredentials":[{"id":"BAU","type":"public-key"}]}}
        """#.utf8))
        XCTAssertEqual(start.options.challenge, Data([1, 2, 3]))
        XCTAssertEqual(start.options.rpId, "example.com")
        XCTAssertEqual(start.options.allowCredentials.map(\.id), [Data([4, 5])])
        XCTAssertEqual(start.options.userVerification, "required")

        let auth = client()
        XCTAssertEqual(try auth.relyingParty("example.com"), "example.com")
        XCTAssertEqual(try auth.relyingParty(nil), "api.example.com", "the server's host when the options name none")
    }

    func testRegistrationJSON() throws {
        let credential = RegistrationResponseJSON(credentialID: Data([0xfb, 0xff, 0x01]), clientDataJSON: Data(#"{"type":"webauthn.create"}"#.utf8),
                                                  attestationObject: Data([0xa3, 0x63]))
        XCTAssertEqual(String(decoding: try DirectAuth.json(credential), as: UTF8.self),
                       #"{"authenticatorAttachment":"platform","clientExtensionResults":{},"id":"-_8B","rawId":"-_8B","#
                       + #""response":{"attestationObject":"o2M","clientDataJSON":"eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIn0","#
                       + #""transports":["hybrid","internal"]},"type":"public-key"}"#)
        let hybrid = RegistrationResponseJSON(credentialID: Data([1]), clientDataJSON: Data(), attestationObject: Data(), crossPlatform: true)
        XCTAssertEqual(hybrid.authenticatorAttachment, "cross-platform")
        XCTAssertEqual(hybrid.response.transports, ["hybrid"])
    }

    func testAuthenticationJSON() throws {
        let credential = AuthenticationResponseJSON(credentialID: Data([0xfb, 0xff, 0x01]), clientDataJSON: Data([0x7b, 0x7d]),
                                                    authenticatorData: Data([1, 2, 3]), signature: Data([0x30, 0x45]),
                                                    userHandle: Data([9, 9]))
        XCTAssertEqual(String(decoding: try DirectAuth.json(credential), as: UTF8.self),
                       #"{"authenticatorAttachment":"platform","clientExtensionResults":{},"id":"-_8B","rawId":"-_8B","#
                       + #""response":{"authenticatorData":"AQID","clientDataJSON":"e30","signature":"MEU","userHandle":"CQk"},"#
                       + #""type":"public-key"}"#)
        let noHandle = AuthenticationResponseJSON(credentialID: Data([1]), clientDataJSON: Data(), authenticatorData: Data(),
                                                  signature: Data(), userHandle: Data())
        XCTAssertFalse(String(decoding: try DirectAuth.json(noHandle), as: UTF8.self).contains("userHandle"))
    }

    // MARK: Storage

    func testStoredSessionRoundTrips() throws {
        let session = StoredSession(user: User(id: "u1", email: "ana@example.com", createdAt: Date(timeIntervalSince1970: 1_764_700_000.5)),
                                    accessToken: "a", refreshToken: "r", expiresAt: Date(timeIntervalSince1970: 1_764_703_600), sessionId: "s")
        let data = try JSONEncoder().encode(session)
        XCTAssertEqual(try JSONDecoder().decode(StoredSession.self, from: data), session)
        // Unreadable data is a signed-out app.
        let auth = DirectAuth(url: base, store: MemoryStore(Data("garbage".utf8)), session: Stub.session)
        XCTAssertNil(auth.user)
    }

    func testKeychainStore() throws {
        let keychain = KeychainStore(service: "io.direct-auth.tests", account: UUID().uuidString)
        do {
            try keychain.save(Data("one".utf8))
        } catch let failure as KeychainStore.Failure where failure.status == errSecMissingEntitlement {
            throw XCTSkip("the data protection keychain needs a signed test runner")
        }
        XCTAssertEqual(try keychain.load(), Data("one".utf8))
        try keychain.save(Data("two".utf8))
        XCTAssertEqual(try keychain.load(), Data("two".utf8))
        try keychain.clear()
        XCTAssertNil(try keychain.load())
        try keychain.clear()
    }

    // MARK: Pre-release fixes

    func testARefreshReadsTheStoreFirst() async throws {
        // An app extension sharing the Keychain item refreshed meanwhile: its token is the one that works.
        let auth = try await signedIn()
        clock.advance(3600)
        let theirs = StoredSession(try JSONDecoder().decode(ServerSession.self, from: Data(sessionJSON(5).utf8)), receivedAt: clock.now)
        try store.save(JSONEncoder().encode(theirs))
        Stub.answer = { _ in (401, #"{"error":"token_reused"}"#, [:]) }
        let token = try await auth.accessToken()
        XCTAssertEqual(token, "access-5")
        XCTAssertTrue(Stub.log.paths("/auth/refresh").isEmpty)
        // And when theirs runs out too, it is their refresh token that goes.
        clock.advance(3600)
        Stub.answer = { _ in (200, sessionJSON(6), [:]) }
        _ = try await auth.accessToken()
        XCTAssertEqual(Stub.log.paths("/auth/refresh").last?.body, #"{"refreshToken":"refresh-5"}"#)
    }

    final class LockedOnce: SessionStore, @unchecked Sendable {
        private let lock = NSLock()
        private var data: Data?
        private var locked = true
        private(set) var cleared = false
        init(_ data: Data) { self.data = data }
        func load() throws -> Data? {
            try lock.withLock {
                if locked { locked = false; throw KeychainStore.Failure(status: errSecInteractionNotAllowed) }
                return data
            }
        }
        func save(_ data: Data) throws { lock.withLock { self.data = data } }
        func clear() throws { lock.withLock { data = nil; cleared = true } }
    }

    func testAKeychainLockedAtLaunchIsReadLaterNotSignedOut() async throws {
        let kept = StoredSession(try JSONDecoder().decode(ServerSession.self, from: Data(sessionJSON(1).utf8)), receivedAt: clock.now)
        let locked = LockedOnce(try JSONEncoder().encode(kept))
        let clock = clock!
        let auth = DirectAuth(url: base, store: locked, session: Stub.session, refreshMargin: 60, now: { clock.now })
        XCTAssertNil(auth.user)
        let token = try await auth.accessToken()
        XCTAssertEqual(token, "access-1")
        XCTAssertEqual(auth.user?.email, "ana@example.com")
        XCTAssertFalse(locked.cleared)
    }

    func testAForcedRefreshAfterAnotherCountsTheOther() async throws {
        let auth = try await signedIn()
        Stub.answer = { asked in asked.path == "/auth/refresh" ? (200, sessionJSON(2), [:]) : (404, "{}", [:]) }
        // Two requests refused with access-1: the second finds the first one's refresh.
        let first = try await auth.token(refresh: true, replacing: "access-1")
        let second = try await auth.token(refresh: true, replacing: "access-1")
        XCTAssertEqual([first, second], ["access-2", "access-2"])
        XCTAssertEqual(Stub.log.paths("/auth/refresh").count, 1)
    }

    func testARefreshWithNoAnswerIsTriedOnceMore() async throws {
        let auth = try await signedIn()
        let tries = Stub.Log()
        Stub.answer = { asked in
            guard asked.path == "/auth/refresh" else { return (404, "{}", [:]) }
            tries.add(asked)
            return tries.all.count == 1 ? (0, "", [:]) : (200, sessionJSON(2), [:])
        }
        clock.advance(3600)
        let token = try await auth.accessToken()
        XCTAssertEqual(token, "access-2")
        XCTAssertEqual(tries.all.count, 2)
    }

    func testAGuestClaimsItsAccount() async throws {
        Stub.answer = { asked in asked.path == "/auth/guest/claim" ? (200, sessionJSON(1), [:]) : (404, "{}", [:]) }
        let auth = client()
        try await auth.claimGuest(supabaseRefreshToken: "sb-refresh")
        XCTAssertEqual(Stub.log.paths("/auth/guest/claim").first?.body, #"{"supabaseRefreshToken":"sb-refresh"}"#)
        XCTAssertEqual(try stored()?.refreshToken, "refresh-1")
    }

    func testGitHubRequestAndItsWayBack() async throws {
        let request = DirectAuth.gitHubRequest(clientID: "gh-client", redirectURI: URL(string: "myapp://github")!)
        let items = URLComponents(url: request.url, resolvingAgainstBaseURL: false)!.queryItems!
        let value = { (name: String) in items.first { $0.name == name }?.value }
        XCTAssertEqual(request.url.host, "github.com")
        XCTAssertEqual(value("code_challenge_method"), "S256")
        XCTAssertEqual(value("redirect_uri"), "myapp://github")
        XCTAssertEqual(value("state"), request.state)
        XCTAssertEqual(value("code_challenge"), Base64URL.encode(Data(SHA256.hash(data: Data(request.codeVerifier.utf8)))))

        Stub.answer = { asked in asked.path == "/auth/github" ? (200, sessionJSON(1), [:]) : (404, "{}", [:]) }
        let auth = client()
        do {
            try await auth.signInWithGitHub(callback: URL(string: "myapp://github?code=abc&state=forged")!, request: request)
            XCTFail("another request's answer")
        } catch let error as DirectAuthError {
            XCTAssertEqual(error.reason, "github_state")
        }
        do {
            try await auth.signInWithGitHub(callback: URL(string: "myapp://github?error=access_denied&state=\(request.state)")!, request: request)
            XCTFail("said no")
        } catch let error as DirectAuthError {
            XCTAssertEqual(error, .canceled)
        }
        XCTAssertTrue(Stub.log.all.isEmpty)
        try await auth.signInWithGitHub(callback: URL(string: "myapp://github?code=abc&state=\(request.state)")!, request: request)
        let sent = try JSONSerialization.jsonObject(with: Data(Stub.log.paths("/auth/github").first!.body.utf8)) as! [String: String]
        XCTAssertEqual(sent, ["code": "abc", "redirectUri": "myapp://github", "codeVerifier": request.codeVerifier])
    }
}

/// A server that takes connections and never answers: when each came, by the monotonic clock.
final class SilentServer: @unchecked Sendable {
    let port: UInt16
    private let fd: Int32
    private let lock = NSLock()
    private var times: [TimeInterval] = []
    private var held: [Int32] = []

    init() throws {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        addr.sin_port = 0
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        let bound = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, len) } }
        guard bound == 0, listen(fd, 8) == 0 else { throw URLError(.cannotConnectToHost) }
        _ = withUnsafeMutablePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) } }
        self.fd = fd
        port = UInt16(bigEndian: addr.sin_port)
        Thread.detachNewThread { [self] in
            while true {
                let c = accept(fd, nil, nil)
                if c < 0 { return }
                lock.lock()
                times.append(ProcessInfo.processInfo.systemUptime)
                held.append(c)
                lock.unlock()
            }
        }
    }

    func arrived() -> [TimeInterval] {
        lock.lock()
        defer { lock.unlock() }
        return times
    }

    func stop() {
        lock.lock()
        defer { lock.unlock() }
        held.forEach { close($0) }
        close(fd)
    }
}
