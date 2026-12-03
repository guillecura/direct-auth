import Foundation

extension DirectAuth {
    // MARK: The requests

    /// One JSON request to `path` under `url`, its body nil for a GET; anything but a 2xx throws `DirectAuthError`
    /// with the server's `{"error": "…"}` and status. Returns what the server answered.
    @discardableResult
    nonisolated func send(_ method: String, _ path: String, body: Data? = nil, bearer: String? = nil,
                          timeout: TimeInterval = 30) async throws -> Data {
        var request = URLRequest(url: url.appendingPathComponent(path), timeoutInterval: timeout)
        request.httpMethod = method
        if body != nil { request.setValue("application/json", forHTTPHeaderField: "Content-Type") }
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if let bearer { request.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization") }
        request.httpBody = body
        let (data, response) = try await urlSession.data(for: request)
        guard let http = response as? HTTPURLResponse else { throw DirectAuthError.badResponse }
        guard (200..<300).contains(http.statusCode) else {
            throw Self.failure(status: http.statusCode, body: data, retryAfter: http.value(forHTTPHeaderField: "Retry-After"))
        }
        return data
    }

    /// `work`, with the system asked for time to finish it if the app goes to the background meanwhile (an expiring
    /// activity, which app extensions may ask for too).
    nonisolated static func finishing<T: Sendable>(_ work: @escaping @Sendable () async throws -> T) async throws -> T {
        #if os(iOS) || os(tvOS) || os(visionOS) || os(watchOS)
        let done = DispatchSemaphore(value: 0)
        ProcessInfo.processInfo.performExpiringActivity(withReason: "direct-auth refresh") { expired in
            // Held until the work ends; when time runs out first, the system says so in a second call.
            if !expired { _ = done.wait(timeout: .now() + 30) }
        }
        defer { done.signal() }
        #endif
        return try await work()
    }

    /// The error a refusal stands for: the server's reason, or `http_<status>` when the body has none (a proxy's
    /// HTML page, an empty 502).
    nonisolated static func failure(status: Int, body: Data, retryAfter: String?) -> DirectAuthError {
        struct Failure: Decodable { let error: String }
        let reason = (try? JSONDecoder().decode(Failure.self, from: body))?.error ?? "http_\(status)"
        return DirectAuthError(reason: reason, status: status, retryAfter: retryAfter.flatMap { TimeInterval($0) })
    }

    nonisolated static func json(_ value: some Encodable) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(value)
    }

    /// Reads an answer; one that isn't the shape docs/API.md gives throws `DirectAuthError.badResponse`.
    nonisolated static func decode<T: Decodable>(_ type: T.Type, from data: Data) throws -> T {
        do {
            return try JSONDecoder().decode(type, from: data)
        } catch {
            throw DirectAuthError.badResponse
        }
    }
}
