import Foundation
import Security

/// Where the session is kept between launches: the Keychain (`KeychainStore`) in an app, memory (`MemoryStore`) in
/// tests and previews. The session goes in and out as one opaque blob; what it holds is the client's business.
///
/// Called from the `DirectAuth` actor only, one call at a time.
public protocol SessionStore: Sendable {
    /// The blob last saved, or nil when there is none.
    func load() throws -> Data?
    func save(_ data: Data) throws
    /// Removes the blob; nothing to remove is not an error.
    func clear() throws
}

/// The session in the Keychain: a generic password item under `service` and `account`, readable once the device
/// has been unlocked after a restart (so a background refresh works) and never moved to another device or into a
/// backup restored elsewhere.
///
/// On macOS it uses the data protection keychain, the iOS one, which needs a signed app with an application
/// identifier; a command-line tool or an unsigned test runner gets `errSecMissingEntitlement` (-34018).
public struct KeychainStore: SessionStore {
    public let service: String
    public let account: String
    /// A keychain access group shared with the app's extensions, or nil for the app's own.
    public let accessGroup: String?

    /// `service` defaults to the bundle identifier followed by `.direct-auth`.
    public init(service: String? = nil, account: String = "session", accessGroup: String? = nil) {
        self.service = service ?? "\(Bundle.main.bundleIdentifier ?? "app").direct-auth"
        self.account = account
        self.accessGroup = accessGroup
    }

    /// The Keychain refused: its OSStatus.
    public struct Failure: Error, Hashable, LocalizedError {
        public let status: OSStatus
        public var errorDescription: String? {
            (SecCopyErrorMessageString(status, nil) as String?) ?? "Keychain error \(status)"
        }
    }

    var query: [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        if let accessGroup { query[kSecAttrAccessGroup as String] = accessGroup }
        #if os(macOS)
        query[kSecUseDataProtectionKeychain as String] = true
        #endif
        return query
    }

    public func load() throws -> Data? {
        var request = query
        request[kSecReturnData as String] = true
        request[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(request as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw Failure(status: status) }
        return result as? Data
    }

    public func save(_ data: Data) throws {
        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let status = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        if status == errSecSuccess { return }
        guard status == errSecItemNotFound else { throw Failure(status: status) }
        let added = SecItemAdd(query.merging(attributes) { $1 } as CFDictionary, nil)
        guard added == errSecSuccess else { throw Failure(status: added) }
    }

    public func clear() throws {
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw Failure(status: status) }
    }
}

/// The session in memory only, gone when the process ends: for tests, previews and the simulator without a Keychain.
public final class MemoryStore: SessionStore, @unchecked Sendable {
    private let lock = NSLock()
    private var data: Data?

    public init(_ data: Data? = nil) {
        self.data = data
    }

    public func load() throws -> Data? {
        lock.withLock { data }
    }

    public func save(_ data: Data) throws {
        lock.withLock { self.data = data }
    }

    public func clear() throws {
        lock.withLock { data = nil }
    }
}
