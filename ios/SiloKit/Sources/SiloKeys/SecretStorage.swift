import Foundation
import Security
import Synchronization

/// One stored item: an opaque value plus non-secret JSON metadata.
public struct StoredItem: Hashable, Sendable {
    public var account: String
    public var value: Data
    public var metadata: Data?
}

public enum ItemAccessibility: Sendable {
    /// Readable while unlocked (SSH keys).
    case whenUnlockedThisDeviceOnly
    /// Readable after first unlock, e.g. by the NSE on a locked phone (transport identity).
    case afterFirstUnlockThisDeviceOnly

    var secAttr: CFString {
        switch self {
        case .whenUnlockedThisDeviceOnly: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        case .afterFirstUnlockThisDeviceOnly: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        }
    }
}

/// Persistence for key handles. The keychain in the app; memory in tests
/// (`swift test` has no data-protection keychain entitlement).
public protocol SecretStorage: Sendable {
    func put(_ item: StoredItem, accessibility: ItemAccessibility) throws
    func get(account: String) throws -> StoredItem?
    func all() throws -> [StoredItem]
    func delete(account: String) throws
}

public final class InMemorySecretStorage: SecretStorage {
    private let items = Mutex<[String: StoredItem]>([:])
    public init() {}
    public func put(_ item: StoredItem, accessibility: ItemAccessibility) throws { items.withLock { $0[item.account] = item } }
    public func get(account: String) throws -> StoredItem? { items.withLock { $0[account] } }
    public func all() throws -> [StoredItem] { items.withLock { Array($0.values) } }
    public func delete(account: String) throws { _ = items.withLock { $0.removeValue(forKey: account) } }
}

public struct KeychainError: Error, Equatable, Sendable {
    public let status: OSStatus
}

/// Generic-password keychain items under one service, optionally in a shared
/// access group (keychain-access-groups entitlement) so the NSE can read them.
///
/// Keychain query patterns follow Secretive's SecureEnclaveStore (MIT, see
/// THIRD_PARTY_NOTICES.md).
public struct KeychainStorage: SecretStorage {
    /// `timed` SSH keys, in the shared group. Its own service: a lookup without a
    /// group, as for the app's private keys, searches every group.
    public static let timedKeysService = "silo.ssh-keys.timed"

    public let service: String
    public let accessGroup: String?

    public init(service: String, accessGroup: String?) {
        self.service = service
        // An unsigned simulator build has no team prefix, so "$(AppIdentifierPrefix)…"
        // expands to a bare group that is not in the (absent) entitlements.
        self.accessGroup = accessGroup.flatMap { $0.isEmpty || $0.hasPrefix(".") ? nil : $0 }
    }

    private func base(_ group: String?) -> [CFString: Any] {
        var q: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecUseDataProtectionKeychain: true,
        ]
        if let group { q[kSecAttrAccessGroup] = group }
        return q
    }

    /// Runs with the access group; on a missing entitlement (unsigned simulator
    /// build) retries in the app's default group.
    private func withGroupFallback(_ body: (String?) -> OSStatus) -> OSStatus {
        let status = body(accessGroup)
        #if targetEnvironment(simulator)
        if status == errSecMissingEntitlement, accessGroup != nil { return body(nil) }
        #endif
        return status
    }

    public func put(_ item: StoredItem, accessibility: ItemAccessibility) throws {
        try? delete(account: item.account)
        let status = withGroupFallback { group in
            var q = base(group)
            q[kSecAttrAccount] = item.account
            q[kSecValueData] = item.value
            q[kSecAttrAccessible] = accessibility.secAttr
            if let m = item.metadata { q[kSecAttrGeneric] = m }
            return SecItemAdd(q as CFDictionary, nil)
        }
        guard status == errSecSuccess else { throw KeychainError(status: status) }
    }

    public func get(account: String) throws -> StoredItem? {
        try query(account: account).first
    }

    public func all() throws -> [StoredItem] { try query(account: nil) }

    private func query(account: String?) throws -> [StoredItem] {
        var result: CFTypeRef?
        let status = withGroupFallback { group in
            var q = base(group)
            if let account { q[kSecAttrAccount] = account }
            q[kSecReturnData] = true
            q[kSecReturnAttributes] = true
            q[kSecMatchLimit] = account == nil ? kSecMatchLimitAll : kSecMatchLimitOne
            return SecItemCopyMatching(q as CFDictionary, &result)
        }
        if status == errSecItemNotFound { return [] }
        guard status == errSecSuccess else { throw KeychainError(status: status) }
        let rows: [[CFString: Any]] = (result as? [[CFString: Any]]) ?? [(result as? [CFString: Any])].compactMap { $0 }
        return rows.compactMap { row in
            guard let acct = row[kSecAttrAccount] as? String, let value = row[kSecValueData] as? Data else { return nil }
            return StoredItem(account: acct, value: value, metadata: row[kSecAttrGeneric] as? Data)
        }
    }

    public func delete(account: String) throws {
        let status = withGroupFallback { group in
            var q = base(group)
            q[kSecAttrAccount] = account
            return SecItemDelete(q as CFDictionary)
        }
        guard status == errSecSuccess || status == errSecItemNotFound else { throw KeychainError(status: status) }
    }
}
