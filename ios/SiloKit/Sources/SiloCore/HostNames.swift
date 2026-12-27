import Foundation
import SiloSSH

/// The user's own name for a server, with the host keys it goes by (a server
/// usually has several, one per key type).
public struct NamedHost: Codable, Hashable, Sendable, Identifiable {
    public var id: String
    public var name: String
    /// `SHA256:…` fingerprints, in the order they were added.
    public var fingerprints: [String]
}

/// Names for host keys: the built-in table first, then the user's. A user's
/// name is never taken for a built-in one, and never decides what a request is.
public struct HostNames: Hashable, Sendable {
    public var named: [NamedHost]
    public init(_ named: [NamedHost] = []) { self.named = named }

    public func name(for fingerprint: String) -> String? {
        KnownHosts.name(forFingerprint: fingerprint) ?? named.first { $0.fingerprints.contains(fingerprint) }?.name
    }
}

public enum HostNameError: Error, Equatable, Sendable {
    /// The name belongs to a built-in server (github.com, …), or the key does.
    case reserved

    public var message: String {
        switch self {
        case .reserved: String(localized: "Silo already uses this name for a well-known server. Choose another one.")
        }
    }
}

extension AppGroupContainer {
    public static let hostNameLimit = 40

    var hostStore: JSONFileStore<[NamedHost]> { .init(url: root.appendingPathComponent("hosts.json")) }

    /// Sorted by name.
    public func hostNames() -> HostNames {
        HostNames((hostStore.load() ?? []).sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending })
    }

    /// One line, trimmed and cut to the limit; "" if nothing is left. Characters
    /// that could make one name look like another are dropped.
    static func cleanHostName(_ name: String) -> String {
        let line = String(name.components(separatedBy: .newlines).joined(separator: " ").unicodeScalars.filter {
            ![.control, .format, .lineSeparator, .paragraphSeparator, .privateUse, .unassigned].contains($0.properties.generalCategory)
        }.map(Character.init))
        return String(line.trimmingCharacters(in: .whitespaces).prefix(hostNameLimit)).trimmingCharacters(in: .whitespaces)
    }

    private static func same(_ a: String, _ b: String) -> Bool { a.compare(b, options: .caseInsensitive) == .orderedSame }

    private static func checkedName(_ name: String) throws(HostNameError) -> String {
        let clean = cleanHostName(name)
        if KnownHosts.fingerprints.values.contains(where: { same($0, clean) }) { throw .reserved }
        return clean
    }

    /// Names the server with this host key. A name already in use gets the key
    /// added; an empty name takes the key's name away.
    public func nameHost(fingerprint: String, _ name: String) throws {
        guard KnownHosts.name(forFingerprint: fingerprint) == nil else { throw HostNameError.reserved }
        let clean = try Self.checkedName(name)
        var all = hostStore.load() ?? []
        if let i = all.firstIndex(where: { Self.same($0.name, clean) }), all[i].fingerprints.contains(fingerprint) { return }
        for i in all.indices { all[i].fingerprints.removeAll { $0 == fingerprint } }
        if !clean.isEmpty {
            if let i = all.firstIndex(where: { Self.same($0.name, clean) }) {
                all[i].fingerprints.append(fingerprint)
            } else {
                all.append(NamedHost(id: UUID().uuidString, name: clean, fingerprints: [fingerprint]))
            }
        }
        try hostStore.save(all.filter { !$0.fingerprints.isEmpty })
    }

    /// An empty name changes nothing; the name of another server joins the two.
    public func renameHost(id: String, to name: String) throws {
        let clean = try Self.checkedName(name)
        var all = hostStore.load() ?? []
        guard !clean.isEmpty, let i = all.firstIndex(where: { $0.id == id }) else { return }
        all[i].name = clean
        if let other = all.firstIndex(where: { $0.id != id && Self.same($0.name, clean) }) {
            all[i].fingerprints += all[other].fingerprints
            all.remove(at: other)
        }
        try hostStore.save(all)
    }

    public func removeHost(id: String) throws {
        try hostStore.save((hostStore.load() ?? []).filter { $0.id != id })
    }

    /// Takes the name away from one key; a server without keys is forgotten.
    public func removeHostKey(fingerprint: String) throws {
        try nameHost(fingerprint: fingerprint, "")
    }
}
