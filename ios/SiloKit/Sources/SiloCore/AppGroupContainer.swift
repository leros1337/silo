import CryptoKit
import Foundation
import SiloProtocol

/// Files shared between the app and the Notification Service Extension, in the
/// app-group container. Everything here is public data or short-lived request
/// data; secrets live in the keychain. Files use
/// `completeUntilFirstUserAuthentication` so the NSE can work on a locked phone.
public struct AppGroupContainer: Sendable {
    public let root: URL

    public init(root: URL) { self.root = root }

    /// The app-group container, or the app's Application Support directory when
    /// the group is unavailable (unsigned simulator builds).
    public static func shared(groupID: String?) -> AppGroupContainer {
        let fm = FileManager.default
        let base = groupID.flatMap { fm.containerURL(forSecurityApplicationGroupIdentifier: $0) }
            ?? fm.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        let root = base.appendingPathComponent("Silo", isDirectory: true)
        try? fm.createDirectory(at: root, withIntermediateDirectories: true)
        return AppGroupContainer(root: root)
    }

    public var desktops: JSONFileStore<[DesktopRecord]> { .init(url: root.appendingPathComponent("desktops.json")) }
    public var keyIndex: JSONFileStore<[KeyIndexEntry]> { .init(url: root.appendingPathComponent("keys.json")) }
    public var pending: PendingRequestStore { .init(directory: root.appendingPathComponent("requests", isDirectory: true)) }
    public var replayCache: ReplayCache { ReplayCache(fileURL: root.appendingPathComponent("replay.json")) }
}

public struct JSONFileStore<Value: Codable & Sendable>: Sendable {
    public let url: URL

    public func load() -> Value? {
        guard let d = try? Data(contentsOf: url) else { return nil }
        return try? JSONDecoder().decode(Value.self, from: d)
    }

    public func save(_ value: Value) throws {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try JSONEncoder().encode(value).write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }
}

extension JSONFileStore where Value == [DesktopRecord] {
    public func load() -> [DesktopRecord] { (load() as [DesktopRecord]?) ?? [] }
}

extension JSONFileStore where Value == [KeyIndexEntry] {
    public func load() -> [KeyIndexEntry] { (load() as [KeyIndexEntry]?) ?? [] }
}

/// One file per pending request. File names are SHA-256 of the (desktop-chosen)
/// request id, so ids can never escape the directory.
public struct PendingRequestStore: Sendable {
    public let directory: URL

    func url(for id: String) -> URL {
        let name = SHA256.hash(data: Data(id.utf8)).map { String(format: "%02x", $0) }.joined()
        return directory.appendingPathComponent(name + ".json")
    }

    public func save(_ r: PendingRequest) throws {
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        try JSONEncoder().encode(r).write(to: url(for: r.id), options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }

    public func get(id: String) throws -> PendingRequest? {
        guard let d = try? Data(contentsOf: url(for: id)) else { return nil }
        return try JSONDecoder().decode(PendingRequest.self, from: d)
    }

    public func delete(id: String) { try? FileManager.default.removeItem(at: url(for: id)) }

    /// Unexpired requests, oldest first; expired or unreadable files are removed.
    public func all(now: Int64) throws -> [PendingRequest] {
        let fm = FileManager.default
        guard let files = try? fm.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil) else { return [] }
        var out: [PendingRequest] = []
        for f in files where f.pathExtension == "json" {
            guard let d = try? Data(contentsOf: f), let r = try? JSONDecoder().decode(PendingRequest.self, from: d),
                  !r.isExpired(now: now)
            else { try? fm.removeItem(at: f); continue }
            out.append(r)
        }
        return out.sorted { ($0.receivedAt, $0.id) < ($1.receivedAt, $1.id) }
    }
}

/// §6.3 notices the NSE could not fetch in its time budget; the app fetches
/// them when it becomes active. Kept for the relay stash lifetime (+ margin).
public struct StoredNotice: Codable, Hashable, Sendable {
    public var notice: FetchNotice
    public var receivedAt: Int64
}

extension AppGroupContainer {
    static let noticeLifetime: Int64 = 150

    var noticeStore: JSONFileStore<[StoredNotice]> { .init(url: root.appendingPathComponent("notices.json")) }

    public func savePendingNotice(_ notice: FetchNotice, now: Int64) throws {
        var all = (noticeStore.load() ?? []).filter { now - $0.receivedAt < Self.noticeLifetime && $0.notice.id != notice.id }
        all.append(StoredNotice(notice: notice, receivedAt: now))
        try noticeStore.save(Array(all.suffix(32)))
    }

    public func pendingNotices(now: Int64) -> [FetchNotice] {
        (noticeStore.load() ?? []).filter { now - $0.receivedAt < Self.noticeLifetime }.map(\.notice)
    }

    public func removePendingNotice(id: String) {
        let all = (noticeStore.load() ?? []).filter { $0.notice.id != id }
        try? noticeStore.save(all)
    }
}
