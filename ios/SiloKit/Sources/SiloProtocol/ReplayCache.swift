import Foundation
import Synchronization

/// Replay cache for `(from, kind, id)` (PROTOCOL.md §3.3 step 4), 10 minute window.
///
/// With a `fileURL` (in the app-group container) the cache is shared between the
/// app and the Notification Service Extension: each insert takes an exclusive
/// `flock` on a sibling lock file, reloads, prunes, checks and writes back.
public final class ReplayCache: Sendable {
    public static let window: Int64 = 600

    private let fileURL: URL?
    private let memory = Mutex<[String: Int64]>([:])

    public init(fileURL: URL? = nil) { self.fileURL = fileURL }

    /// Returns false if the key was already seen within the window; otherwise records it.
    public func insert(from: String, kind: EnvelopeKind, id: String, now: Int64) -> Bool {
        let key = "\(from)\n\(kind.rawValue)\n\(id)"
        return memory.withLock { mem in
            guard let fileURL else { return Self.insert(key, now: now, into: &mem) }
            return Self.withFileLock(fileURL) {
                var seen = (try? JSONDecoder().decode([String: Int64].self, from: Data(contentsOf: fileURL))) ?? [:]
                let ok = Self.insert(key, now: now, into: &seen)
                if ok { try? JSONEncoder().encode(seen).write(to: fileURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication]) }
                return ok
            }
        }
    }

    private static func insert(_ key: String, now: Int64, into seen: inout [String: Int64]) -> Bool {
        seen = seen.filter { now - $0.value < window }
        if seen[key] != nil { return false }
        seen[key] = now
        return true
    }

    private static func withFileLock<T>(_ url: URL, _ body: () -> T) -> T {
        let lockPath = url.path + ".lock"
        let fd = open(lockPath, O_CREAT | O_RDWR, 0o600)
        guard fd >= 0 else { return body() }
        defer { close(fd) }
        flock(fd, LOCK_EX)
        defer { flock(fd, LOCK_UN) }
        return body()
    }
}
