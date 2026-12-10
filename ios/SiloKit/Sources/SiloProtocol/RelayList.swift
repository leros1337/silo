import Foundation

/// Relay URL rules (§5, §6.8), mirrored from proto/go/msg `NormalizeRelayURL`,
/// `ValidRelayURL` and `RelayUpdate.List`.
public enum RelayURL {
    /// A desktop uses at most a primary and two backups (§6.8).
    public static let maxRelays = 3

    /// The form relay URLs are compared in (§6.8): lower-case scheme and host, the
    /// port as a number with the default port dropped, no trailing slash (the path
    /// keeps its case). Unparseable input comes back trimmed (whitespace, trailing
    /// slashes). A non-ASCII host is only lower-cased, never punycoded (such URLs
    /// are invalid anyway, see `isValid`).
    public static func normalize(_ raw: String) -> String {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if let authority = authority(of: s), !authority.allSatisfy(\.isASCII) {
            // URLComponents would punycode the host; keep the text and lower-case scheme and authority.
            let schemeEnd = s.range(of: "://")!.lowerBound
            return trimTrailingSlashes(s[..<schemeEnd].lowercased() + "://" + authority.lowercased() + s[authority.endIndex...])
        }
        guard var c = URLComponents(string: s), let host = c.percentEncodedHost, !host.isEmpty else {
            return trimTrailingSlashes(s)
        }
        let scheme = c.scheme?.lowercased()
        c.scheme = scheme
        c.percentEncodedHost = host.lowercased()
        // Re-set as a number, so `:0443` reads `:443`.
        c.port = (scheme == "https" && c.port == 443) || (scheme == "http" && c.port == 80) ? nil : c.port
        c.percentEncodedPath = trimTrailingSlashes(c.percentEncodedPath)
        return c.string ?? trimTrailingSlashes(s)
    }

    /// A relay URL a phone accepts: `https` with an ASCII host (§5, §4.6, §6.8;
    /// internationalised names in their `xn--` form). The original text is
    /// checked: `URL(string:)` would punycode a non-ASCII host silently.
    public static func isValid(_ s: String) -> Bool {
        guard let authority = authority(of: s), authority.allSatisfy(\.isASCII) else { return false }
        guard let u = URL(string: s), u.scheme?.lowercased() == "https", let host = u.host, !host.isEmpty else { return false }
        return true
    }

    /// The text between `scheme://` and the path, query or fragment.
    private static func authority(of s: String) -> Substring? {
        guard let r = s.range(of: "://") else { return nil }
        let rest = s[r.upperBound...]
        return rest[..<(rest.firstIndex { $0 == "/" || $0 == "?" || $0 == "#" } ?? rest.endIndex)]
    }

    private static func trimTrailingSlashes(_ s: String) -> String {
        var s = Substring(s)
        while s.hasSuffix("/") { s.removeLast() }
        return String(s)
    }
}

extension RelayUpdate {
    /// Why a `relay_update`'s relays are rejected (`400`).
    public enum ListError: Error, Equatable, Sendable {
        case invalidURL(String)
        case relaysWithoutRelay
        case count(Int)
        case firstIsNotRelay
        case duplicate(String)
    }

    /// The relays this update names, primary first (§6.8): `relays` absent means
    /// `[relay]`, or none when `relay` is absent too. Otherwise `relays[0]` must
    /// equal `relay` after normalising, with 1…3 entries, each `https` with a
    /// host, and no duplicates after normalising.
    public func list() throws(ListError) -> [String] {
        guard let relays else {
            guard let relay else { return [] }
            guard RelayURL.isValid(relay) else { throw .invalidURL(relay) }
            return [relay]
        }
        guard let relay else { throw .relaysWithoutRelay }
        guard (1 ... RelayURL.maxRelays).contains(relays.count) else { throw .count(relays.count) }
        guard RelayURL.normalize(relays[0]) == RelayURL.normalize(relay) else { throw .firstIsNotRelay }
        var seen: Set<String> = []
        for r in relays {
            guard RelayURL.isValid(r) else { throw .invalidURL(r) }
            guard seen.insert(RelayURL.normalize(r)).inserted else { throw .duplicate(r) }
        }
        return relays
    }
}
