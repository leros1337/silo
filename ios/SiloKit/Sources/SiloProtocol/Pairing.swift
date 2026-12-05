import Foundation

public enum PairingError: Error, Equatable, Sendable {
    case badURL
    case badPayload
    case unsupportedVersion
    case idMismatch
    case badKey
    case badSecret
    case expired
    case badEndpoint
}

/// Contents of the desktop's pairing QR code: `silo://pair?p=<b64u(JSON)>` (PROTOCOL.md §5).
public struct PairingInvite: Codable, Hashable, Sendable {
    public var v: Int
    public var id: String
    public var name: String
    public var os: String?
    public var kem: B64
    public var sig: B64
    public var endpoints: [String]
    public var relay: String?
    public var secret: B64
    public var exp: Int64

    public init(v: Int = 1, id: String, name: String, os: String?, kem: B64, sig: B64, endpoints: [String],
                relay: String?, secret: B64, exp: Int64) {
        self.v = v; self.id = id; self.name = name; self.os = os; self.kem = kem; self.sig = sig
        self.endpoints = endpoints; self.relay = relay; self.secret = secret; self.exp = exp
    }

    public var endpointURLs: [URL] { endpoints.compactMap(URL.init(string:)) }
    public var relayURL: URL? { relay.flatMap(URL.init(string:)) }

    public func peer() throws(PairingError) -> Peer {
        do { return try Peer(kem: kem.data, sig: sig.data) } catch { throw .badKey }
    }

    /// Parses and validates an invite (§5 step 2): `id == deviceID(sig)`, valid
    /// keys, 32-byte secret, unexpired, and usable endpoints (http/https desktop
    /// endpoints, https relay, at least one route).
    public static func parse(_ string: String, now: Int64) throws(PairingError) -> PairingInvite {
        let trimmed = string.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let comps = URLComponents(string: trimmed), comps.scheme?.lowercased() == "silo", comps.host == "pair",
              let p = comps.queryItems?.first(where: { $0.name == "p" })?.value, !p.isEmpty
        else { throw .badURL }
        var invite: PairingInvite
        do {
            invite = try JSONDecoder().decode(PairingInvite.self, from: Base64URL.decode(p))
        } catch {
            throw .badPayload
        }
        // silo-agent serialises a missing relay as "" (no omitempty).
        if invite.relay?.isEmpty == true { invite.relay = nil }
        guard invite.v == 1 else { throw .unsupportedVersion }
        let peer = try invite.peer()
        guard peer.id == invite.id else { throw .idMismatch }
        guard invite.secret.data.count == 32 else { throw .badSecret }
        guard now <= invite.exp else { throw .expired }
        guard invite.endpoints.allSatisfy({ isDesktopEndpoint($0) }) else { throw .badEndpoint }
        if let relay = invite.relay {
            guard let u = URL(string: relay), u.scheme == "https", u.host?.isEmpty == false else { throw .badEndpoint }
        }
        guard !invite.endpoints.isEmpty || invite.relay != nil else { throw .badEndpoint }
        return invite
    }

    public static func isDesktopEndpoint(_ s: String) -> Bool {
        guard let u = URL(string: s), let scheme = u.scheme?.lowercased(), scheme == "http" || scheme == "https",
              let host = u.host, !host.isEmpty else { return false }
        return true
    }
}
