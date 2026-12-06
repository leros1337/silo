import CryptoKit
import Foundation

public enum PairingError: Error, Equatable, Sendable {
    case badURL
    case badPayload
    case unsupportedVersion
    case badKey
    case badSecret
    case expired
    case badEndpoint
}

/// A desktop's pairing link, `silo://p/<b64u(bytes)>` (PROTOCOL.md §5 step 1),
/// matching proto/go/msg/compact.go:
///
///     1    version 0x02
///     1    flags: bits 0-1 relay (0 none, 1 default, 2 custom URL follows),
///          bit 2 endpoint follows, bits 4-5 OS (0 unknown, 1 darwin, 2 windows, 3 linux)
///     4    exp, uint32 big-endian unix seconds
///     16   secret
///     33   sig public key, compressed P-256 (the desktop id is deviceID(sig x963))
///     33   kem public key, compressed P-256
///     1+n  name (UTF-8, ≤ 64 bytes)
///     1+n  custom relay URL (if relay = 2)
///     1+n  one endpoint URL (if bit 2)
///
/// Keys are kept in their X9.63 (uncompressed) form, as everywhere else.
public struct PairingInvite: Hashable, Sendable {
    public static let version: UInt8 = 0x02
    public static let prefix = "silo://p/"
    public static let defaultRelay = "https://silo-relay.neechan.pro"
    public static let secretLength = 16
    static let maxName = 64
    static let maxURL = 200
    static let osCodes: [(String, UInt8)] = [("darwin", 1), ("windows", 2), ("linux", 3)]

    public var id: String
    public var name: String
    public var os: String?
    public var kem: B64
    public var sig: B64
    public var endpoints: [String]
    public var relay: String?
    public var secret: B64
    public var exp: Int64

    public init(id: String, name: String, os: String?, kem: B64, sig: B64, endpoints: [String],
                relay: String?, secret: B64, exp: Int64) {
        self.id = id; self.name = name; self.os = os; self.kem = kem; self.sig = sig
        self.endpoints = endpoints; self.relay = relay; self.secret = secret; self.exp = exp
    }

    public var endpointURLs: [URL] { endpoints.compactMap(URL.init(string:)) }
    public var relayURL: URL? { relay.flatMap(URL.init(string:)) }

    public func peer() throws(PairingError) -> Peer {
        do { return try Peer(kem: kem.data, sig: sig.data) } catch { throw .badKey }
    }

    // MARK: encoding

    /// The pairing link. Carries at most one endpoint (the first) and needs a 16-byte secret.
    public func compactURL() throws(PairingError) -> String {
        guard secret.data.count == Self.secretLength else { throw .badSecret }
        guard exp > 0, exp <= Int64(UInt32.max) else { throw .badPayload }
        let nameBytes = Data(name.utf8)
        guard nameBytes.count <= Self.maxName else { throw .badPayload }
        let sigC: Data, kemC: Data
        do {
            sigC = try P256.Signing.PublicKey(x963Representation: sig.data).compressedRepresentation
            kemC = try P256.KeyAgreement.PublicKey(x963Representation: kem.data).compressedRepresentation
        } catch {
            throw .badKey
        }
        var flags: UInt8
        switch relay {
        case nil, "": flags = 0
        case Self.defaultRelay: flags = 1
        default: flags = 2
        }
        if !endpoints.isEmpty { flags |= 1 << 2 }
        flags |= (Self.osCodes.first { $0.0 == os }?.1 ?? 0) << 4

        var b = Data([Self.version, flags])
        let e = UInt32(exp)
        b += Data([UInt8(e >> 24), UInt8(e >> 16 & 0xff), UInt8(e >> 8 & 0xff), UInt8(e & 0xff)])
        b += secret.data + sigC + kemC
        b += Data([UInt8(nameBytes.count)]) + nameBytes
        func add(_ s: String) throws(PairingError) {
            let d = Data(s.utf8)
            guard d.count <= Self.maxURL else { throw .badEndpoint }
            b += Data([UInt8(d.count)]) + d
        }
        if flags & 3 == 2, let relay { try add(relay) }
        if let first = endpoints.first { try add(first) }
        return Self.prefix + Base64URL.encode(b)
    }

    // MARK: parsing

    /// Paste / QR scan: the link as text (surrounding whitespace is ignored).
    public static func parse(_ string: String, now: Int64) throws(PairingError) -> PairingInvite {
        let trimmed = string.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: trimmed) else { throw .badURL }
        return try parse(url: url, now: now)
    }

    /// Deep link (`onOpenURL`): scheme `silo`, host `p`, payload as the path component.
    public static func parse(url: URL, now: Int64) throws(PairingError) -> PairingInvite {
        guard url.scheme?.lowercased() == "silo", url.host == "p", url.query == nil else { throw .badURL }
        let payload = String(url.path.drop(while: { $0 == "/" }))
        guard !payload.isEmpty, !payload.contains("/") else { throw .badURL }
        return try parse(payload: payload, now: now)
    }

    static func parse(payload: String, now: Int64) throws(PairingError) -> PairingInvite {
        let b: [UInt8]
        do { b = Array(try Base64URL.decode(payload)) } catch { throw .badPayload }
        guard b.count >= 2 + 4 + secretLength + 33 + 33 + 1 else { throw .badPayload }
        guard b[0] == version else { throw .unsupportedVersion }
        let flags = b[1]
        let relayKind = flags & 3
        guard relayKind <= 2, flags & ~UInt8(3 | 1 << 2 | 3 << 4) == 0 else { throw .badPayload }
        let exp = Int64(UInt32(b[2]) << 24 | UInt32(b[3]) << 16 | UInt32(b[4]) << 8 | UInt32(b[5]))
        let secret = Data(b[6 ..< 22])
        let sig: Data, kem: Data
        do {
            sig = try P256.Signing.PublicKey(compressedRepresentation: Data(b[22 ..< 55])).x963Representation
            kem = try P256.KeyAgreement.PublicKey(compressedRepresentation: Data(b[55 ..< 88])).x963Representation
        } catch {
            throw .badKey
        }
        var rest = b[88...]
        func next() throws(PairingError) -> String {
            guard let n = rest.first, rest.count >= 1 + Int(n) else { throw .badPayload }
            let bytes = Data(rest.dropFirst().prefix(Int(n)))
            rest = rest.dropFirst(1 + Int(n))
            guard let s = String(data: bytes, encoding: .utf8) else { throw .badPayload }
            return s
        }
        let name = try next()
        guard Data(name.utf8).count <= maxName else { throw .badPayload }
        var relay: String?
        switch relayKind {
        case 1: relay = defaultRelay
        case 2:
            let r = try next()
            guard !r.isEmpty else { throw .badPayload }
            relay = r
        default: break
        }
        var endpoints: [String] = []
        if flags & (1 << 2) != 0 {
            let e = try next()
            guard !e.isEmpty else { throw .badPayload }
            endpoints = [e]
        }
        guard rest.isEmpty else { throw .badPayload }
        let os = osCodes.first { $0.1 == (flags >> 4) & 3 }?.0

        let invite = PairingInvite(id: DeviceID.from(signingPublicKey: sig), name: name, os: os, kem: B64(kem), sig: B64(sig),
                                   endpoints: endpoints, relay: relay, secret: B64(secret), exp: exp)
        // Same checks as before the format change: keys, expiry, usable routes.
        _ = try invite.peer()
        guard now <= exp else { throw .expired }
        guard endpoints.allSatisfy({ isDesktopEndpoint($0) }) else { throw .badEndpoint }
        if let relay {
            guard let u = URL(string: relay), u.scheme == "https", u.host?.isEmpty == false else { throw .badEndpoint }
        }
        guard !endpoints.isEmpty || relay != nil else { throw .badEndpoint }
        return invite
    }

    public static func isDesktopEndpoint(_ s: String) -> Bool {
        guard let u = URL(string: s), let scheme = u.scheme?.lowercased(), scheme == "http" || scheme == "https",
              let host = u.host, !host.isEmpty else { return false }
        return true
    }
}
