import CryptoKit
import Foundation
import Testing
@testable import SiloProtocol

/// The pairing link `silo://p/<b64u(bytes)>` (PROTOCOL.md §5 step 1).
@Suite("Compact pairing link (pairing_compact.json)")
struct CompactPairingTests {
    static let exp: Int64 = 1_764_800_300
    let now: Int64 = 1_764_800_000

    func invite(from payload: [String: Any]) throws -> PairingInvite {
        try PairingInvite(id: payload["id"] as! String, name: payload["name"] as! String, os: payload["os"] as? String,
                          kem: B64(Base64URL.decode(payload["kem"] as! String)), sig: B64(Base64URL.decode(payload["sig"] as! String)),
                          endpoints: payload["endpoints"] as? [String] ?? [], relay: payload["relay"] as? String,
                          secret: B64(Base64URL.decode(payload["secret"] as! String)), exp: (payload["exp"] as! NSNumber).int64Value)
    }

    @Test func vectorsEncodeExactlyAndParseBack() throws {
        let cases = try Vectors.json("pairing_compact.json")["cases"] as! [[String: Any]]
        #expect(cases.count == 3)
        for c in cases {
            let name = c["name"] as! String
            let url = c["url"] as! String
            let expected = try invite(from: c["payload"] as! [String: Any])
            #expect(try expected.compactURL() == url, "\(name)")
            let parsed = try PairingInvite.parse(url, now: now)
            #expect(parsed.id == expected.id && parsed.id == DeviceID.from(signingPublicKey: parsed.sig.data), "\(name): id derived from sig")
            #expect(parsed.name == expected.name && parsed.os == expected.os, "\(name)")
            #expect(parsed.kem == expected.kem && parsed.sig == expected.sig, "\(name): x963 keys")
            #expect(parsed.endpoints == expected.endpoints && parsed.relay == expected.relay, "\(name)")
            #expect(parsed.secret.data.count == 16 && parsed.secret == expected.secret && parsed.exp == expected.exp, "\(name)")
            #expect(url.count < 200, "\(name): ~175 characters")
        }
    }

    // MARK: building links for the rejection tests

    let desktop = SoftwareTransportIdentity.generate()

    /// Raw link bytes for the test desktop; `mutate` edits them before encoding.
    func link(flags: UInt8 = 0x15, version: UInt8 = 2, exp: Int64 = exp, secret: Data = Data(repeating: 7, count: 16),
              sig: Data? = nil, kem: Data? = nil, name: Data = Data("mac".utf8), tail: [Data]? = nil,
              trailing: Data = Data()) throws -> String {
        let sigC = try sig ?? P256.Signing.PublicKey(x963Representation: desktop.signingPublicKey).compressedRepresentation
        let kemC = try kem ?? P256.KeyAgreement.PublicKey(x963Representation: desktop.kemPublicKey).compressedRepresentation
        var b = Data([version, flags])
        b += Data([UInt8(exp >> 24 & 0xff), UInt8(exp >> 16 & 0xff), UInt8(exp >> 8 & 0xff), UInt8(exp & 0xff)])
        b += secret + sigC + kemC + Data([UInt8(name.count)]) + name
        for t in tail ?? [Data("http://100.64.0.10:7465".utf8)] { b += Data([UInt8(t.count)]) + t }
        return "silo://p/" + Base64URL.encode(b + trailing)
    }

    @Test func validLinkFromParts() throws {
        // flags 0x15: default relay, endpoint follows, darwin.
        let inv = try PairingInvite.parse(link(), now: now)
        #expect(inv.id == desktop.deviceID && inv.name == "mac" && inv.os == "darwin")
        #expect(inv.relay == PairingInvite.defaultRelay && inv.endpoints == ["http://100.64.0.10:7465"])
        #expect(inv.kem.data == desktop.kemPublicKey && inv.sig.data == desktop.signingPublicKey)
        #expect(try inv.peer().id == desktop.deviceID)
    }

    @Test func rejections() throws {
        #expect(throws: PairingError.unsupportedVersion) { try PairingInvite.parse(link(version: 1), now: now) }
        #expect(throws: PairingError.badPayload, "unknown flag bit 3") { try PairingInvite.parse(link(flags: 0x15 | 0x08), now: now) }
        #expect(throws: PairingError.badPayload, "unknown flag bit 6") { try PairingInvite.parse(link(flags: 0x15 | 0x40), now: now) }
        #expect(throws: PairingError.badPayload, "relay kind 3") { try PairingInvite.parse(link(flags: 0x17), now: now) }
        #expect(throws: PairingError.badKey) { try PairingInvite.parse(link(sig: Data([0x02] + Data(repeating: 0xff, count: 32))), now: now) }
        #expect(throws: PairingError.badKey) { try PairingInvite.parse(link(kem: Data([0x05] + Data(repeating: 1, count: 32))), now: now) }
        #expect(throws: PairingError.badPayload, "empty custom relay") {
            try PairingInvite.parse(link(flags: 0x12, tail: [Data()]), now: now)
        }
        #expect(throws: PairingError.badPayload, "empty endpoint") { try PairingInvite.parse(link(tail: [Data()]), now: now) }
        #expect(throws: PairingError.badPayload, "trailing bytes") { try PairingInvite.parse(link(trailing: Data([0])), now: now) }
        #expect(throws: PairingError.badPayload, "name over 64 bytes") {
            try PairingInvite.parse(link(name: Data(repeating: 0x61, count: 65)), now: now)
        }
        #expect(throws: PairingError.badPayload, "invalid UTF-8 name") { try PairingInvite.parse(link(name: Data([0xff, 0xfe])), now: now) }
        #expect(throws: PairingError.badPayload, "truncated") { try PairingInvite.parse(String(link().dropLast(20)), now: now) }
        #expect(throws: PairingError.expired) { try PairingInvite.parse(link(), now: Self.exp + 1) }
        #expect(throws: PairingError.badEndpoint, "not a desktop endpoint") {
            try PairingInvite.parse(link(tail: [Data("ftp://100.64.0.10".utf8)]), now: now)
        }
        #expect(throws: PairingError.badEndpoint, "relay must be https") {
            try PairingInvite.parse(link(flags: 0x12, tail: [Data("http://relay.example".utf8)]), now: now)
        }
        #expect(throws: PairingError.badEndpoint, "no route at all") { try PairingInvite.parse(link(flags: 0x10, tail: []), now: now) }
        #expect(throws: PairingError.badPayload, "bad base64url") { try PairingInvite.parse("silo://p/!!!", now: now) }
        #expect(throws: PairingError.badURL) { try PairingInvite.parse("silo://p/", now: now) }
        #expect(throws: PairingError.badURL) { try PairingInvite.parse("https://p/abc", now: now) }
        #expect(throws: PairingError.badURL) { try PairingInvite.parse("silo://x/abc", now: now) }
    }

    /// The old JSON link (`silo://pair?p=<b64u(JSON)>`) is gone, with no fallback.
    @Test func oldJSONLinkIsRejected() throws {
        let json = #"{"v":1,"id":"x","name":"m","kem":"AA","sig":"AA","endpoints":[],"secret":"AA","exp":1}"#
        #expect(throws: PairingError.badURL) {
            try PairingInvite.parse("silo://" + "pair?p=" + Base64URL.encode(Data(json.utf8)), now: now)
        }
    }

    @Test func encodingRejectsWhatTheFormatCannotCarry() throws {
        var inv = try PairingInvite.parse(link(), now: now)
        inv.secret = B64(Data(count: 32))
        #expect(throws: PairingError.badSecret) { try inv.compactURL() }
        inv.secret = B64(Data(count: 16))
        inv.name = String(repeating: "x", count: 65)
        #expect(throws: PairingError.badPayload) { try inv.compactURL() }
    }

    @Test func deepLinkPath() throws {
        // onOpenURL: host "p", payload as the path component.
        let url = try #require(URL(string: try link()))
        #expect(url.scheme == "silo" && url.host == "p")
        let inv = try PairingInvite.parse(url: url, now: now)
        #expect(inv.id == desktop.deviceID)
    }

    @Test func pastePathToleratesWhitespace() throws {
        let inv = try PairingInvite.parse("  " + link() + "\n", now: now)
        #expect(inv.id == desktop.deviceID)
    }

    /// The SAS takes any secret length; pairing links now carry 16 bytes.
    @Test func sasWithSixteenByteSecret() throws {
        let secret = Data(repeating: 0x5A, count: 16)
        let input = "silo/v1/sas\nYCANZ_kwZVU408s7byxxdA\nmxhZcyqL2g5hSK2OyaCPjQ\n" + Base64URL.encode(secret)
        let b = Array(SHA256.hash(data: Data(input.utf8)).prefix(4))
        let expected = String(format: "%06u", (UInt32(b[0]) << 24 | UInt32(b[1]) << 16 | UInt32(b[2]) << 8 | UInt32(b[3])) % 1_000_000)
        #expect(PairingCodes.sas(desktopID: "YCANZ_kwZVU408s7byxxdA", phoneID: "mxhZcyqL2g5hSK2OyaCPjQ", secret: secret) == expected)
        // pairing.json's 32-byte secret still gives its vector.
        #expect(PairingCodes.sas(desktopID: "YCANZ_kwZVU408s7byxxdA", phoneID: "mxhZcyqL2g5hSK2OyaCPjQ",
                                 secret: Data(repeating: 0x5A, count: 32)) == "823662")
    }
}
