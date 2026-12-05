import CryptoKit
import Foundation
import Testing
@testable import SiloProtocol

@Suite("Envelope seal/open")
struct EnvelopeTests {
    let desktop = SoftwareTransportIdentity.generate()
    let phone = SoftwareTransportIdentity.generate()
    let now: Int64 = 1_764_800_000

    func fresh(_ kind: EnvelopeKind = .signRequest, id: String = "req-1") throws -> Envelope {
        try EnvelopeCrypto.seal(Data("{\"x\":1}".utf8), kind: kind, id: id, from: desktop, to: phone.peer, now: now)
    }

    @Test func roundTrip() throws {
        let env = try fresh()
        #expect(env.v == 1 && env.from == desktop.deviceID && env.to == phone.deviceID)
        #expect(env.enc.count == 65 && env.sig.count == 64)
        #expect(env.header == "silo/v1\nsign_request\n\(desktop.deviceID)\n\(phone.deviceID)\nreq-1\n\(now)")
        let pt = try EnvelopeCrypto.open(env, as: phone, from: desktop.peer, now: now, replay: ReplayCache())
        #expect(pt == Data("{\"x\":1}".utf8))
    }

    @Test(arguments: ["ct", "enc", "sig", "id", "kind", "ts", "from"])
    func rejectsTampering(field: String) throws {
        var env = try fresh()
        func flip(_ d: Data) -> Data { var c = d; c[c.count - 1] ^= 1; return c }
        switch field {
        case "ct": env.ct = flip(env.ct)
        case "enc": env.enc = flip(env.enc)
        case "sig": env.sig = flip(env.sig)
        case "id": env.id = "req-2"
        case "kind": env.kind = .signResponse
        case "ts": env.ts += 1
        case "from": env.from = phone.deviceID
        default: Issue.record("unknown field")
        }
        #expect(throws: EnvelopeError.self) {
            try EnvelopeCrypto.open(env, as: phone, from: desktop.peer, now: now, replay: ReplayCache())
        }
    }

    @Test func signatureCheckedBeforeDecrypt() throws {
        // A ciphertext flip must surface as a signature error (verify before decrypt).
        var env = try fresh()
        env.ct[0] ^= 1
        #expect(throws: EnvelopeError.badSignature) {
            try EnvelopeCrypto.open(env, as: phone, from: desktop.peer, now: now, replay: nil)
        }
    }

    @Test func wrongRecipientAndSender() throws {
        let other = SoftwareTransportIdentity.generate()
        let env = try fresh()
        #expect(throws: EnvelopeError.wrongRecipient) {
            try EnvelopeCrypto.open(env, as: other, from: desktop.peer, now: now, replay: nil)
        }
        #expect(throws: EnvelopeError.badSignature) {
            try EnvelopeCrypto.open(env, as: phone, from: other.peer, now: now, replay: nil)
        }
    }

    @Test func versionMustBeOne() throws {
        var env = try fresh()
        env.v = 2
        #expect(throws: EnvelopeError.malformed) {
            try EnvelopeCrypto.open(env, as: phone, from: desktop.peer, now: now, replay: nil)
        }
    }

    @Test func unknownKindIsMalformedJSON() throws {
        var obj = try JSONSerialization.jsonObject(with: JSONEncoder.silo.encode(fresh())) as! [String: Any]
        obj["kind"] = "launch_missiles"
        let data = try JSONSerialization.data(withJSONObject: obj)
        #expect(throws: (any Error).self) { try JSONDecoder().decode(Envelope.self, from: data) }
        #expect(throws: EnvelopeError.malformed) { try Envelope.decode(data) }
        #expect(throws: EnvelopeError.malformed) { try Envelope.decode(Data("{}".utf8)) }
    }

    @Test func clockWindow() throws {
        let env = try fresh()
        for (delta, ok) in [(-121, false), (-120, true), (0, true), (120, true), (121, false)] as [(Int64, Bool)] {
            let r = Result { try EnvelopeCrypto.open(env, as: phone, from: desktop.peer, now: now + delta, replay: nil) }
            if ok { #expect(throws: Never.self) { try r.get() } } else {
                #expect(throws: EnvelopeError.expired) { try r.get() }
            }
        }
        let pair = try EnvelopeCrypto.seal(Data("x".utf8), kind: .pairConfirm, id: "p", from: phone, to: desktop.peer, now: now)
        #expect(throws: Never.self) { try EnvelopeCrypto.open(pair, as: desktop, from: phone.peer, now: now + 600, replay: nil) }
        #expect(throws: EnvelopeError.expired) { try EnvelopeCrypto.open(pair, as: desktop, from: phone.peer, now: now + 601, replay: nil) }
    }

    @Test func replayRejected() throws {
        let cache = ReplayCache()
        let env = try fresh()
        _ = try EnvelopeCrypto.open(env, as: phone, from: desktop.peer, now: now, replay: cache)
        #expect(throws: EnvelopeError.replay) {
            try EnvelopeCrypto.open(env, as: phone, from: desktop.peer, now: now + 1, replay: cache)
        }
        // Same id but different kind is a different key.
        let other = try fresh(.signResponse)
        _ = try EnvelopeCrypto.open(other, as: phone, from: desktop.peer, now: now, replay: cache)
    }

    @Test func replayCacheExpiresAfterTenMinutes() {
        let cache = ReplayCache()
        #expect(cache.insert(from: "a", kind: .signRequest, id: "1", now: 1000))
        #expect(!cache.insert(from: "a", kind: .signRequest, id: "1", now: 1000 + 599))
        #expect(cache.insert(from: "a", kind: .signRequest, id: "1", now: 1000 + 601 + 599))
    }

    @Test func replayCacheIsSharedThroughFile() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("replay-\(UUID()).json")
        defer { try? FileManager.default.removeItem(at: url) }
        let a = ReplayCache(fileURL: url), b = ReplayCache(fileURL: url)
        #expect(a.insert(from: "d", kind: .signRequest, id: "x", now: 10))
        #expect(!b.insert(from: "d", kind: .signRequest, id: "x", now: 11), "second process sees the first insert")
    }

    @Test func base64url() throws {
        #expect(Base64URL.encode(Data([0xfb, 0xff])) == "-_8")
        #expect(try Base64URL.decode("-_8") == Data([0xfb, 0xff]))
        #expect(try Base64URL.decode("") == Data())
        for bad in ["-_8=", "+/8", "a b", "A"] {
            #expect(throws: Base64URL.DecodingError.self, "\(bad)") { try Base64URL.decode(bad) }
        }
    }

    @Test func deviceIDIs22Chars() {
        #expect(phone.deviceID.count == 22)
        #expect(phone.deviceID == DeviceID.from(signingPublicKey: phone.signingPublicKey))
    }
}
