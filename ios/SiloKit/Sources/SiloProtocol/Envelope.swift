import CryptoKit
import Foundation

public enum EnvelopeKind: String, Codable, Sendable, CaseIterable {
    case signRequest = "sign_request"
    case signResponse = "sign_response"
    case pairConfirm = "pair_confirm"
    /// §5 step 6: desktop → phone, the user's decision on the computer.
    case pairAck = "pair_ack"
    /// §4.5: either side unpairs.
    case pairRevoke = "pair_revoke"
    case phoneUpdate = "phone_update"
    /// §4.6: desktop → phone, the desktop moved to another relay (or stopped using one).
    case relayUpdate = "relay_update"

    /// Accepted |now − ts| in seconds (PROTOCOL.md §3.3).
    public var maxSkew: Int64 { self == .pairConfirm ? 600 : 120 }
}

public enum EnvelopeError: Error, Equatable, Sendable {
    case malformed
    case wrongRecipient
    case unknownSender
    case badSignature
    case expired
    case replay
    case decrypt
}

/// The outer, plaintext-visible container (PROTOCOL.md §3).
public struct Envelope: Codable, Hashable, Sendable {
    public var v: Int
    public var kind: EnvelopeKind
    public var from: String
    public var to: String
    public var id: String
    public var ts: Int64
    public var enc: Data
    public var ct: Data
    public var sig: Data

    enum CodingKeys: String, CodingKey { case v, kind, from, to, id, ts, enc, ct, sig }

    public init(v: Int = 1, kind: EnvelopeKind, from: String, to: String, id: String, ts: Int64, enc: Data, ct: Data, sig: Data) {
        (self.v, self.kind, self.from, self.to, self.id, self.ts, self.enc, self.ct, self.sig) = (v, kind, from, to, id, ts, enc, ct, sig)
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        v = try c.decode(Int.self, forKey: .v)
        kind = try c.decode(EnvelopeKind.self, forKey: .kind)
        from = try c.decode(String.self, forKey: .from)
        to = try c.decode(String.self, forKey: .to)
        id = try c.decode(String.self, forKey: .id)
        ts = try c.decode(Int64.self, forKey: .ts)
        enc = try c.decode(B64.self, forKey: .enc).data
        ct = try c.decode(B64.self, forKey: .ct).data
        sig = try c.decode(B64.self, forKey: .sig).data
    }

    public func encode(to encoder: any Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(v, forKey: .v)
        try c.encode(kind, forKey: .kind)
        try c.encode(from, forKey: .from)
        try c.encode(to, forKey: .to)
        try c.encode(id, forKey: .id)
        try c.encode(ts, forKey: .ts)
        try c.encode(B64(enc), forKey: .enc)
        try c.encode(B64(ct), forKey: .ct)
        try c.encode(B64(sig), forKey: .sig)
    }

    /// Decodes wire JSON; any shape problem (incl. unknown `kind`) is `.malformed`.
    public static func decode(_ json: Data) throws(EnvelopeError) -> Envelope {
        do { return try JSONDecoder().decode(Envelope.self, from: json) } catch { throw .malformed }
    }

    /// §3.1 header / AAD.
    public var header: String {
        "silo/v1\n\(kind.rawValue)\n\(from)\n\(to)\n\(id)\n\(ts)"
    }

    /// §3.2 step 3.
    public var signatureInput: String {
        "silo/v1/sig\n\(header)\n\(Base64URL.encode(enc))\n\(Base64URL.encode(ct))"
    }
}

public enum EnvelopeCrypto {
    public static let info = "silo/v1 envelope"
    public static let suite = HPKE.Ciphersuite.P256_SHA256_AES_GCM_256

    /// §3.2: HPKE base mode to the recipient's KEM key, AAD = header, then sign.
    public static func seal(_ plaintext: Data, kind: EnvelopeKind, id: String, from sender: any TransportIdentity,
                            to recipient: Peer, now: Int64) throws -> Envelope {
        var env = Envelope(kind: kind, from: sender.deviceID, to: recipient.id, id: id, ts: now, enc: Data(), ct: Data(), sig: Data())
        let pk = try P256.KeyAgreement.PublicKey(x963Representation: recipient.kem)
        var hpke = try HPKE.Sender(recipientKey: pk, ciphersuite: suite, info: Data(info.utf8))
        env.ct = Data(try hpke.seal(plaintext, authenticating: Data(env.header.utf8)))
        env.enc = Data(hpke.encapsulatedKey)
        env.sig = try sender.signRaw(Data(env.signatureInput.utf8))
        return env
    }

    /// §3.3 receive pipeline. `peer` is the caller's record for `env.from`.
    /// Order: shape/addressing → signature (before decrypting) → clock → replay → HPKE open.
    public static func open(_ env: Envelope, as me: any TransportIdentity, from peer: Peer, now: Int64,
                            replay: ReplayCache?) throws(EnvelopeError) -> Data {
        guard env.v == 1, !env.id.isEmpty, !env.from.isEmpty else { throw .malformed }
        guard env.to == me.deviceID else { throw .wrongRecipient }
        guard env.from == peer.id, peer.verify(env.sig, for: Data(env.signatureInput.utf8)) else { throw .badSignature }
        guard abs(now - env.ts) <= env.kind.maxSkew else { throw .expired }
        if let replay, !replay.insert(from: env.from, kind: env.kind, id: env.id, now: now) { throw .replay }
        do {
            return try me.hpkeOpen(encapsulatedKey: env.enc, ciphertext: env.ct, aad: Data(env.header.utf8), info: Data(info.utf8))
        } catch {
            throw .decrypt
        }
    }
}
