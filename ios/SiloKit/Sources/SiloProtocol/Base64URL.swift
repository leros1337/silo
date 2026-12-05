import CryptoKit
import Foundation

/// base64url without padding (RFC 4648 §5), "b64u" in PROTOCOL.md.
public enum Base64URL {
    public struct DecodingError: Error, Equatable {}

    public static func encode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    /// Strict about the alphabet (no padding, no `+`/`/`, no whitespace), like Go's RawURLEncoding.
    public static func decode(_ string: String) throws(DecodingError) -> Data {
        let allowed = Set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
        guard string.allSatisfy(allowed.contains), string.count % 4 != 1 else { throw DecodingError() }
        var s = string.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        s += String(repeating: "=", count: (4 - s.count % 4) % 4)
        guard let d = Data(base64Encoded: s) else { throw DecodingError() }
        return d
    }
}

/// Binary value that is a b64u string in JSON.
public struct B64: Codable, Hashable, Sendable {
    public var data: Data
    public init(_ data: Data) { self.data = data }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.singleValueContainer()
        let s = try c.decode(String.self)
        do { data = try Base64URL.decode(s) } catch {
            throw Swift.DecodingError.dataCorruptedError(in: c, debugDescription: "invalid base64url")
        }
    }

    public func encode(to encoder: any Encoder) throws {
        var c = encoder.singleValueContainer()
        try c.encode(Base64URL.encode(data))
    }
}

/// Device ID = b64u(SHA-256(sig_pub_x963)[0:16]) (PROTOCOL.md §2).
public enum DeviceID {
    public static func from(signingPublicKey x963: Data) -> String {
        Base64URL.encode(Data(SHA256.hash(data: x963).prefix(16)))
    }

    public static func random() -> String { Base64URL.encode(randomBytes(16)) }

    static func randomBytes(_ n: Int) -> Data {
        var g = SystemRandomNumberGenerator()
        return Data((0 ..< n).map { _ in UInt8.random(in: .min ... .max, using: &g) })
    }
}

extension JSONEncoder {
    /// Encoder for wire JSON. Field order is irrelevant to the Go side; slashes are not escaped.
    public static var silo: JSONEncoder {
        let e = JSONEncoder()
        e.outputFormatting = [.withoutEscapingSlashes, .sortedKeys]
        return e
    }
}
