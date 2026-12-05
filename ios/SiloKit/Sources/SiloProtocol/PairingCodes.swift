import CryptoKit
import Foundation

/// Human-comparable pairing codes (PROTOCOL.md §5), matching
/// proto/go/msg/pairing_ui.go.
public enum PairingCodes {
    /// Uppercase hex of SHA-256(sig_pub_x963)[0:8] in four dash groups, e.g. `6020-0D67-F930-6555`.
    public static func fingerprint(signingPublicKey x963: Data) -> String {
        let hex = SHA256.hash(data: x963).prefix(8).map { String(format: "%02X", $0) }.joined()
        return stride(from: 0, to: 16, by: 4).map { i in
            String(hex[hex.index(hex.startIndex, offsetBy: i) ..< hex.index(hex.startIndex, offsetBy: i + 4)])
        }.joined(separator: "-")
    }

    /// First 4 bytes of SHA-256("silo/v1/sas\n" + desktop + "\n" + phone + "\n" + b64u(secret)),
    /// big-endian uint32 mod 1,000,000, zero-padded to 6 digits.
    public static func sas(desktopID: String, phoneID: String, secret: Data) -> String {
        let input = "silo/v1/sas\n\(desktopID)\n\(phoneID)\n\(Base64URL.encode(secret))"
        let b = Array(SHA256.hash(data: Data(input.utf8)).prefix(4))
        let v = UInt32(b[0]) << 24 | UInt32(b[1]) << 16 | UInt32(b[2]) << 8 | UInt32(b[3])
        return String(format: "%06u", v % 1_000_000)
    }

    /// "823662" → "823 662".
    public static func formatSAS(_ sas: String) -> String {
        guard sas.count == 6 else { return sas }
        return String(sas.prefix(3)) + " " + String(sas.suffix(3))
    }
}
