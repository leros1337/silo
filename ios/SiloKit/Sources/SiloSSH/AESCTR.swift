import CommonCrypto
import Foundation

public enum AESCTRError: Error, Equatable, Sendable {
    case badKeyOrIV
    case cryptor(Int32)
}

/// AES-256-CTR (big-endian counter), the cipher OpenSSH uses for encrypted
/// private keys (`aes256-ctr`). Encryption and decryption are the same operation.
public enum AESCTR {
    public static func crypt(_ data: Data, key: Data, iv: Data) throws(AESCTRError) -> Data {
        guard key.count == kCCKeySizeAES256, iv.count == kCCBlockSizeAES128 else { throw .badKeyOrIV }
        var ref: CCCryptorRef?
        var status = key.withUnsafeBytes { k in
            iv.withUnsafeBytes { v in
                CCCryptorCreateWithMode(CCOperation(kCCEncrypt), CCMode(kCCModeCTR), CCAlgorithm(kCCAlgorithmAES),
                                        CCPadding(ccNoPadding), v.baseAddress, k.baseAddress, key.count,
                                        nil, 0, 0, CCModeOptions(kCCModeOptionCTR_BE), &ref)
            }
        }
        guard status == kCCSuccess, let ref else { throw .cryptor(status) }
        defer { CCCryptorRelease(ref) }
        var out = Data(count: data.count)
        var moved = 0
        status = data.withUnsafeBytes { input in
            out.withUnsafeMutableBytes { output in
                CCCryptorUpdate(ref, input.baseAddress, data.count, output.baseAddress, data.count, &moved)
            }
        }
        guard status == kCCSuccess, moved == data.count else { throw .cryptor(status) }
        return out
    }
}
