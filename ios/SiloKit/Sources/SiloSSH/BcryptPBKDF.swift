// bcrypt_pbkdf(3) from OpenBSD, as used by OpenSSH to encrypt private keys.
//
// Ported from golang.org/x/crypto (v0.60.0): ssh/internal/bcrypt_pbkdf and the
// Blowfish key schedule / block function in blowfish/block.go and cipher.go.
// Copyright (c) 2009 The Go Authors. All rights reserved. BSD-3-Clause, see
// ios/THIRD_PARTY_NOTICES.md.
//
// Why a port: CommonCrypto has no bcrypt_pbkdf and its Blowfish can't run the
// "expensive" (Eks) key schedule bcrypt needs. The Go implementation is small,
// well reviewed and BSD-licensed; the π tables are generated mechanically from
// its const.go (BlowfishConstants.swift). Checked against OpenBSD's golden
// vectors and against files written by the real ssh-keygen.

import CryptoKit
import Foundation

public enum BcryptPBKDFError: Error, Equatable, Sendable {
    case badRounds, emptyPassword, badSalt, keyTooLong
}

public enum BcryptPBKDF {
    static let blockSize = 32
    static let magic = Array("OxychromaticBlowfishSwatDynamite".utf8)

    /// Derives `keyLength` bytes from password and salt (OpenSSH: 48 bytes = AES-256 key ‖ IV).
    public static func key(password: Data, salt: Data, rounds: Int, keyLength: Int) throws(BcryptPBKDFError) -> Data {
        guard rounds >= 1 else { throw .badRounds }
        guard !password.isEmpty else { throw .emptyPassword }
        guard !salt.isEmpty, salt.count <= 1 << 20 else { throw .badSalt }
        guard keyLength <= 1024 else { throw .keyTooLong }

        let numBlocks = (keyLength + blockSize - 1) / blockSize
        var key = [UInt8](repeating: 0, count: numBlocks * blockSize)
        let shapass = Data(SHA512.hash(data: password))
        defer { key.withUnsafeMutableBytes { _ = memset_s($0.baseAddress, $0.count, 0, $0.count) } }

        for block in 1 ... numBlocks {
            var h = SHA512()
            h.update(data: salt)
            h.update(data: Data([UInt8(block >> 24 & 0xff), UInt8(block >> 16 & 0xff), UInt8(block >> 8 & 0xff), UInt8(block & 0xff)]))
            var tmp = bcryptHash(sha2pass: shapass, sha2salt: Data(h.finalize()))
            var out = [UInt8](tmp)
            if rounds > 1 {
                for _ in 2 ... rounds {
                    tmp = bcryptHash(sha2pass: shapass, sha2salt: Data(SHA512.hash(data: tmp)))
                    for j in 0 ..< out.count { out[j] ^= tmp[tmp.startIndex + j] }
                }
            }
            for (i, v) in out.enumerated() { key[i * numBlocks + (block - 1)] = v }
        }
        return Data(key[0 ..< keyLength])
    }

    /// One bcrypt hash: Eks-Blowfish setup with sha2salt / sha2pass, then 64× encrypt of the magic.
    static func bcryptHash(sha2pass: Data, sha2salt: Data) -> Data {
        var bf = Blowfish()
        let pass = [UInt8](sha2pass), salt = [UInt8](sha2salt)
        bf.expandKeyWithSalt(key: pass, salt: salt)
        for _ in 0 ..< 64 {
            bf.expandKey(salt)
            bf.expandKey(pass)
        }
        var out = magic
        for i in stride(from: 0, to: 32, by: 8) {
            var l = UInt32(out[i]) << 24 | UInt32(out[i + 1]) << 16 | UInt32(out[i + 2]) << 8 | UInt32(out[i + 3])
            var r = UInt32(out[i + 4]) << 24 | UInt32(out[i + 5]) << 16 | UInt32(out[i + 6]) << 8 | UInt32(out[i + 7])
            for _ in 0 ..< 64 { (l, r) = bf.encrypt(l, r) }
            // Little-endian words: the reference swaps each 4-byte group after encrypting.
            let words = [l, r]
            for (w, v) in words.enumerated() {
                let o = i + 4 * w
                out[o] = UInt8(v & 0xff); out[o + 1] = UInt8(v >> 8 & 0xff); out[o + 2] = UInt8(v >> 16 & 0xff); out[o + 3] = UInt8(v >> 24)
            }
        }
        return Data(out)
    }
}

/// Blowfish state with the key schedules bcrypt needs.
struct Blowfish {
    var p: [UInt32] = BlowfishConstants.p
    /// s0 ‖ s1 ‖ s2 ‖ s3, 256 entries each.
    var s: [UInt32] = BlowfishConstants.s0 + BlowfishConstants.s1 + BlowfishConstants.s2 + BlowfishConstants.s3

    @inline(__always)
    static func f(_ s: UnsafeMutableBufferPointer<UInt32>, _ x: UInt32) -> UInt32 {
        ((s[Int(x >> 24)] &+ s[256 + Int(x >> 16 & 0xff)]) ^ s[512 + Int(x >> 8 & 0xff)]) &+ s[768 + Int(x & 0xff)]
    }

    @inline(__always)
    static func encrypt(_ l: UInt32, _ r: UInt32, _ p: UnsafeMutableBufferPointer<UInt32>, _ s: UnsafeMutableBufferPointer<UInt32>) -> (UInt32, UInt32) {
        var xl = l ^ p[0], xr = r
        var i = 1
        while i < 17 {
            xr ^= f(s, xl) ^ p[i]
            xl ^= f(s, xr) ^ p[i + 1]
            i += 2
        }
        xr ^= p[17]
        return (xr, xl)
    }

    mutating func encrypt(_ l: UInt32, _ r: UInt32) -> (UInt32, UInt32) {
        p.withUnsafeMutableBufferPointer { pp in s.withUnsafeMutableBufferPointer { ss in Self.encrypt(l, r, pp, ss) } }
    }

    /// Next big-endian word from `b`, wrapping around.
    @inline(__always)
    static func word(_ b: [UInt8], _ j: inout Int) -> UInt32 {
        var w: UInt32 = 0
        for _ in 0 ..< 4 {
            w = w << 8 | UInt32(b[j])
            j += 1
            if j >= b.count { j = 0 }
        }
        return w
    }

    /// Standard Blowfish key schedule on the current state (`ExpandKey`).
    mutating func expandKey(_ key: [UInt8]) {
        expand(key: key, salt: nil)
    }

    /// Key schedule folding in a salt (`expandKeyWithSalt`).
    mutating func expandKeyWithSalt(key: [UInt8], salt: [UInt8]) {
        expand(key: key, salt: salt)
    }

    private mutating func expand(key: [UInt8], salt: [UInt8]?) {
        p.withUnsafeMutableBufferPointer { pp in
            s.withUnsafeMutableBufferPointer { ss in
                var j = 0
                for i in 0 ..< 18 { pp[i] ^= Self.word(key, &j) }
                j = 0
                var l: UInt32 = 0, r: UInt32 = 0
                func next() {
                    if let salt {
                        l ^= Self.word(salt, &j)
                        r ^= Self.word(salt, &j)
                    }
                    (l, r) = Self.encrypt(l, r, pp, ss)
                }
                for i in stride(from: 0, to: 18, by: 2) { next(); pp[i] = l; pp[i + 1] = r }
                for i in stride(from: 0, to: 1024, by: 2) { next(); ss[i] = l; ss[i + 1] = r }
            }
        }
    }
}
