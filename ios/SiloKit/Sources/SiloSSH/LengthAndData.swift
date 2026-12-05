// Forked from Secretive (https://github.com/maxgoedjen/secretive),
// Sources/Packages/Sources/SSHProtocolKit/LengthAndData.swift.
// Copyright (c) 2020 Max Goedjen. MIT License, see ios/THIRD_PARTY_NOTICES.md.
//
// Silo changes: public instead of package access; no `unsafe` byte copy
// (built from UInt32 big-endian bytes directly).

import Foundation

extension Data {
    /// SSH `string`: uint32 big-endian length followed by the bytes (RFC 4251 §5).
    public var lengthAndData: Data {
        let n = UInt32(count)
        var out = Data([UInt8(n >> 24 & 0xff), UInt8(n >> 16 & 0xff), UInt8(n >> 8 & 0xff), UInt8(n & 0xff)])
        out.append(self)
        return out
    }
}

extension String {
    /// SSH `string` of the UTF-8 bytes.
    public var lengthAndData: Data { Data(utf8).lengthAndData }
}
