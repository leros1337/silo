// Forked from Secretive (https://github.com/maxgoedjen/secretive),
// Sources/Packages/Sources/SSHProtocolKit/OpenSSHReader.swift.
// Copyright (c) 2020 Max Goedjen. MIT License, see ios/THIRD_PARTY_NOTICES.md.
//
// Silo changes: value type with an index instead of mutating `Data`, no
// `unsafeLoad` (bytes are assembled manually), 64-bit length arithmetic so a
// hostile uint32 length cannot overflow, explicit `isAtEnd` for strict
// "no trailing bytes" parsing, and a single error type.

import Foundation

public enum SSHWireError: Error, Equatable, Sendable {
    case truncated
    case trailingBytes
    case wrongAlgorithm
    case invalidKey
    case invalidSignature
    case unsupportedAlgorithm
}

/// Reads SSH wire data (RFC 4251 §5).
public struct SSHReader: Sendable {
    private let bytes: [UInt8]
    private var index = 0

    public init(_ data: Data) { bytes = Array(data) }

    public var isAtEnd: Bool { index == bytes.count }
    public var remaining: Int { bytes.count - index }

    public mutating func readByte() throws(SSHWireError) -> UInt8 {
        guard remaining >= 1 else { throw .truncated }
        defer { index += 1 }
        return bytes[index]
    }

    public mutating func readUInt32() throws(SSHWireError) -> UInt32 {
        guard remaining >= 4 else { throw .truncated }
        let v = UInt32(bytes[index]) << 24 | UInt32(bytes[index + 1]) << 16
            | UInt32(bytes[index + 2]) << 8 | UInt32(bytes[index + 3])
        index += 4
        return v
    }

    /// Reads an SSH `string` (uint32 length ‖ bytes).
    public mutating func readString() throws(SSHWireError) -> Data {
        let start = index
        let n = try readUInt32()
        guard UInt64(remaining) >= UInt64(n) else { index = start; throw .truncated }
        let out = Data(bytes[index ..< index + Int(n)])
        index += Int(n)
        return out
    }

    public mutating func readStringUTF8() throws(SSHWireError) -> String {
        String(decoding: try readString(), as: UTF8.self)
    }

    public func ensureAtEnd() throws(SSHWireError) {
        guard isAtEnd else { throw .trailingBytes }
    }
}
