// Little-endian byte helpers. Every integer on the FFSP wire is little-endian.

import Foundation

public enum FFSPError: Error, Equatable, Sendable {
    case truncated
    case trailingBytes(Int)
    case unknownFrameKind(UInt8)
    case unknownOpcode(UInt8)
    case unknownMedium(UInt8)
    case unknownReason(UInt8)
    case bodyTooLong(Int)
    case invalidLane
    case invalidUTF8
    case sequenceDesync(expected: UInt16, got: UInt16)
    case authenticationFailed
    case counterExhausted
    case handshake(String)
    case badChunkMap(String)
    case chunkVerificationFailed(UInt32)
    case laneClosed
    case notConnected
}

struct ByteWriter {
    private(set) var bytes: [UInt8] = []

    init(capacity: Int = 0) { bytes.reserveCapacity(capacity) }

    mutating func u8(_ v: UInt8) { bytes.append(v) }
    mutating func u16(_ v: UInt16) { appendLE(v) }
    mutating func u32(_ v: UInt32) { appendLE(v) }
    mutating func u64(_ v: UInt64) { appendLE(v) }
    mutating func raw<C: Collection>(_ v: C) where C.Element == UInt8 { bytes.append(contentsOf: v) }

    /// u16 LE byte length, then UTF-8 (FFSP's only string encoding).
    mutating func string(_ s: String) {
        let utf8 = Array(s.utf8)
        precondition(utf8.count <= Int(UInt16.max), "FFSP strings are at most 65535 bytes")
        u16(UInt16(utf8.count))
        raw(utf8)
    }

    private mutating func appendLE<T: FixedWidthInteger>(_ v: T) {
        withUnsafeBytes(of: v.littleEndian) { bytes.append(contentsOf: $0) }
    }
}

struct ByteReader {
    let bytes: [UInt8]
    private(set) var offset = 0

    init<C: Collection>(_ bytes: C) where C.Element == UInt8 { self.bytes = Array(bytes) }

    var remaining: Int { bytes.count - offset }
    var isAtEnd: Bool { offset == bytes.count }

    mutating func take(_ n: Int) throws -> [UInt8] {
        guard n >= 0, remaining >= n else { throw FFSPError.truncated }
        defer { offset += n }
        return Array(bytes[offset ..< offset + n])
    }

    mutating func u8() throws -> UInt8 { try take(1)[0] }
    mutating func u16() throws -> UInt16 { try le(UInt16.self) }
    mutating func u32() throws -> UInt32 { try le(UInt32.self) }
    mutating func u64() throws -> UInt64 { try le(UInt64.self) }

    mutating func string() throws -> String {
        let n = Int(try u16())
        guard let s = String(bytes: try take(n), encoding: .utf8) else { throw FFSPError.invalidUTF8 }
        return s
    }

    mutating func rest() throws -> [UInt8] { try take(remaining) }

    func finish() throws { if !isAtEnd { throw FFSPError.trailingBytes(remaining) } }

    private mutating func le<T: FixedWidthInteger>(_: T.Type) throws -> T {
        let b = try take(MemoryLayout<T>.size)
        var v: T = 0
        for (i, byte) in b.enumerated() { v |= T(byte) << (8 * i) }
        return v
    }
}

extension FixedWidthInteger {
    var leBytes: [UInt8] { withUnsafeBytes(of: littleEndian, Array.init) }
}

extension Array where Element == UInt8 {
    public var hex: String {
        let digits = Array("0123456789abcdef")
        return String(flatMap { [digits[Int($0 >> 4)], digits[Int($0 & 0xF)]] })
    }

    public init?(hex: String) {
        var out: [UInt8] = []
        var it = hex.makeIterator()
        while let a = it.next() {
            guard let b = it.next(), let v = UInt8(String([a, b]), radix: 16) else { return nil }
            out.append(v)
        }
        self = out
    }
}
