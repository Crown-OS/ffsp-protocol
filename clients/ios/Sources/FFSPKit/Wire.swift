// Frame layer: ffsp-protocol src/wire/*.rs and src/device, src/medium/kind.rs.
//
//  offset  size  field
//  0       3     body length, u24 LE (excludes the 16-byte AEAD tag), max 0xFF_FFFF
//  3       1     frame kind
//  4       2     lane id, u16 LE (0 only during the handshake)
//  6       2     sequence, u16 LE (low 16 bits of the lane's AEAD counter)
//  8       n     body (ciphertext once the lane is keyed)
//  8+n     16    AEAD tag (all zero, and not counted, on handshake frames)
//
// The 8 header bytes are also the AEAD associated data.

public enum FFSP {
    public static let protocolVersion: UInt8 = 1
    public static let headerLength = 8
    public static let tagLength = 16
    public static let maxBodyLength = 0xFF_FFFF
    /// Transfer chunk size: 1 MiB, i.e. 1024 BLAKE3 chunks, so every chunk is a whole BLAKE3 subtree.
    public static let chunkLength = 1 << 20
    public static let chunkMapPageLength = 256
    /// The most entries an Offer may list (ffsp-protocol MAX_MANIFEST_ENTRIES).
    public static let maxManifestEntries: UInt32 = 1024
    public static let defaultPort: UInt16 = 7423
    /// The TCP connection that carried the handshake becomes this lane.
    public static let firstLane: UInt16 = 1
}

public enum FrameKind: UInt8, Sendable {
    case handshake = 1, control = 2, chunk = 3, chunkAck = 4, laneReport = 5, keepAlive = 6
}

public struct FrameHeader: Equatable, Sendable {
    public var bodyLength: Int
    public var kind: FrameKind
    public var lane: UInt16
    public var sequence: UInt16

    public init(bodyLength: Int, kind: FrameKind, lane: UInt16, sequence: UInt16) {
        self.bodyLength = bodyLength; self.kind = kind; self.lane = lane; self.sequence = sequence
    }

    public var bytes: [UInt8] {
        precondition(bodyLength <= FFSP.maxBodyLength)
        let n = UInt32(bodyLength)
        return [UInt8(n & 0xFF), UInt8((n >> 8) & 0xFF), UInt8((n >> 16) & 0xFF), kind.rawValue]
            + lane.leBytes + sequence.leBytes
    }

    public init(parsing b: [UInt8]) throws {
        guard b.count >= FFSP.headerLength else { throw FFSPError.truncated }
        bodyLength = Int(b[0]) | Int(b[1]) << 8 | Int(b[2]) << 16
        guard let k = FrameKind(rawValue: b[3]) else { throw FFSPError.unknownFrameKind(b[3]) }
        kind = k
        lane = UInt16(b[4]) | UInt16(b[5]) << 8
        sequence = UInt16(b[6]) | UInt16(b[7]) << 8
    }

    /// Bytes still to read after the header: body plus tag (handshake frames carry 16 zero bytes).
    public var trailingLength: Int { bodyLength + FFSP.tagLength }
}

public enum Medium: UInt8, Sendable, CaseIterable {
    case loopback = 1, wifiInfra = 2, wifiDirect = 3, usbAccessory = 4, bluetoothLe = 5, bluetoothClassic = 6

    /// Starting estimates from ffsp-protocol src/medium/lane_profile.rs (kbit/s, µs).
    public var hint: (kbps: UInt32, rttMicros: UInt32) {
        switch self {
        case .loopback, .wifiInfra, .wifiDirect: return (400_000, 4_000)
        case .usbAccessory: return (280_000, 500)
        case .bluetoothLe: return (400, 60_000)
        case .bluetoothClassic: return (1_600, 30_000)
        }
    }
}

public struct Capabilities: OptionSet, Sendable, Hashable {
    public let rawValue: UInt16
    public init(rawValue: UInt16) { self.rawValue = rawValue }
    public static let wifiInfra = Capabilities(rawValue: 1 << 0)
    public static let wifiDirect = Capabilities(rawValue: 1 << 1)
    public static let bluetoothLe = Capabilities(rawValue: 1 << 2)
    public static let bluetoothClassic = Capabilities(rawValue: 1 << 3)
    public static let usbAccessory = Capabilities(rawValue: 1 << 4)
    public static let aesHardware = Capabilities(rawValue: 1 << 5)
}

public enum DeviceClass: UInt8, Sendable {
    case laptop = 1, desktop = 2, phone = 3, tablet = 4
}
