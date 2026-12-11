// Control lane messages (frame kind 2) and the other typed bodies: ffsp-protocol src/control/*.rs.
// Body = opcode byte, then fields. Opcodes 0x80 and up belong to the platform and are passed through.
// Trailing bytes after a message are an error on both sides.

public enum EndReason: UInt8, Sendable {
    case userRejected = 1, notEnoughSpace = 2, unsupported = 3, busy = 4, userCancelled = 5, failed = 6
}

public struct ManifestEntry: Equatable, Sendable {
    public var name: String
    public var length: UInt64
    /// BLAKE3 root of the whole file (equals the plain BLAKE3 hash of its bytes).
    public var root: [UInt8]
    public init(name: String, length: UInt64, root: [UInt8]) { self.name = name; self.length = length; self.root = root }
}

/// Resume state inside TransferAccept: root, total length, then one bit per chunk in u64 LE words
/// (word count = ceil(chunks / 64), exact, or the peer rejects it).
public struct ResumeState: Equatable, Sendable {
    public var root: [UInt8]
    public var totalLength: UInt64
    public var present: Set<UInt32>

    public init(root: [UInt8], totalLength: UInt64, present: Set<UInt32>) {
        self.root = root; self.totalLength = totalLength; self.present = present
    }

    var chunkCount: Int { ChunkLayout(totalLength: totalLength).count }

    func encode(into w: inout ByteWriter) {
        w.raw(root); w.u64(totalLength)
        var words = [UInt64](repeating: 0, count: (chunkCount + 63) / 64)
        for i in present where Int(i) < chunkCount { words[Int(i) / 64] |= 1 << (UInt64(i) % 64) }
        words.forEach { w.u64($0) }
    }

    static func decode(_ bytes: [UInt8]) throws -> ResumeState {
        var r = ByteReader(bytes)
        let root = try r.take(32), total = try r.u64()
        let count = ChunkLayout(totalLength: total).count
        guard r.remaining == (count + 63) / 64 * 8 else { throw FFSPError.badChunkMap("resume bitmap length") }
        var present = Set<UInt32>()
        for wi in 0 ..< (count + 63) / 64 {
            let word = try r.u64()
            for bit in 0 ..< 64 where word & (1 << UInt64(bit)) != 0 && wi * 64 + bit < count {
                present.insert(UInt32(wi * 64 + bit))
            }
        }
        return ResumeState(root: root, totalLength: total, present: present)
    }
}

public enum ControlMessage: Equatable, Sendable {
    case transferOffer(transfer: UInt32, entries: [ManifestEntry])        // 0x01
    case transferAccept(transfer: UInt32, resume: ResumeState?)           // 0x02
    case transferDecline(transfer: UInt32, reason: EndReason)             // 0x03
    case transferCancel(transfer: UInt32, reason: EndReason)              // 0x04
    case chunkMap(transfer: UInt32, first: UInt32, cvs: [[UInt8]])        // 0x05, at most 256 CVs a page
    case laneInvite(lane: UInt16, medium: Medium, endpoint: String)       // 0x06
    case benchmarkMark(label: String)                                     // 0x07
    case transferReady(transfer: UInt32)                                  // 0x08
    case platform(opcode: UInt8, body: [UInt8])                           // 0x80...0xFF

    public static let platformOpcodeBase: UInt8 = 0x80

    public func encode() -> [UInt8] {
        var w = ByteWriter()
        switch self {
        case let .transferOffer(t, entries):
            w.u8(1); w.u32(t); w.u32(UInt32(entries.count))
            for e in entries { w.string(e.name); w.u64(e.length); w.raw(e.root) }
        case let .transferAccept(t, resume):
            w.u8(2); w.u32(t)
            if let resume { w.u8(1); resume.encode(into: &w) } else { w.u8(0) }
        case let .transferDecline(t, reason): w.u8(3); w.u32(t); w.u8(reason.rawValue)
        case let .transferCancel(t, reason): w.u8(4); w.u32(t); w.u8(reason.rawValue)
        case let .chunkMap(t, first, cvs):
            w.u8(5); w.u32(t); w.u32(first); w.u32(UInt32(cvs.count)); cvs.forEach { w.raw($0) }
        case let .laneInvite(lane, medium, endpoint):
            w.u8(6); w.u16(lane); w.u8(medium.rawValue); w.string(endpoint)
        case let .benchmarkMark(label): w.u8(7); w.string(label)
        case let .transferReady(t): w.u8(8); w.u32(t)
        case let .platform(op, body): w.u8(op); w.raw(body)
        }
        return w.bytes
    }

    public static func decode(_ body: [UInt8]) throws -> ControlMessage {
        var r = ByteReader(body)
        let op = try r.u8()
        if op >= platformOpcodeBase { return .platform(opcode: op, body: try r.rest()) }
        let m: ControlMessage
        switch op {
        case 1:
            let t = try r.u32(), n = try r.u32()
            // Same cap as ffsp-protocol's MAX_MANIFEST_ENTRIES; checked before anything is read.
            guard n <= FFSP.maxManifestEntries else { throw FFSPError.bodyTooLong(Int(n)) }
            var entries: [ManifestEntry] = []
            for _ in 0 ..< n { entries.append(ManifestEntry(name: try r.string(), length: try r.u64(), root: try r.take(32))) }
            m = .transferOffer(transfer: t, entries: entries)
        case 2:
            let t = try r.u32()
            let resume: ResumeState? = try r.u8() == 0 ? nil : try ResumeState.decode(try r.rest())
            m = .transferAccept(transfer: t, resume: resume)
        case 3, 4:
            let t = try r.u32(), raw = try r.u8()
            guard let reason = EndReason(rawValue: raw) else { throw FFSPError.unknownReason(raw) }
            m = op == 3 ? .transferDecline(transfer: t, reason: reason) : .transferCancel(transfer: t, reason: reason)
        case 5:
            let t = try r.u32(), first = try r.u32(), n = try r.u32()
            guard n <= FFSP.chunkMapPageLength else { throw FFSPError.badChunkMap("page too long") }
            m = .chunkMap(transfer: t, first: first, cvs: try (0 ..< n).map { _ in try r.take(32) })
        case 6:
            let lane = try r.u16(), raw = try r.u8()
            guard let medium = Medium(rawValue: raw) else { throw FFSPError.unknownMedium(raw) }
            guard lane != 0 else { throw FFSPError.invalidLane }
            m = .laneInvite(lane: lane, medium: medium, endpoint: try r.string())
        case 7: m = .benchmarkMark(label: try r.string())
        case 8: m = .transferReady(transfer: try r.u32())
        default: throw FFSPError.unknownOpcode(op)
        }
        try r.finish()
        return m
    }
}

/// Frame kind 3 body: chunk index u32 LE, then the chunk's bytes (1 MiB, the last one shorter).
public struct ChunkFrame: Sendable {
    public var index: UInt32
    public var payload: [UInt8]
    public func encode() -> [UInt8] { index.leBytes + payload }
    public static func decode(_ b: [UInt8]) throws -> ChunkFrame {
        guard b.count >= 4 else { throw FFSPError.truncated }
        return ChunkFrame(index: UInt32(b[0]) | UInt32(b[1]) << 8 | UInt32(b[2]) << 16 | UInt32(b[3]) << 24,
                          payload: Array(b[4...]))
    }
}

/// Frame kind 4 body. The receiver acks every chunk on the lane that carried it.
public struct ChunkAck: Equatable, Sendable {
    public struct Delivery: Equatable, Sendable {
        public var index: UInt32
        /// Lane the chunk arrived on: the sender's scheduler credits that lane.
        public var lane: UInt16
        /// Microseconds since the receiver started the transfer, saturating.
        public var arrivedAtMicros: UInt32
        public init(index: UInt32, lane: UInt16, arrivedAtMicros: UInt32) {
            self.index = index; self.lane = lane; self.arrivedAtMicros = arrivedAtMicros
        }
    }
    public var transfer: UInt32
    public var deliveries: [Delivery]
    public init(transfer: UInt32, deliveries: [Delivery]) { self.transfer = transfer; self.deliveries = deliveries }

    public func encode() -> [UInt8] {
        var w = ByteWriter(); w.u32(transfer); w.u16(UInt16(deliveries.count))
        for d in deliveries { w.u32(d.index); w.u16(d.lane); w.u32(d.arrivedAtMicros) }
        return w.bytes
    }

    public static func decode(_ b: [UInt8]) throws -> ChunkAck {
        var r = ByteReader(b)
        let t = try r.u32(), n = try r.u16()
        let ds = try (0 ..< n).map { _ in Delivery(index: try r.u32(), lane: try r.u16(), arrivedAtMicros: try r.u32()) }
        try r.finish()
        return ChunkAck(transfer: t, deliveries: ds)
    }
}

/// Frame kind 6 body (9 bytes). Each side pings every lane once a second; the peer echoes the nonce.
public struct KeepAlive: Equatable, Sendable {
    public var nonce: UInt64
    public var isEcho: Bool
    public init(nonce: UInt64, isEcho: Bool) { self.nonce = nonce; self.isEcho = isEcho }
    public func encode() -> [UInt8] { nonce.leBytes + [isEcho ? 1 : 0] }
    public static func decode(_ b: [UInt8]) throws -> KeepAlive {
        var r = ByteReader(b)
        let k = KeepAlive(nonce: try r.u64(), isEcho: try r.u8() != 0)
        try r.finish(); return k
    }
}

/// Frame kind 5 body (20 bytes). Defined by the protocol; the Rust engine parses but never sends it.
public struct LaneReport: Equatable, Sendable {
    public var kbps: UInt32, rttMicros: UInt32, bytes: UInt64, chunks: UInt32
    public init(kbps: UInt32, rttMicros: UInt32, bytes: UInt64, chunks: UInt32) {
        self.kbps = kbps; self.rttMicros = rttMicros; self.bytes = bytes; self.chunks = chunks
    }
    public func encode() -> [UInt8] { kbps.leBytes + rttMicros.leBytes + bytes.leBytes + chunks.leBytes }
    public static func decode(_ b: [UInt8]) throws -> LaneReport {
        var r = ByteReader(b)
        let l = LaneReport(kbps: try r.u32(), rttMicros: try r.u32(), bytes: try r.u64(), chunks: try r.u32())
        try r.finish(); return l
    }
}
