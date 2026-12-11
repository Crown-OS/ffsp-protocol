// What the handshake leaves behind (ffsp-protocol src/link/*.rs, src/crypto/kdf.rs, lane_key.rs).
// All derivations are BLAKE3 derive_key with these exact context strings.

public enum Direction: UInt8, Sendable {
    /// The side that wrote Noise message 1. fileshare-linux is always the initiator.
    case initiator = 1
    case responder = 2
    public var peer: Direction { self == .initiator ? .responder : .initiator }
}

public enum KeySchedule {
    public static let sessionSecretContext = "crownos.ffsp.v1 session secret"
    public static let linkSecretContext = "crownos.ffsp.v1 link secret"
    public static let laneKeyContext = "crownos.ffsp.v1 lane key"
    public static let deviceIdContext = "crownos.ffsp.v1.device-id"

    public struct Outcome: Sendable {
        public var sessionSecret: [UInt8]
        /// Only on a first pairing (XX); feeds the BLE/mDNS ephemeral id.
        public var linkSecret: [UInt8]?
        public var handshakeHash: [UInt8]
        public var remoteStatic: [UInt8]
        public var direction: Direction
    }

    /// session = derive_key(ctx, k1 || k2 || h); link = derive_key(ctx, k1 || k2)
    public static func outcome(of hs: NoiseXX, pairing: Bool = true) throws -> Outcome {
        guard hs.isFinished, let rs = hs.remoteStatic else { throw FFSPError.handshake("handshake not finished") }
        let (k1, k2) = hs.split()
        return Outcome(
            sessionSecret: BLAKE3.deriveKey(context: sessionSecretContext, material: k1 + k2 + hs.h),
            linkSecret: pairing ? BLAKE3.deriveKey(context: linkSecretContext, material: k1 + k2) : nil,
            handshakeHash: hs.h, remoteStatic: rs, direction: hs.isInitiator ? .initiator : .responder)
    }

    /// Per lane, per direction: derive_key(ctx, session || direction byte || lane u16 LE).
    /// A side seals with its own direction and opens with the peer's.
    public static func laneKey(session: [UInt8], direction: Direction, lane: UInt16) -> [UInt8] {
        BLAKE3.deriveKey(context: laneKeyContext, material: session + [direction.rawValue] + lane.leBytes)
    }

    public static func deviceId(publicKey: [UInt8]) -> [UInt8] {
        BLAKE3.deriveKey(context: deviceIdContext, material: publicKey)
    }

    /// Six digits both screens show: u32 LE of BLAKE3 keyed(zero key, handshake hash)[0..4] mod 10^6.
    public static func verificationCode(handshakeHash: [UInt8]) -> UInt32 {
        let d = BLAKE3.keyedHash(key: [UInt8](repeating: 0, count: 32), handshakeHash)
        return (UInt32(d[0]) | UInt32(d[1]) << 8 | UInt32(d[2]) << 16 | UInt32(d[3]) << 24) % 1_000_000
    }
}
