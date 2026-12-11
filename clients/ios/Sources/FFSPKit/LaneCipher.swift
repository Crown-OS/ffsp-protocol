// Lane AEAD (ffsp-protocol src/crypto/aead.rs, nonce.rs, cipher_suite.rs).
//
// nonce (12 bytes) = LE64 counter || 00 00 00 00      <- note: the reverse of Noise's layout
// One counter per lane per direction, starting at 0 when the lane is keyed, never reused.
// Header sequence = counter & 0xFFFF (only a desync check). AAD = the 8 header bytes.
// Sealed frame = header || ciphertext || 16-byte tag. A tag failure closes the lane.
//
// Cipher suite 1 = ChaCha20-Poly1305, 2 = AES-256-GCM. There is no suite negotiation on the wire:
// each side picks AES-256-GCM when it believes both ends accelerate AES, and in practice that means
// its own AES_HARDWARE bit. A Linux box with AES-NI therefore seals with AES-256-GCM, and the
// iPhone (which has AES hardware) must too. See SPEC.md, "Known protocol gaps".

import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

public enum CipherSuite: UInt8, Sendable {
    case chaCha20Poly1305 = 1
    case aes256Gcm = 2
}

public struct LaneCipher: Sendable {
    public let suite: CipherSuite
    public let lane: UInt16
    private let keyBytes: [UInt8]
    private var key: SymmetricKey { SymmetricKey(data: keyBytes) }
    public private(set) var counter: UInt64 = 0

    public init(suite: CipherSuite, key: [UInt8], lane: UInt16) {
        precondition(key.count == 32)
        self.suite = suite; keyBytes = key; self.lane = lane
    }

    var nonceBytes: [UInt8] { counter.leBytes + [0, 0, 0, 0] }

    public mutating func seal(kind: FrameKind, body: [UInt8]) throws -> [UInt8] {
        guard counter < UInt64.max else { throw FFSPError.counterExhausted }
        guard body.count <= FFSP.maxBodyLength else { throw FFSPError.bodyTooLong(body.count) }
        let header = FrameHeader(bodyLength: body.count, kind: kind, lane: lane, sequence: UInt16(truncatingIfNeeded: counter)).bytes
        let sealed: [UInt8]
        switch suite {
        case .aes256Gcm:
            let box = try AES.GCM.seal(body, using: key, nonce: try AES.GCM.Nonce(data: nonceBytes), authenticating: header)
            sealed = Array(box.ciphertext) + Array(box.tag)
        case .chaCha20Poly1305:
            let box = try ChaChaPoly.seal(body, using: key, nonce: try ChaChaPoly.Nonce(data: nonceBytes), authenticating: header)
            sealed = Array(box.ciphertext) + Array(box.tag)
        }
        counter += 1
        return header + sealed
    }

    /// `sealed` is everything after the header: ciphertext (bodyLength bytes) then the tag.
    public mutating func open(header: [UInt8], sealed: [UInt8]) throws -> (FrameHeader, [UInt8]) {
        let h = try FrameHeader(parsing: header)
        let expected = UInt16(truncatingIfNeeded: counter)
        guard h.sequence == expected else { throw FFSPError.sequenceDesync(expected: expected, got: h.sequence) }
        guard sealed.count == h.trailingLength else { throw FFSPError.truncated }
        let ct = sealed.dropLast(FFSP.tagLength), tag = sealed.suffix(FFSP.tagLength)
        let body: [UInt8]
        do {
            switch suite {
            case .aes256Gcm:
                let box = try AES.GCM.SealedBox(nonce: try AES.GCM.Nonce(data: nonceBytes), ciphertext: ct, tag: tag)
                body = Array(try AES.GCM.open(box, using: key, authenticating: header))
            case .chaCha20Poly1305:
                let box = try ChaChaPoly.SealedBox(nonce: try ChaChaPoly.Nonce(data: nonceBytes), ciphertext: ct, tag: tag)
                body = Array(try ChaChaPoly.open(box, using: key, authenticating: header))
            }
        } catch { throw FFSPError.authenticationFailed }
        counter += 1
        return (h, body)
    }
}

/// Handshake frames are not encrypted by the lane: kind 1, lane 0, per-sender sequence from 0,
/// body = the Noise message, then 16 zero bytes standing in for the tag (not counted in the length).
public enum HandshakeFrame {
    public static func encode(message: [UInt8], sequence: UInt16) -> [UInt8] {
        FrameHeader(bodyLength: message.count, kind: .handshake, lane: 0, sequence: sequence).bytes
            + message + [UInt8](repeating: 0, count: FFSP.tagLength)
    }
}
