// Noise_XX_25519_ChaChaPoly_BLAKE2s, the pairing handshake (ffsp-protocol src/engine/handshake.rs,
// which runs it through the `snow` crate). Empty prologue, empty payloads.
//
//   -> e                     (32 bytes)
//   <- e, ee, s, es          (32 + 48 + 16 = 96 bytes)
//   -> s, se                 (48 + 16 = 64 bytes)
//
// fileshare-linux always takes the initiator role (it listens on TCP 7423, the phone dials, and the
// Linux side writes message 1), so the iPhone is the responder. Both roles are implemented.
// Noise's ChaChaPoly nonce is 4 zero bytes then the LE64 counter (unlike FFSP lanes, see LaneCipher).

import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

public final class NoiseXX {
    public static let protocolName = "Noise_XX_25519_ChaChaPoly_BLAKE2s"

    public let isInitiator: Bool
    let s: Curve25519.KeyAgreement.PrivateKey
    var e: Curve25519.KeyAgreement.PrivateKey?
    public private(set) var remoteStatic: [UInt8]?
    var re: [UInt8]?
    public private(set) var h: [UInt8]
    var ck: [UInt8]
    var k: [UInt8]?
    var n: UInt64 = 0
    public private(set) var step = 0

    public init(initiator: Bool, staticKey: Curve25519.KeyAgreement.PrivateKey,
                ephemeral: Curve25519.KeyAgreement.PrivateKey? = nil) {
        isInitiator = initiator; s = staticKey; e = ephemeral
        let name = Array(NoiseXX.protocolName.utf8)
        h = name.count <= 32 ? name + [UInt8](repeating: 0, count: 32 - name.count) : BLAKE2s.hash(name)
        ck = h
        mixHash([]) // empty prologue
    }

    public var isMyTurn: Bool { (step % 2 == 0) == isInitiator }
    public var isFinished: Bool { step == 3 }

    func mixHash(_ data: [UInt8]) { h = BLAKE2s.hash(h + data) }

    func mixKey(_ ikm: [UInt8]) {
        let (o1, o2) = NoiseXX.hkdf(ck, ikm)
        ck = o1; k = o2; n = 0
    }

    static func hkdf(_ chainingKey: [UInt8], _ ikm: [UInt8]) -> ([UInt8], [UInt8]) {
        let temp = BLAKE2s.hmac(key: chainingKey, ikm)
        let o1 = BLAKE2s.hmac(key: temp, [1])
        let o2 = BLAKE2s.hmac(key: temp, o1 + [2])
        return (o1, o2)
    }

    private func nonce() throws -> ChaChaPoly.Nonce {
        try ChaChaPoly.Nonce(data: [0, 0, 0, 0] + n.leBytes)
    }

    func encryptAndHash(_ pt: [UInt8]) throws -> [UInt8] {
        guard let k else { mixHash(pt); return pt }
        let box = try ChaChaPoly.seal(pt, using: SymmetricKey(data: k), nonce: try nonce(), authenticating: h)
        n += 1
        let ct = Array(box.ciphertext) + Array(box.tag)
        mixHash(ct)
        return ct
    }

    func decryptAndHash(_ ct: [UInt8]) throws -> [UInt8] {
        guard let k else { mixHash(ct); return ct }
        guard ct.count >= 16 else { throw FFSPError.handshake("short ciphertext") }
        let box = try ChaChaPoly.SealedBox(nonce: try nonce(), ciphertext: ct.dropLast(16), tag: ct.suffix(16))
        let pt: [UInt8]
        do { pt = Array(try ChaChaPoly.open(box, using: SymmetricKey(data: k), authenticating: h)) }
        catch { throw FFSPError.handshake("decrypt failed") }
        n += 1
        mixHash(ct)
        return pt
    }

    static func dh(_ priv: Curve25519.KeyAgreement.PrivateKey, _ pub: [UInt8]) throws -> [UInt8] {
        let shared = try priv.sharedSecretFromKeyAgreement(with: Curve25519.KeyAgreement.PublicKey(rawRepresentation: pub))
        return shared.withUnsafeBytes { Array($0) }
    }

    private func newEphemeral() -> Curve25519.KeyAgreement.PrivateKey {
        if let e { return e }
        let fresh = Curve25519.KeyAgreement.PrivateKey(); e = fresh; return fresh
    }

    public func writeMessage() throws -> [UInt8] {
        guard isMyTurn, !isFinished else { throw FFSPError.handshake("not my turn") }
        var out: [UInt8] = []
        switch step {
        case 0: // -> e
            let ep = Array(newEphemeral().publicKey.rawRepresentation); out += ep; mixHash(ep)
        case 1: // <- e, ee, s, es
            let eph = newEphemeral()
            let ep = Array(eph.publicKey.rawRepresentation); out += ep; mixHash(ep)
            mixKey(try NoiseXX.dh(eph, re!))
            out += try encryptAndHash(Array(s.publicKey.rawRepresentation))
            mixKey(try NoiseXX.dh(s, re!))
        default: // -> s, se
            out += try encryptAndHash(Array(s.publicKey.rawRepresentation))
            mixKey(try NoiseXX.dh(s, re!))
        }
        out += try encryptAndHash([]) // empty payload
        step += 1
        return out
    }

    public func readMessage(_ msg: [UInt8]) throws {
        guard !isMyTurn, !isFinished else { throw FFSPError.handshake("not their turn") }
        let expected = [32, 96, 64][step]
        guard msg.count == expected else { throw FFSPError.handshake("message \(step + 1) is \(msg.count) bytes, expected \(expected)") }
        var i = 0
        switch step {
        case 0:
            re = Array(msg[0 ..< 32]); mixHash(re!); i = 32
        case 1:
            re = Array(msg[0 ..< 32]); mixHash(re!); i = 32
            mixKey(try NoiseXX.dh(e!, re!))
            remoteStatic = try decryptAndHash(Array(msg[i ..< i + 48])); i += 48
            mixKey(try NoiseXX.dh(e!, remoteStatic!))
        default:
            remoteStatic = try decryptAndHash(Array(msg[i ..< i + 48])); i += 48
            mixKey(try NoiseXX.dh(e!, remoteStatic!))
        }
        let payload = try decryptAndHash(Array(msg[i...]))
        guard payload.isEmpty else { throw FFSPError.handshake("unexpected payload") }
        step += 1
    }

    /// Raw Noise split (k1, k2), same order on both sides (snow's dangerously_get_raw_split).
    public func split() -> ([UInt8], [UInt8]) { NoiseXX.hkdf(ck, []) }
}
