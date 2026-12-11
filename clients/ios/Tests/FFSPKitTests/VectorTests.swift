// Byte-for-byte checks against vectors printed by the real Rust crates (ffsp-protocol e214fae,
// blake3 1.x, snow 0.10). Regenerate with interop/harness: `cargo run --release --bin vectors`
// and `--bin noise_check`. Run on a Mac: `swift test`.

import XCTest
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
@testable import FFSPKit

final class VectorTests: XCTestCase {
    static let vectors: [String: String] = {
        let url = Bundle.module.url(forResource: "vectors", withExtension: "txt")!
        let text = try! String(contentsOf: url, encoding: .utf8)
        var out: [String: String] = [:]
        for line in text.split(separator: "\n") {
            guard let eq = line.firstIndex(of: "=") else { continue }
            out[String(line[..<eq])] = String(line[line.index(after: eq)...])
        }
        return out
    }()

    func v(_ key: String) -> String { Self.vectors[key]! }
    func input(_ n: Int) -> [UInt8] { (0 ..< n).map { UInt8($0 % 251) } }

    func testBLAKE3() {
        for key in Self.vectors.keys where key.hasPrefix("blake3.hash.") {
            let n = Int(key.split(separator: ".").last!)!
            let d = input(n)
            XCTAssertEqual(BLAKE3.hash(d).hex, v(key), key)
            XCTAssertEqual(BLAKE3.keyedHash(key: [UInt8](repeating: 7, count: 32), d).hex, v("blake3.keyed.\(n)"))
            XCTAssertEqual(BLAKE3.deriveKey(context: "crownos.ffsp.v1 test context", material: d).hex, v("blake3.derive.\(n)"))
        }
    }

    func testChunkTree() {
        let payload = input(3 * (1 << 20) + 12345)
        let (cvs, root) = ChunkTree.build(payload)
        for (i, cv) in cvs.enumerated() { XCTAssertEqual(cv.hex, v("tree.cv.\(i)")) }
        XCTAssertEqual(root.hex, v("tree.root"))
        XCTAssertEqual(root, BLAKE3.hash(payload)) // the tree root is the plain file hash
        var h = BLAKE3(); h.setInputOffset(1 << 20); h.update([1, 2, 3])
        XCTAssertEqual(h.finalizeNonRoot().hex, v("tree.cv_small_at_1mib"))
        let a = [UInt8](repeating: 1, count: 32), b = [UInt8](repeating: 2, count: 32)
        XCTAssertEqual(BLAKE3.mergeSubtreesNonRoot(a, b).hex, v("tree.merge_non_root"))
        XCTAssertEqual(BLAKE3.mergeSubtreesRoot(a, b).hex, v("tree.merge_root"))
        let layout = ChunkLayout(totalLength: UInt64(payload.count))
        XCTAssertTrue(ChunkTree.verify(root: root, layout: layout, cvs: cvs, index: 3, payload: Array(payload[(3 << 20)...])))
        XCTAssertFalse(ChunkTree.verify(root: root, layout: layout, cvs: cvs, index: 2, payload: Array(payload[(3 << 20)...])))
    }

    func testKeySchedule() {
        let secret = (0 ..< 32).map { UInt8($0) }
        for (name, dir) in [("initiator", Direction.initiator), ("responder", .responder)] {
            for lane: UInt16 in [1, 2, 513] {
                XCTAssertEqual(KeySchedule.laneKey(session: secret, direction: dir, lane: lane).hex, v("lane_key.\(name).\(lane)"))
            }
        }
        XCTAssertEqual(KeySchedule.deviceId(publicKey: (0 ..< 32).map { UInt8(($0 * 3) & 255) }).hex, v("device_id"))
        XCTAssertEqual(String(format: "%06u", KeySchedule.verificationCode(handshakeHash: (0 ..< 32).map { UInt8(255 - $0) })), v("verification_code"))
    }

    func testLaneFrames() throws {
        let key = KeySchedule.laneKey(session: (0 ..< 32).map { UInt8($0) }, direction: .responder, lane: 1)
        for (name, suite) in [("aes", CipherSuite.aes256Gcm), ("chacha", .chaCha20Poly1305)] {
            var sealer = LaneCipher(suite: suite, key: key, lane: 1)
            var opener = LaneCipher(suite: suite, key: key, lane: 1)
            for n in 0 ..< 3 {
                let body = KeepAlive(nonce: 0x0102030405060708 + UInt64(n), isEcho: false).encode()
                XCTAssertEqual(try sealer.seal(kind: .keepAlive, body: body).hex, v("frame.\(name).\(n)"))
                let rust = [UInt8](hex: v("frame.\(name).\(n)"))!
                let (h, opened) = try opener.open(header: Array(rust[0 ..< 8]), sealed: Array(rust[8...]))
                XCTAssertEqual(h.kind, .keepAlive); XCTAssertEqual(opened, body)
            }
        }
    }

    func testCodecs() throws {
        let payload = input(3 * (1 << 20) + 12345)
        let (cvs, root) = ChunkTree.build(payload)
        let cases: [(String, ControlMessage)] = [
            ("ctl.offer", .transferOffer(transfer: 7, entries: [ManifestEntry(name: "photo.heic", length: UInt64(payload.count), root: root)])),
            ("ctl.accept", .transferAccept(transfer: 7, resume: nil)),
            ("ctl.accept_resume", .transferAccept(transfer: 7, resume: ResumeState(root: BLAKE3.hash(Array("x".utf8)), totalLength: 70 << 20, present: [0, 65]))),
            ("ctl.decline", .transferDecline(transfer: 7, reason: .busy)),
            ("ctl.cancel", .transferCancel(transfer: 7, reason: .userCancelled)),
            ("ctl.chunkmap.0", .chunkMap(transfer: 7, first: 0, cvs: cvs)),
            ("ctl.invite", .laneInvite(lane: 2, medium: .usbAccessory, endpoint: "172.20.10.2:7424")),
            ("ctl.mark", .benchmarkMark(label: "wifi+usb")),
            ("ctl.ready", .transferReady(transfer: 7)),
        ]
        for (key, message) in cases {
            XCTAssertEqual(message.encode().hex, v(key), key)
            XCTAssertEqual(try ControlMessage.decode([UInt8](hex: v(key))!), message, key)
        }
        XCTAssertEqual(ChunkAck(transfer: 7, deliveries: [.init(index: 3, lane: 2, arrivedAtMicros: 123456), .init(index: 0, lane: 1, arrivedAtMicros: 7)]).encode().hex, v("ack"))
        XCTAssertEqual(KeepAlive(nonce: 42, isEcho: true).encode().hex, v("keepalive.echo"))
        XCTAssertEqual(LaneReport(kbps: 400_000, rttMicros: 4_000, bytes: 1 << 33, chunks: 9).encode().hex, v("lane_report"))
        XCTAssertEqual(FrameHeader(bodyLength: (1 << 20) + 4, kind: .chunk, lane: 2, sequence: 0x1234).bytes.hex, v("header"))
        XCTAssertThrowsError(try ControlMessage.decode([8, 7, 0, 0, 0, 0])) // trailing byte
    }

    func testDiscovery() {
        let epoch = UInt64(v("epoch"))!
        let eid = Discovery.ephemeralId(linkSecret: [UInt8](repeating: 9, count: 32), epoch: epoch)
        XCTAssertEqual(eid.hex, v("ephemeral_id"))
        let adv = Discovery.Advertisement(deviceClass: .laptop, ephemeralId: eid, epochLowByte: UInt8(truncatingIfNeeded: epoch),
                                          capabilities: [.wifiInfra, .bluetoothClassic, .aesHardware])
        XCTAssertEqual(adv.bytes.hex, v("advertisement"))
        XCTAssertEqual(Discovery.Advertisement([UInt8](hex: v("advertisement"))!), adv)
    }

    func testBLAKE2sAndHKDF() {
        XCTAssertEqual(BLAKE2s.hash(Array("abc".utf8)).hex, v("blake2s.abc"))
        XCTAssertEqual(BLAKE2s.hash(input(200)).hex, v("blake2s.200"))
        XCTAssertEqual(BLAKE2s.hmac(key: [UInt8](repeating: 7, count: 32), Array("crown".utf8)).hex, v("hmac_blake2s"))
    }

    /// Fixed keys, transcript identical to snow 0.10's.
    func testNoiseXXTranscript() throws {
        func key(_ b: UInt8) throws -> Curve25519.KeyAgreement.PrivateKey {
            try .init(rawRepresentation: [UInt8](repeating: b, count: 32))
        }
        let i = NoiseXX(initiator: true, staticKey: try key(1), ephemeral: try key(2))
        let r = NoiseXX(initiator: false, staticKey: try key(3), ephemeral: try key(4))
        let m1 = try i.writeMessage(); try r.readMessage(m1)
        let m2 = try r.writeMessage(); try i.readMessage(m2)
        let m3 = try i.writeMessage(); try r.readMessage(m3)
        XCTAssertEqual([m1.hex, m2.hex, m3.hex], [v("noise.msg1"), v("noise.msg2"), v("noise.msg3")])
        XCTAssertEqual(i.h.hex, v("noise.h")); XCTAssertEqual(r.h, i.h)
        XCTAssertEqual(i.split().0.hex, v("noise.k1")); XCTAssertEqual(i.split().1.hex, v("noise.k2"))
        let outcome = try KeySchedule.outcome(of: r)
        XCTAssertEqual(outcome.sessionSecret.hex, v("noise.session"))
        XCTAssertEqual(outcome.linkSecret?.hex, v("noise.link"))
        XCTAssertEqual(String(format: "%06u", KeySchedule.verificationCode(handshakeHash: i.h)), v("noise.code"))
        XCTAssertEqual(HandshakeFrame.encode(message: m2, sequence: 0).count, 8 + 96 + 16)
    }

    func testSchedulerStripesAndDuplicatesTail() {
        var s = ChunkScheduler(layout: ChunkLayout(totalLength: 2 * (1 << 20) + 777))
        s.addLane(1, kbps: 400_000, rttMicros: 4_000)
        s.addLane(2, kbps: 280_000, rttMicros: 500)
        XCTAssertEqual(s.nextAssignment(nowMillis: 0)?.lane, 1)
        XCTAssertEqual(s.nextAssignment(nowMillis: 0)?.lane, 2) // lane 1 is at its unmeasured cap of 1
        XCTAssertNil(s.nextAssignment(nowMillis: 0))
        XCTAssertTrue(s.onDelivered(index: 0, lane: 1, nowMillis: 20))
        let third = s.nextAssignment(nowMillis: 20)
        XCTAssertEqual(third?.index, 2)
        XCTAssertEqual(s.detectStalls(nowMillis: 100_000).count, 2) // both stall, both requeue
    }
}
