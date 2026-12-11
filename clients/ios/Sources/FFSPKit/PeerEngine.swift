// The phone side of an FFSP session, wire-compatible with fileshare-linux (ffsp-protocol's engine).
//
// Session life cycle, as the Rust engine runs it with Linux as initiator:
//  1. Phone dials Linux's Wi-Fi listener (TCP 7423). Linux writes Noise XX message 1; the phone is
//     the responder. Handshake frames: kind 1, lane 0, per-sender seq, 16 zero "tag" bytes.
//  2. The same TCP connection becomes lane 1, keyed with lane_key(session, direction, 1) per
//     direction; both lane counters start at 0.
//  3. Only Linux allocates lane ids. It sends LaneInvite{lane, medium, "host:port"} on the control
//     lane; the phone dials that endpoint on the matching interface and the new connection is
//     immediately lane N under lane_key(session, dir, N), with no second handshake.
//  4. Control rides the lane with the lowest RTT. Every lane is pinged once a second (KeepAlive).
//  5. Transfer (either direction): Offer -> Accept -> ChunkMap pages -> receiver checks the tree
//     and sends TransferReady -> chunks striped by the ECF scheduler -> one ChunkAck per chunk on
//     the lane that carried it. A chunk that fails its CV check closes that lane. Nothing touches
//     the disk before Accept, and the receiver sends Ready only after it has accepted.
//  6. A computer seen for the first time is not trusted until a person compares the six-digit
//     code on both screens and says yes on each. Until then each side answers keepalives, holds
//     control messages, and drops everything else. A remembered computer must present the same
//     key it did when it was paired.
//
// This mirrors interop/pyref/phone_peer.py, which was run against the real Rust engine.

#if canImport(Network)
import Foundation
import Network
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

public enum SuitePolicy: Sendable {
    case fixed(CipherSuite)
    /// Wait for the peer's first sealed frame on lane 1 (it pings within a second) and use whichever
    /// suite opens it. Works around FFSP having no suite negotiation on the wire.
    case detectFromPeer
}

public enum PeerEvent: Sendable {
    /// A computer this phone has never paired with: show the code and call `confirmLink`.
    case linkRequested(peer: [UInt8], verificationCode: UInt32, suite: CipherSuite)
    /// The computer is trusted, either remembered or just confirmed.
    case linked(peer: [UInt8], verificationCode: UInt32, suite: CipherSuite)
    case linkRefused(peer: [UInt8])
    case laneUp(lane: UInt16, medium: Medium, route: LaneRoute)
    case laneDown(lane: UInt16, reason: String)
    case incomingOffer(transfer: UInt32, name: String, length: UInt64)
    case progress(transfer: UInt32, outbound: Bool, bytes: UInt64, total: UInt64, chunksPerLane: [UInt16: Int])
    case received(transfer: UInt32, file: URL)
    case sent(transfer: UInt32)
    case ended(transfer: UInt32, reason: EndReason)
    case failed(String)
}

/// Owns the sealing side of one lane. Sealing and enqueueing happen together, so the AEAD counter
/// order is the byte order on the socket.
actor Lane {
    let id: UInt16
    let medium: Medium
    let route: LaneRoute
    let connection: FramedConnection
    private var cipher: LaneCipher
    var rttMicros: UInt32
    var pendingPing: (nonce: UInt64, sentAt: UInt64)?
    var nextNonce: UInt64 = 1

    init(id: UInt16, medium: Medium, route: LaneRoute, connection: FramedConnection, cipher: LaneCipher) {
        self.id = id; self.medium = medium; self.route = route; self.connection = connection
        self.cipher = cipher; rttMicros = medium.hint.rttMicros
    }

    func send(_ kind: FrameKind, _ body: [UInt8]) async throws {
        let frame = try cipher.seal(kind: kind, body: body)
        try await connection.send(frame) // enqueued before this actor can run another send
    }

    func startPing(now: UInt64) -> UInt64? {
        guard pendingPing == nil else { return nil }
        let n = nextNonce; nextNonce += 1; pendingPing = (n, now); return n
    }

    func finishPing(nonce: UInt64, now: UInt64) -> UInt32? {
        guard let p = pendingPing, p.nonce == nonce else { return nil }
        pendingPing = nil
        rttMicros = UInt32(min(now - p.sentAt, UInt64(UInt32.max)))
        return rttMicros
    }
}

public actor PeerEngine {
    public struct Configuration: @unchecked Sendable {
        public var staticKey: Curve25519.KeyAgreement.PrivateKey
        public var suite: SuitePolicy = .detectFromPeer
        public var inbox: URL
        /// Called for every incoming offer; return false to decline (UserRejected). The default
        /// declines: taking a file is the person's decision.
        public var acceptOffer: @Sendable (String, UInt64) async -> Bool = { _, _ in false }
        /// Computers already paired, by device id. Any other computer has to be confirmed.
        public var knownPeers: [[UInt8]] = []
        /// When dialing a remembered computer: the device id it must have. A different key is
        /// refused rather than silently paired again.
        public var expectedPeer: [UInt8]?
        /// The largest offer taken; anything bigger is declined with NotEnoughSpace.
        public var maxReceiveBytes: UInt64 = 64 << 30

        public init(staticKey: Curve25519.KeyAgreement.PrivateKey, inbox: URL) {
            self.staticKey = staticKey; self.inbox = inbox
        }
    }

    struct Inbound {
        var id: UInt32, name: String, layout: ChunkLayout, root: [UInt8]
        var cvs: [[UInt8]?], pages = Set<UInt32>()
        var accepted = false, ready = false
        /// The hidden part file the bytes go to; it gets its final name only once complete.
        var file: FileHandle, part: URL
        var have = Set<Int>(), perLane: [UInt16: Int] = [:], bytes: UInt64 = 0
        var started: UInt64 = 0
    }

    struct Outbound {
        var id: UInt32, url: URL, layout: ChunkLayout, cvs: [[UInt8]], root: [UInt8]
        var scheduler: ChunkScheduler, file: FileHandle
        var accepted = false, ready = false
    }

    public nonisolated let events: AsyncStream<PeerEvent>
    private let emit: AsyncStream<PeerEvent>.Continuation
    private let config: Configuration
    private let picker = InterfacePicker()
    private var session: KeySchedule.Outcome?
    private var suite: CipherSuite = .aes256Gcm
    private var lanes: [UInt16: Lane] = [:]
    private var laneRTT: [UInt16: UInt32] = [:]
    private var inbound: Inbound?
    private var outbound: Outbound?
    private var nextTransferId: UInt32 = 1
    private var tasks: [Task<Void, Never>] = []
    private var peerId: [UInt8]?
    private var confirmed = false
    private var held: [ControlMessage] = []
    static let maxHeld = 16

    public init(configuration: Configuration) {
        config = configuration
        let (stream, continuation) = AsyncStream.makeStream(of: PeerEvent.self)
        events = stream; emit = continuation
    }

    /// Link secret from the pairing, for recognising this computer's BLE/mDNS beacon later.
    public var linkSecret: [UInt8]? { session?.linkSecret }
    public var laneCount: Int { lanes.count }

    static func nowMicros() -> UInt64 { DispatchTime.now().uptimeNanoseconds / 1_000 }
    static func nowMillis() -> UInt64 { DispatchTime.now().uptimeNanoseconds / 1_000_000 }

    // MARK: connecting

    /// Dial fileshare-linux (its Wi-Fi address, port 7423) and run the pairing handshake.
    public func connect(host: String, port: UInt16 = FFSP.defaultPort, route: LaneRoute = .wifi) async throws {
        let conn = try FramedConnection(host: host, port: port, route: route, picker: picker)
        try await conn.open()
        let hs = NoiseXX(initiator: false, staticKey: config.staticKey)
        var seq: UInt16 = 0
        while !hs.isFinished {
            if hs.isMyTurn {
                try await conn.send(HandshakeFrame.encode(message: try hs.writeMessage(), sequence: seq)); seq &+= 1
            } else {
                let (hb, rest) = try await conn.receiveFrame()
                let h = try FrameHeader(parsing: hb)
                guard h.kind == .handshake, h.lane == 0 else { throw FFSPError.handshake("expected a handshake frame") }
                try hs.readMessage(Array(rest.prefix(h.bodyLength)))
            }
        }
        let outcome = try KeySchedule.outcome(of: hs)
        let peer = KeySchedule.deviceId(publicKey: outcome.remoteStatic)
        if let expected = config.expectedPeer, expected != peer {
            conn.close()
            throw FFSPError.handshake("this computer presented a different key from the one it was paired with; pair it again only if you expected that")
        }
        session = outcome
        peerId = peer
        confirmed = config.knownPeers.contains(peer)
        held = []
        var firstFrame: ([UInt8], [UInt8])?
        switch config.suite {
        case .fixed(let s): suite = s
        case .detectFromPeer:
            // No timeout on purpose: an abandoned NWConnection receive would swallow stream bytes.
            // fileshare-linux pings every lane each second and sends its lane invites right away.
            let frame = try await conn.receiveFrame()
            firstFrame = frame
            suite = try detectSuite(header: frame.0, sealed: frame.1, outcome: outcome)
        }
        let medium: Medium = route == .wired ? .usbAccessory : .wifiInfra
        attach(id: FFSP.firstLane, medium: medium, route: route, connection: conn, pendingFrame: firstFrame)
        let code = KeySchedule.verificationCode(handshakeHash: outcome.handshakeHash)
        emit.yield(confirmed ? .linked(peer: peer, verificationCode: code, suite: suite)
                             : .linkRequested(peer: peer, verificationCode: code, suite: suite))
        tasks.append(Task { await self.pingLoop() })
    }

    /// The person's answer to `.linkRequested`: whether the code on the computer matches.
    public func confirmLink(_ accepted: Bool) async {
        guard let session, let peer = peerId, !confirmed else { return }
        guard accepted else {
            disconnect()
            emit.yield(.linkRefused(peer: peer))
            return
        }
        confirmed = true
        emit.yield(.linked(peer: peer, verificationCode: KeySchedule.verificationCode(handshakeHash: session.handshakeHash), suite: suite))
        let replay = held; held = []
        for m in replay {
            do { try await handleControl(m) } catch { emit.yield(.failed("\(error)")) }
        }
    }

    private func detectSuite(header: [UInt8], sealed: [UInt8], outcome: KeySchedule.Outcome) throws -> CipherSuite {
        let key = KeySchedule.laneKey(session: outcome.sessionSecret, direction: outcome.direction.peer, lane: FFSP.firstLane)
        for s in [CipherSuite.aes256Gcm, .chaCha20Poly1305] {
            var c = LaneCipher(suite: s, key: key, lane: FFSP.firstLane)
            if (try? c.open(header: header, sealed: sealed)) != nil { return s }
        }
        throw FFSPError.authenticationFailed // wrong keys: the handshake transcripts differ
    }

    private func attach(id: UInt16, medium: Medium, route: LaneRoute, connection: FramedConnection, pendingFrame: ([UInt8], [UInt8])? = nil) {
        guard let session else { return }
        let me = session.direction
        let lane = Lane(id: id, medium: medium, route: route, connection: connection,
                        cipher: LaneCipher(suite: suite, key: KeySchedule.laneKey(session: session.sessionSecret, direction: me, lane: id), lane: id))
        let inboundCipher = LaneCipher(suite: suite, key: KeySchedule.laneKey(session: session.sessionSecret, direction: me.peer, lane: id), lane: id)
        lanes[id] = lane
        laneRTT[id] = medium.hint.rttMicros
        outbound?.scheduler.addLane(id, kbps: medium.hint.kbps, rttMicros: medium.hint.rttMicros)
        emit.yield(.laneUp(lane: id, medium: medium, route: route))
        tasks.append(Task { await self.readLoop(lane: lane, cipher: inboundCipher, pending: pendingFrame) })
    }

    private func readLoop(lane: Lane, cipher: LaneCipher, pending: ([UInt8], [UInt8])?) async {
        var cipher = cipher
        var pending = pending
        do {
            while !Task.isCancelled {
                let frame: ([UInt8], [UInt8])
                if let p = pending { frame = p; pending = nil } else { frame = try await lane.connection.receiveFrame() }
                let (h, body) = try cipher.open(header: frame.0, sealed: frame.1)
                guard h.lane == lane.id else { throw FFSPError.invalidLane }
                try await handle(kind: h.kind, body: body, on: lane, at: Self.nowMicros())
            }
        } catch {
            laneClosed(lane.id, reason: "\(error)")
        }
    }

    private func laneClosed(_ id: UInt16, reason: String) {
        guard let lane = lanes.removeValue(forKey: id) else { return }
        laneRTT[id] = nil
        lane.connection.close()
        outbound?.scheduler.removeLane(id)
        emit.yield(.laneDown(lane: id, reason: reason))
    }

    public func disconnect() {
        tasks.forEach { $0.cancel() }; tasks.removeAll()
        for id in Array(lanes.keys) { laneClosed(id, reason: "closed") }
        dropInbound()
        session = nil; peerId = nil; confirmed = false; held = []
    }

    private var controlLane: Lane? {
        lanes.values.min { (laneRTT[$0.id] ?? .max, $0.id) < (laneRTT[$1.id] ?? .max, $1.id) }
    }

    private func sendControl(_ m: ControlMessage) async throws {
        guard let lane = controlLane else { throw FFSPError.notConnected }
        try await lane.send(.control, m.encode())
    }

    // MARK: inbound frames

    private func handle(kind: FrameKind, body: [UInt8], on lane: Lane, at: UInt64) async throws {
        if !confirmed {
            switch kind {
            case .keepAlive:
                break // answered below, so the lane stays up while the person decides
            case .control:
                let m = try ControlMessage.decode(body)
                if held.count < Self.maxHeld { held.append(m) }
                return
            default:
                return // nothing else is acted on from a computer nobody has confirmed
            }
        }
        switch kind {
        case .keepAlive:
            let k = try KeepAlive.decode(body)
            if !k.isEcho {
                try await lane.send(.keepAlive, KeepAlive(nonce: k.nonce, isEcho: true).encode())
            } else if let rtt = await lane.finishPing(nonce: k.nonce, now: at) {
                laneRTT[lane.id] = rtt
                outbound?.scheduler.observeRTT(lane: lane.id, micros: UInt64(rtt))
            }
        case .chunkAck:
            let ack = try ChunkAck.decode(body)
            guard var out = outbound, out.id == ack.transfer else { return }
            for d in ack.deliveries { out.scheduler.onDelivered(index: Int(d.index), lane: d.lane, nowMillis: Self.nowMillis()) }
            outbound = out
            emitOutboundProgress()
        case .chunk:
            try await receiveChunk(try ChunkFrame.decode(body), on: lane, at: at)
        case .control:
            let m = try ControlMessage.decode(body)
            try await handleControl(m)
        case .laneReport, .handshake:
            break // the Rust engine never sends lane reports; handshake frames are only valid on lane 0
        }
    }

    private func handleControl(_ m: ControlMessage) async throws {
        switch m {
        case let .laneInvite(lane, medium, endpoint):
            guard let ep = FramedConnection.split(endpoint: endpoint) else { return }
            let route = LaneRoute(medium: medium)
            do {
                let conn = try FramedConnection(host: ep.host, port: ep.port, route: route, picker: picker)
                try await conn.open()
                attach(id: lane, medium: medium, route: route, connection: conn)
            } catch {
                emit.yield(.failed("could not join lane \(lane) (\(medium)) at \(endpoint): \(error)"))
            }
        case let .transferOffer(t, entries):
            guard let e = entries.first, entries.count == 1 else {
                try await sendControl(.transferDecline(transfer: t, reason: .unsupported)); return
            }
            guard inbound == nil else {
                try await sendControl(.transferDecline(transfer: t, reason: .busy)); return
            }
            guard e.length <= config.maxReceiveBytes else {
                try await sendControl(.transferDecline(transfer: t, reason: .notEnoughSpace)); return
            }
            let name = ReceiveFile.safeName(e.name)
            emit.yield(.incomingOffer(transfer: t, name: name, length: e.length))
            guard await config.acceptOffer(name, e.length) else {
                try await sendControl(.transferDecline(transfer: t, reason: .userRejected)); return
            }
            // The person may have taken a while: the offer must still be the only one.
            guard inbound == nil, session != nil else { return }
            let part = try ReceiveFile.createPart(in: config.inbox, name: name, transfer: t)
            let fh: FileHandle
            do {
                fh = try FileHandle(forWritingTo: part)
                try fh.truncate(atOffset: e.length)
            } catch {
                ReceiveFile.discard(part: part)
                try await sendControl(.transferDecline(transfer: t, reason: .notEnoughSpace)); return
            }
            let layout = ChunkLayout(totalLength: e.length)
            inbound = Inbound(id: t, name: name, layout: layout, root: e.root,
                              cvs: [[UInt8]?](repeating: nil, count: layout.isSingleChunk ? 0 : layout.count),
                              accepted: true, file: fh, part: part)
            try await sendControl(.transferAccept(transfer: t, resume: nil))
            try await maybeReady()
        case let .chunkMap(t, first, cvs):
            // A page starts on a page boundary and is exactly as long as that page of the tree.
            guard var ib = inbound, ib.id == t, ib.accepted, !ib.layout.isSingleChunk,
                  Int(first) % FFSP.chunkMapPageLength == 0, Int(first) < ib.cvs.count,
                  cvs.count == min(FFSP.chunkMapPageLength, ib.cvs.count - Int(first)) else { return }
            for (i, cv) in cvs.enumerated() { ib.cvs[Int(first) + i] = cv }
            ib.pages.insert(first)
            inbound = ib
            try await maybeReady()
        case let .transferAccept(t, _):
            guard var out = outbound, out.id == t else { return }
            out.accepted = true; outbound = out
            for first in stride(from: 0, to: out.cvs.count, by: FFSP.chunkMapPageLength) {
                let page = Array(out.cvs[first ..< min(first + FFSP.chunkMapPageLength, out.cvs.count)])
                try await sendControl(.chunkMap(transfer: t, first: UInt32(first), cvs: page))
            }
        case let .transferReady(t):
            if outbound?.id == t { outbound?.ready = true }
        case let .transferDecline(t, reason), let .transferCancel(t, reason):
            if outbound?.id == t { try? outbound?.file.close(); outbound = nil }
            if inbound?.id == t { dropInbound() }
            emit.yield(.ended(transfer: t, reason: reason))
        case .benchmarkMark, .platform:
            break
        }
    }

    /// TransferReady goes out once the offer is accepted and every ChunkMap page folds to the root.
    /// (The Rust receiver sends Ready for single-chunk files even before Accept; waiting for both
    /// is still compatible with the Rust sender, which starts on Ready.)
    private func maybeReady() async throws {
        guard var ib = inbound, ib.accepted, !ib.ready else { return }
        if !ib.layout.isSingleChunk {
            guard ib.pages.count == ib.layout.mapPageCount else { return }
            let cvs = ib.cvs.compactMap { $0 }
            guard cvs.count == ib.layout.count else { return }
            let layout = ib.layout
            let root = await Task.detached { ChunkTree.foldRoot(cvs, layout: layout) }.value
            guard root == ib.root else {
                try await sendControl(.transferCancel(transfer: ib.id, reason: .failed))
                dropInbound()
                throw FFSPError.badChunkMap("chunk map does not fold to the offered root")
            }
        }
        if ib.layout.count == 0 && ib.root != BLAKE3.hash([]) {
            try await sendControl(.transferCancel(transfer: ib.id, reason: .failed))
            dropInbound()
            throw FFSPError.badChunkMap("an empty file must have the empty root")
        }
        ib.ready = true; ib.started = Self.nowMicros()
        inbound = ib
        try await sendControl(.transferReady(transfer: ib.id))
        // An empty file has no chunks to wait for.
        if ib.layout.count == 0 { try completeInbound(ib) }
    }

    /// Gives the finished part file its final name, never replacing a file that is already there.
    private func completeInbound(_ ib: Inbound) throws {
        try ib.file.close()
        inbound = nil
        do {
            let url = try ReceiveFile.install(part: ib.part, in: config.inbox, name: ib.name)
            emit.yield(.received(transfer: ib.id, file: url))
        } catch {
            ReceiveFile.discard(part: ib.part)
            emit.yield(.failed("could not save \(ib.name): \(error)"))
            emit.yield(.ended(transfer: ib.id, reason: .failed))
        }
    }

    /// Forgets the inbound transfer and removes its part file.
    private func dropInbound() {
        guard let ib = inbound else { return }
        try? ib.file.close()
        ReceiveFile.discard(part: ib.part)
        inbound = nil
    }

    private func receiveChunk(_ frame: ChunkFrame, on lane: Lane, at: UInt64) async throws {
        guard let ib = inbound, ib.ready else { return } // before Ready there is no sink: dropped, as in Rust
        let index = Int(frame.index)
        let (root, layout, cvs) = (ib.root, ib.layout, ib.cvs.map { $0 ?? [] })
        let ok = await Task.detached { ChunkTree.verify(root: root, layout: layout, cvs: cvs, index: index, payload: frame.payload) }.value
        guard ok else { throw FFSPError.chunkVerificationFailed(frame.index) } // closes this lane
        guard var cur = inbound, cur.id == ib.id else { return }
        if !cur.have.contains(index) {
            try cur.file.seek(toOffset: layout.offset(of: index))
            try cur.file.write(contentsOf: frame.payload)
            cur.have.insert(index); cur.bytes += UInt64(frame.payload.count)
            cur.perLane[lane.id, default: 0] += 1
        }
        inbound = cur
        let arrived = UInt32(min(at > cur.started ? at - cur.started : 0, UInt64(UInt32.max)))
        try await lane.send(.chunkAck, ChunkAck(transfer: cur.id, deliveries: [.init(index: frame.index, lane: lane.id, arrivedAtMicros: arrived)]).encode())
        emit.yield(.progress(transfer: cur.id, outbound: false, bytes: cur.bytes, total: cur.layout.totalLength, chunksPerLane: cur.perLane))
        if cur.have.count == cur.layout.count {
            try completeInbound(cur)
        }
    }

    // MARK: sending

    /// Offer one file and stripe it over every lane. Returns when the peer has acked every chunk.
    public func send(file url: URL) async throws {
        guard session != nil, confirmed, !lanes.isEmpty else { throw FFSPError.notConnected }
        let length = UInt64((try FileManager.default.attributesOfItem(atPath: url.path)[.size] as? NSNumber)?.uint64Value ?? 0)
        let layout = ChunkLayout(totalLength: length)
        let (cvs, root) = try await Task.detached { try Self.hashFile(url, layout: layout) }.value
        var scheduler = ChunkScheduler(layout: layout)
        for (id, lane) in lanes { scheduler.addLane(id, kbps: lane.medium.hint.kbps, rttMicros: laneRTT[id] ?? lane.medium.hint.rttMicros) }
        let t = nextTransferId; nextTransferId &+= 1
        outbound = Outbound(id: t, url: url, layout: layout, cvs: cvs, root: root, scheduler: scheduler, file: try FileHandle(forReadingFrom: url))
        try await sendControl(.transferOffer(transfer: t, entries: [ManifestEntry(name: url.lastPathComponent, length: length, root: root)]))

        while let out = outbound, out.id == t, !(out.accepted && out.ready) { try await Task.sleep(for: .milliseconds(10)) }
        while var out = outbound, out.id == t, !out.scheduler.isComplete {
            out.scheduler.detectStalls(nowMillis: Self.nowMillis())
            var batch: [ChunkAssignment] = []
            while let a = out.scheduler.nextAssignment(nowMillis: Self.nowMillis()) { batch.append(a) }
            let file = out.file
            outbound = out
            for a in batch {
                guard let lane = lanes[a.lane] else { continue }
                try file.seek(toOffset: layout.offset(of: a.index))
                let payload = [UInt8](try file.read(upToCount: a.length) ?? Data())
                let body = ChunkFrame(index: UInt32(a.index), payload: payload).encode()
                Task { try? await lane.send(.chunk, body) }
            }
            try await Task.sleep(for: .milliseconds(batch.isEmpty ? 5 : 1))
        }
        guard let out = outbound, out.id == t else { throw FFSPError.laneClosed } // declined, cancelled or every lane dropped
        try? out.file.close()
        outbound = nil
        emit.yield(.sent(transfer: t))
    }

    private func emitOutboundProgress() {
        guard let out = outbound else { return }
        let bytes = out.scheduler.done.reduce(UInt64(0)) { $0 + UInt64(out.layout.length(at: $1)) }
        var perLane: [UInt16: Int] = [:]
        for id in out.scheduler.laneIds { perLane[id] = out.scheduler.deliveredChunks(lane: id) }
        emit.yield(.progress(transfer: out.id, outbound: true, bytes: bytes, total: out.layout.totalLength, chunksPerLane: perLane))
    }

    /// Streams the file once, 1 MiB at a time, into chunk CVs and the root.
    static func hashFile(_ url: URL, layout: ChunkLayout) throws -> ([[UInt8]], [UInt8]) {
        let fh = try FileHandle(forReadingFrom: url)
        defer { try? fh.close() }
        if layout.isSingleChunk {
            return ([], BLAKE3.hash([UInt8](try fh.readToEnd() ?? Data())))
        }
        var cvs: [[UInt8]] = []
        for i in 0 ..< layout.count {
            let piece = [UInt8](try fh.read(upToCount: layout.length(at: i)) ?? Data())
            cvs.append(ChunkTree.chunkCV(offset: layout.offset(of: i), payload: piece[...]))
        }
        return (cvs, ChunkTree.foldRoot(cvs, layout: layout))
    }

    // MARK: keepalive

    private func pingLoop() async {
        while !Task.isCancelled {
            try? await Task.sleep(for: .seconds(1))
            for lane in lanes.values {
                if let nonce = await lane.startPing(now: Self.nowMicros()) {
                    try? await lane.send(.keepAlive, KeepAlive(nonce: nonce, isEcho: false).encode())
                }
            }
        }
    }
}

extension ChunkScheduler {
    public func deliveredChunks(lane: UInt16) -> Int { lanes[lane]?.deliveredChunks ?? 0 }
}
#endif
