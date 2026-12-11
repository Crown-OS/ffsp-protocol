// Earliest Completion First striping (ffsp-protocol src/transfer/scheduler.rs, assignment.rs,
// estimator.rs). The sender asks for the next (chunk, lane) whenever a lane has room; the
// receiver's ChunkAck, which names the lane the chunk arrived on, closes the loop.
//
//  * completion(lane, len) = drain(queued + len) + rtt/2, drain(bytes) = bytes * 8000 / kbps  (µs)
//  * a chunk goes to the eligible lane that finishes it first (ties: lower lane id); a lane is
//    eligible if it is the fastest lane, or if it finishes this chunk no later than the fastest
//    lane would finish the whole remaining backlog
//  * in-flight cap: 1 until the lane has a measurement, then ceil(kbps / 64000) clamped to 1...4
//  * service time is charged from max(sent_at, lane idle_since); EWMA 1/4, the first sample replaces the hint
//  * stall deadline = sent + drain(ahead)/1000 + max(3 * drain(len)/1000, 1000) ms; a stall caps the
//    estimate at (ahead + len) * 8000 / elapsed and requeues the chunk first in line
//  * tail: once remaining chunks <= 2 * working lanes, an in-flight chunk is duplicated on a lane that
//    would finish it strictly before its holder; the first ack wins and retires the other copies

public struct ChunkAssignment: Equatable, Sendable {
    public var index: Int
    public var lane: UInt16
    public var length: Int
    public var isDuplicate: Bool
}

public struct Estimator: Sendable {
    public var kbps: UInt32
    public var rttMicros: UInt32
    static let smoothingDivisor: UInt64 = 4

    static func smooth(_ prev: UInt32, _ sample: UInt64) -> UInt32 {
        UInt32(min((sample + UInt64(prev) * (smoothingDivisor - 1)) / smoothingDivisor, UInt64(UInt32.max)))
    }

    public func drainMicros(_ bytes: Int) -> UInt64 { UInt64(bytes) * 8_000 / UInt64(max(kbps, 1)) }

    mutating func observe(bytes: Int, micros: UInt64, first: Bool) {
        guard micros > 0 else { return }
        let sample = UInt64(bytes) * 8_000 / micros
        kbps = max(first ? UInt32(min(sample, UInt64(UInt32.max))) : Estimator.smooth(kbps, sample), 1)
    }

    mutating func cap(bytes: Int, micros: UInt64) {
        guard micros > 0 else { return }
        kbps = max(min(kbps, UInt32(min(UInt64(bytes) * 8_000 / micros, UInt64(UInt32.max)))), 1)
    }

    mutating func observeRTT(_ micros: UInt64) { rttMicros = Estimator.smooth(rttMicros, micros) }

    func completion(queued: Int, length: Int) -> UInt64 { drainMicros(queued + length) + UInt64(rttMicros / 2) }
}

public struct ChunkScheduler: Sendable {
    public static let kbpsPerInflightChunk: UInt32 = 64_000
    public static let stallMultiplier: UInt64 = 3
    public static let minStallMillis: UInt64 = 1_000
    public static let defaultMaxInflight = 4

    struct LaneState: Sendable {
        var estimator: Estimator
        var queued = 0, inflight = 0
        var idleSince: UInt64 = 0
        var measured = false, suspended = false, parked = false
        var deliveredBytes = 0, deliveredChunks = 0, duplicateWins = 0, stalls = 0
        var isWorking: Bool { !suspended && !parked }
        func limit(_ ceiling: Int) -> Int {
            guard measured else { return 1 }
            let per = UInt64(ChunkScheduler.kbpsPerInflightChunk)
            let wanted = Int((UInt64(estimator.kbps) + per - 1) / per)
            return max(1, min(wanted, ceiling))
        }
        mutating func observeService(sentAt: UInt64, now: UInt64, length: Int) {
            let began = max(sentAt, idleSince)
            estimator.observe(bytes: length, micros: (now > began ? now - began : 0) * 1000, first: !measured)
            idleSince = now; measured = true
        }
    }

    struct Flight: Sendable { var sent: UInt64, deadline: UInt64, length: Int, ahead: Int }
    struct Key: Hashable, Sendable { var index: Int, lane: UInt16 }

    public let layout: ChunkLayout
    public var ceiling = ChunkScheduler.defaultMaxInflight
    var lanes: [UInt16: LaneState] = [:]
    var inflight: [Key: Flight] = [:]
    var overdue: [Key: Flight] = [:]
    var pending: [Int] = []
    var nextUnsent = 0
    public private(set) var done = Set<Int>()

    public init(layout: ChunkLayout, alreadyDone: Set<Int> = []) { self.layout = layout; done = alreadyDone }

    public var isComplete: Bool { done.count == layout.count }
    public var laneIds: [UInt16] { lanes.keys.sorted() }
    public func estimate(lane: UInt16) -> Estimator? { lanes[lane]?.estimator }

    public mutating func addLane(_ lane: UInt16, kbps: UInt32, rttMicros: UInt32) {
        lanes[lane] = LaneState(estimator: Estimator(kbps: kbps, rttMicros: rttMicros))
    }

    /// A closed lane: whatever it held goes back to the front of the queue.
    public mutating func removeLane(_ lane: UInt16) {
        lanes[lane] = nil
        for (k, _) in inflight where k.lane == lane {
            inflight[k] = nil
            if !done.contains(k.index) && !pending.contains(k.index) { pending.insert(k.index, at: 0) }
        }
    }

    public mutating func setSuspended(_ lane: UInt16, _ suspended: Bool) { lanes[lane]?.suspended = suspended }

    public mutating func observeRTT(lane: UInt16, micros: UInt64) { lanes[lane]?.estimator.observeRTT(micros) }

    typealias Load = (lane: UInt16, queued: Int, est: Estimator)

    private func loads() -> [Load] {
        lanes.sorted { $0.key < $1.key }
            .filter { $0.value.isWorking && $0.value.inflight < $0.value.limit(ceiling) }
            .map { ($0.key, $0.value.queued, $0.value.estimator) }
    }

    private func fastest() -> Load? {
        lanes.filter { $0.value.isWorking }
            .max { a, b in a.value.estimator.kbps != b.value.estimator.kbps ? a.value.estimator.kbps < b.value.estimator.kbps : a.key > b.key }
            .map { ($0.key, $0.value.queued, $0.value.estimator) }
    }

    private func earliestCompletion(_ loads: [Load], length: Int) -> UInt16? {
        loads.min { a, b in
            let ca = a.est.completion(queued: a.queued, length: length), cb = b.est.completion(queued: b.queued, length: length)
            return ca != cb ? ca < cb : a.lane < b.lane
        }?.lane
    }

    private mutating func assign(_ index: Int, _ lane: UInt16, _ length: Int, _ nowMillis: UInt64, _ dup: Bool) -> ChunkAssignment {
        var s = lanes[lane]!
        let ahead = s.queued
        s.queued += length; s.inflight += 1
        let deadline = nowMillis + s.estimator.drainMicros(ahead) / 1000
            + max(s.estimator.drainMicros(length) / 1000 * ChunkScheduler.stallMultiplier, ChunkScheduler.minStallMillis)
        lanes[lane] = s
        inflight[Key(index: index, lane: lane)] = Flight(sent: nowMillis, deadline: deadline, length: length, ahead: ahead)
        return ChunkAssignment(index: index, lane: lane, length: length, isDuplicate: dup)
    }

    private mutating func dispatch(_ index: Int, _ loads: [Load], _ now: UInt64, backlog: Int) -> ChunkAssignment? {
        let length = layout.length(at: index)
        guard let f = fastest() else { return nil }
        let fastestFinish = f.est.completion(queued: f.queued + max(backlog, 1) * FFSP.chunkLength, length: 0)
        let eligible = loads.filter { $0.lane == f.lane || $0.est.completion(queued: $0.queued, length: length) <= fastestFinish }
        guard let lane = earliestCompletion(eligible, length: length) else { return nil }
        return assign(index, lane, length, now, false)
    }

    /// Next chunk to put on the wire, or nil when every lane is at its cap (or nothing is left).
    public mutating func nextAssignment(nowMillis now: UInt64) -> ChunkAssignment? {
        guard !isComplete else { return nil }
        let l = loads()
        guard !l.isEmpty else { return nil }
        let backlog = pending.count + max(layout.count - nextUnsent, 0)
        while let index = pending.first {
            pending.removeFirst()
            if done.contains(index) { continue }
            guard let a = dispatch(index, l, now, backlog: backlog) else { pending.insert(index, at: 0); return nil }
            return a
        }
        while nextUnsent < layout.count {
            let index = nextUnsent
            if done.contains(index) { nextUnsent += 1; continue }
            guard let a = dispatch(index, l, now, backlog: backlog) else { return nil }
            nextUnsent += 1
            return a
        }
        return duplicateTail(l, now)
    }

    private mutating func duplicateTail(_ l: [Load], _ now: UInt64) -> ChunkAssignment? {
        let working = lanes.values.filter(\.isWorking).count
        guard layout.count - done.count <= working * 2 else { return nil }
        let ordered = inflight.sorted { ($0.value.sent, $0.key.index, $0.key.lane) < ($1.value.sent, $1.key.index, $1.key.lane) }
        for (key, _) in ordered {
            guard let holder = lanes[key.lane] else { continue }
            let length = layout.length(at: key.index)
            let holderFinish = holder.estimator.completion(queued: holder.queued, length: 0)
            let eligible = l.filter {
                inflight[Key(index: key.index, lane: $0.lane)] == nil && $0.est.completion(queued: $0.queued, length: length) < holderFinish
            }
            if let lane = earliestCompletion(eligible, length: length) { return assign(key.index, lane, length, now, true) }
        }
        return nil
    }

    /// Feed every ChunkAck delivery here. Returns true the first time a chunk is delivered.
    @discardableResult
    public mutating func onDelivered(index: Int, lane: UInt16, nowMillis now: UInt64) -> Bool {
        let key = Key(index: index, lane: lane)
        if let f = inflight.removeValue(forKey: key), var s = lanes[lane] {
            s.queued = max(s.queued - f.length, 0); s.inflight = max(s.inflight - 1, 0)
            s.observeService(sentAt: f.sent, now: now, length: f.length); lanes[lane] = s
        } else if let f = overdue.removeValue(forKey: key), var s = lanes[lane] {
            s.observeService(sentAt: f.sent, now: now, length: f.length); lanes[lane] = s
        }
        var retired = 0
        for (k, f) in inflight where k.index == index {
            inflight[k] = nil; retired += 1
            if var s2 = lanes[k.lane] { s2.queued = max(s2.queued - f.length, 0); s2.inflight = max(s2.inflight - 1, 0); lanes[k.lane] = s2 }
        }
        guard !done.contains(index) else { return false }
        done.insert(index)
        if var s = lanes[lane] {
            s.deliveredBytes += layout.length(at: index); s.deliveredChunks += 1
            if retired > 0 { s.duplicateWins += 1 }
            lanes[lane] = s
        }
        return true
    }

    /// Call on a timer (the Rust engine checks every pump tick). Returns the chunks it requeued.
    @discardableResult
    public mutating func detectStalls(nowMillis now: UInt64) -> [ChunkAssignment] {
        var out: [ChunkAssignment] = []
        for (k, f) in inflight.sorted(by: { ($0.key.index, $0.key.lane) < ($1.key.index, $1.key.lane) }) where now >= f.deadline {
            inflight[k] = nil
            if var s = lanes[k.lane] {
                s.queued = max(s.queued - f.length, 0); s.inflight = max(s.inflight - 1, 0); s.stalls += 1
                s.estimator.cap(bytes: f.ahead + f.length, micros: (now > f.sent ? now - f.sent : 0) * 1000)
                lanes[k.lane] = s
            }
            overdue[k] = f
            if !done.contains(k.index) && !pending.contains(k.index) { pending.append(k.index) }
            out.append(ChunkAssignment(index: k.index, lane: k.lane, length: f.length, isDuplicate: false))
        }
        return out
    }
}
