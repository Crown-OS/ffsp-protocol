"""Earliest Completion First chunk scheduler: a port of ffsp-protocol/src/transfer/scheduler.rs,
mirrored by FFSPKit/Scheduler.swift."""
from ffsp_ref import CHUNK_LEN

KBPS_PER_INFLIGHT_CHUNK = 64_000
STALL_MULTIPLIER = 3
MIN_STALL_MILLIS = 1_000
DEFAULT_MAX_INFLIGHT = 4
SMOOTHING_DIVISOR = 4


def _smooth(prev, sample):
    return min((sample + prev * (SMOOTHING_DIVISOR - 1)) // SMOOTHING_DIVISOR, 0xFFFFFFFF)


class Estimator:
    def __init__(self, bw_kbps, rtt_us):
        self.bw, self.rtt = bw_kbps, rtt_us

    def drain_us(self, nbytes):
        return nbytes * 8_000 // max(self.bw, 1)

    def observe(self, nbytes, us, first):
        if us == 0: return
        sample = nbytes * 8_000 // us
        self.bw = max(min(sample, 0xFFFFFFFF) if first else _smooth(self.bw, sample), 1)

    def cap(self, nbytes, us):
        if us == 0: return
        self.bw = max(min(self.bw, min(nbytes * 8_000 // us, 0xFFFFFFFF)), 1)

    def observe_rtt(self, us):
        self.rtt = _smooth(self.rtt, us)


def completion_us(queued, est, chunk_len):
    return est.drain_us(queued + chunk_len) + est.rtt // 2


def earliest_completion(loads, chunk_len):
    # loads: list of (lane, queued, est); ties go to the lower lane id
    best = min(loads, key=lambda l: (completion_us(l[1], l[2], chunk_len), l[0]), default=None)
    return None if best is None else best[0]


class LaneState:
    def __init__(self, bw, rtt):
        self.est = Estimator(bw, rtt); self.queued = 0; self.inflight = 0; self.idle_since = 0
        self.delivered_bytes = 0; self.delivered_chunks = 0; self.dup_wins = 0; self.stalls = 0
        self.suspended = self.parked = self.measured = False

    def working(self): return not self.suspended and not self.parked

    def limit(self, ceiling):
        if not self.measured: return 1
        return max(1, min(-(-self.est.bw // KBPS_PER_INFLIGHT_CHUNK), ceiling))

    def observe_service(self, sent_at, now, length):
        began = max(sent_at, self.idle_since)
        self.est.observe(length, max(now - began, 0) * 1000, not self.measured)
        self.idle_since = now; self.measured = True


class Scheduler:
    def __init__(self, layout):
        self.layout = layout; self.done = set(); self.lanes = {}; self.inflight = {}; self.overdue = {}
        self.pending = []; self.next_unsent = 0; self.delivered = 0; self.ceiling = DEFAULT_MAX_INFLIGHT

    def add_lane(self, lane, bw_hint, rtt_hint): self.lanes[lane] = LaneState(bw_hint, rtt_hint)

    def complete(self): return len(self.done) == self.layout.count

    def _loads(self):
        return [(l, s.queued, s.est) for l, s in sorted(self.lanes.items()) if s.working() and s.inflight < s.limit(self.ceiling)]

    def _fastest(self):
        w = [(l, s) for l, s in self.lanes.items() if s.working()]
        if not w: return None
        l, s = max(w, key=lambda x: (x[1].est.bw, -x[0]))
        return (l, s.queued, s.est)

    def _assign(self, index, lane, length, now, dup):
        s = self.lanes[lane]; ahead = s.queued
        s.queued += length; s.inflight += 1
        deadline = now + s.est.drain_us(ahead) // 1000 + max(s.est.drain_us(length) // 1000 * STALL_MULTIPLIER, MIN_STALL_MILLIS)
        self.inflight[(index, lane)] = dict(sent=now, deadline=deadline, len=length, ahead=ahead)
        return (index, lane, length, dup)

    def _dispatch(self, index, loads, now, backlog):
        length = self.layout.len_at(index)
        fastest = self._fastest()
        if fastest is None: return None
        fastest_finish = completion_us(fastest[1] + max(backlog, 1) * CHUNK_LEN, fastest[2], 0)
        eligible = [l for l in loads if l[0] == fastest[0] or completion_us(l[1], l[2], length) <= fastest_finish]
        lane = earliest_completion(eligible, length)
        return None if lane is None else self._assign(index, lane, length, now, False)

    def next_assignment(self, now):
        if self.complete(): return None
        loads = self._loads()
        if not loads: return None
        backlog = len(self.pending) + max(self.layout.count - self.next_unsent, 0)
        while self.pending:
            index = self.pending.pop(0)
            if index in self.done: continue
            a = self._dispatch(index, loads, now, backlog)
            if a is None: self.pending.insert(0, index); return None
            return a
        while self.next_unsent < self.layout.count:
            index = self.next_unsent
            if index in self.done: self.next_unsent += 1; continue
            a = self._dispatch(index, loads, now, backlog)
            if a is None: return None
            self.next_unsent += 1
            return a
        return self._duplicate_tail(loads, now)

    def _duplicate_tail(self, loads, now):
        working = sum(1 for s in self.lanes.values() if s.working())
        if self.layout.count - len(self.done) > working * 2: return None
        for sent, index, holder in sorted((f["sent"], i, l) for (i, l), f in self.inflight.items()):
            length = self.layout.len_at(index)
            hs = self.lanes.get(holder)
            if hs is None: continue
            holder_finish = completion_us(hs.queued, hs.est, 0)
            eligible = [l for l in loads if (index, l[0]) not in self.inflight and completion_us(l[1], l[2], length) < holder_finish]
            lane = earliest_completion(eligible, length)
            if lane is not None: return self._assign(index, lane, length, now, True)
        return None

    def on_delivered(self, index, lane, now):
        f = self.inflight.pop((index, lane), None)
        s = self.lanes.get(lane)
        if f is not None and s is not None:
            s.queued = max(s.queued - f["len"], 0); s.inflight = max(s.inflight - 1, 0); s.observe_service(f["sent"], now, f["len"])
        elif (index, lane) in self.overdue and s is not None:
            f = self.overdue.pop((index, lane)); s.observe_service(f["sent"], now, f["len"])
        retired = 0
        for key in [k for k in self.inflight if k[0] == index]:
            f2 = self.inflight.pop(key); s2 = self.lanes.get(key[1]); retired += 1
            if s2: s2.queued = max(s2.queued - f2["len"], 0); s2.inflight = max(s2.inflight - 1, 0)
        if index in self.done: return False
        self.done.add(index); length = self.layout.len_at(index); self.delivered += length
        if s:
            s.delivered_bytes += length; s.delivered_chunks += 1
            if retired: s.dup_wins += 1
        return True

    def detect_stalls(self, now):
        stalled = [k for k, f in self.inflight.items() if now >= f["deadline"]]
        for index, lane in stalled:
            f = self.inflight.pop((index, lane)); s = self.lanes.get(lane)
            if s:
                s.queued = max(s.queued - f["len"], 0); s.inflight = max(s.inflight - 1, 0); s.stalls += 1
                s.est.cap(f["ahead"] + f["len"], max(now - f["sent"], 0) * 1000)
            self.overdue[(index, lane)] = f
            if index not in self.done and index not in self.pending: self.pending.append(index)
        return stalled

    def observe_rtt(self, lane, us):
        if lane in self.lanes: self.lanes[lane].est.observe_rtt(us)
