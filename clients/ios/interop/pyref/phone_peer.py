"""iPhone stand-in: the same state machine as FFSPKit/PeerEngine.swift, driven against the real
Rust engine (linux_peer). Responder side of Noise XX, adopts invited lanes, receives one file,
then sends one file striped over every lane with the ECF scheduler.

usage: phone_peer.py <wifi_port> <file_to_send> <inbox_dir> <aes|chacha>
"""
import asyncio, os, struct, sys, time
from concurrent.futures import ProcessPoolExecutor
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ffsp_ref import *
from scheduler_ref import Scheduler

MEDIUM_USB_ACCESSORY, MEDIUM_WIFI = 4, 2
HINTS = {MEDIUM_WIFI: (400_000, 4_000), MEDIUM_USB_ACCESSORY: (280_000, 500)}
now_ms = lambda: int(time.monotonic() * 1000)
now_us = lambda: int(time.monotonic() * 1_000_000)


class Lane:
    def __init__(self, lane_id, medium, reader, writer, session, suite):
        self.id, self.medium, self.r, self.w = lane_id, medium, reader, writer
        self.out = LaneCipher(suite, lane_key(session, RESPONDER, lane_id), lane_id)
        self.inn = LaneCipher(suite, lane_key(session, INITIATOR, lane_id), lane_id)
        self.lock = asyncio.Lock(); self.rtt_us = HINTS[medium][1]; self.ping = None; self.next_nonce = 1

    async def send(self, kind, body):
        async with self.lock:  # one sealer per lane: nonce order == wire order
            self.w.write(self.out.seal(kind, body)); await self.w.drain()

    async def recv(self):
        header = await self.r.readexactly(HEADER_LEN)
        body_len = parse_header(header)[0]
        sealed = await self.r.readexactly(body_len + TAG_LEN)
        return parse_header(header)[1], self.inn.open(header, sealed)


async def read_raw_frame(r):
    header = await r.readexactly(HEADER_LEN)
    body_len, kind, lane, seq = parse_header(header)
    body = await r.readexactly(body_len + TAG_LEN)
    return kind, lane, seq, body[:body_len]


class Phone:
    def __init__(self, suite, inbox, send_path):
        self.suite, self.inbox, self.send_path = suite, inbox, send_path
        self.lanes = {}; self.events = asyncio.Queue(); self.inbound = None; self.outbound = None
        self.static = X25519PrivateKey.generate()
        # Mirrors FFSPKit: a computer seen for the first time is trusted only once the person
        # compares the code; until then keepalives are answered, control is held, the rest dropped.
        self.confirmed = False; self.held = []

    def control_lane(self):
        return min(self.lanes.values(), key=lambda l: (l.rtt_us, l.id))

    async def control(self, body):
        await self.control_lane().send(K_CONTROL, body)

    async def dial_first(self, host, port):
        r, w = await asyncio.open_connection(host, port)
        hs = NoiseXX(initiator=False, static=self.static)
        seq = 0
        while not hs.finished():
            if hs.is_my_turn():
                msg = hs.write_message()
                w.write(header_bytes(K_HANDSHAKE, 0, seq, len(msg)) + msg + bytes(TAG_LEN)); await w.drain(); seq += 1
            else:
                kind, lane, _, body = await read_raw_frame(r)
                assert kind == K_HANDSHAKE and lane == 0
                hs.read_message(body)
        self.session, self.link_secret = handshake_outcome(hs)
        print("phone: handshake done, code %06d, peer %s" % (verification_code(hs.h), device_id(hs.rs).hex()[:8]))
        self.attach(1, MEDIUM_WIFI, r, w)

    async def confirm_link(self):
        """The person says the codes match."""
        self.confirmed = True
        print("phone: link confirmed, replaying", len(self.held), "held control messages")
        held, self.held = self.held, []
        for m in held: await self.on_control(m)

    def attach(self, lane_id, medium, r, w):
        lane = Lane(lane_id, medium, r, w, self.session, self.suite)
        self.lanes[lane_id] = lane
        asyncio.create_task(self.read_loop(lane))
        if self.outbound: self.outbound["sched"].add_lane(lane_id, *HINTS[medium])

    async def read_loop(self, lane):
        try:
            while True:
                kind, body = await lane.recv()
                await self.on_frame(lane, kind, body, now_us())
        except asyncio.IncompleteReadError:
            print("phone: lane", lane.id, "closed")
            self.lanes.pop(lane.id, None)

    async def on_frame(self, lane, kind, body, at):
        if not self.confirmed and kind != K_KEEPALIVE:
            if kind == K_CONTROL and body[0] < 0x80 and len(self.held) < 16:
                self.held.append(parse_control(body))
            return
        if kind == K_KEEPALIVE:
            nonce, echo = struct.unpack("<QB", body)
            if not echo: await lane.send(K_KEEPALIVE, enc_keepalive(nonce, True))
            elif lane.ping and lane.ping[0] == nonce:
                lane.rtt_us = at - lane.ping[1]; lane.ping = None
                if self.outbound: self.outbound["sched"].observe_rtt(lane.id, lane.rtt_us)
        elif kind == K_ACK:
            r = Reader(body); t = r.u32(); n = r.u16()
            for _ in range(n):
                idx, ln, _arr = r.u32(), r.u16(), r.u32()
                if self.outbound and self.outbound["id"] == t: self.outbound["sched"].on_delivered(idx, ln, now_ms())
            if self.outbound and self.outbound["sched"].complete():
                await self.events.put(("sent",))
        elif kind == K_CHUNK:
            idx = struct.unpack("<I", body[:4])[0]; payload = body[4:]
            ib = self.inbound
            if not ib or not ib["ready"]: return  # no sink yet: dropped, exactly like the Rust reader
            # hashing runs off the event loop, as FFSPKit does it off the lane's reader task
            ok = await asyncio.get_running_loop().run_in_executor(POOL, verify_chunk, ib["root"], ib["layout"], ib["cvs"], idx, payload)
            if not ok:
                raise RuntimeError("chunk %d failed verification" % idx)
            ib["buf"][idx * CHUNK_LEN: idx * CHUNK_LEN + len(payload)] = payload
            ib["have"].add(idx)
            await lane.send(K_ACK, enc_ack(ib["id"], [(idx, lane.id, min(at - ib["started"], 0xFFFFFFFF))]))
            ib["per_lane"][lane.id] = ib["per_lane"].get(lane.id, 0) + 1
            if len(ib["have"]) == ib["layout"].count:
                await self.events.put(("received",))
        elif kind == K_CONTROL:
            if body[0] >= 0x80: return  # platform opcode
            await self.on_control(parse_control(body))

    async def on_control(self, m):
        if m[0] == "invite":
            _, lane_id, medium, endpoint = m
            host, port = endpoint.rsplit(":", 1)
            r, w = await asyncio.open_connection(host, int(port))  # iOS: NWConnection on .wiredEthernet
            self.attach(lane_id, medium, r, w)
            print("phone: adopted lane", lane_id, "medium", medium, "->", endpoint)
        elif m[0] == "offer":
            _, t, entries = m
            name, length, root = entries[0]
            name = safe_name(name)
            layout = ChunkLayout(length)
            self.inbound = dict(id=t, name=name, layout=layout, root=root, cvs=[None] * layout.count, pages=set(),
                                ready=False, buf=bytearray(length), have=set(), per_lane={}, started=now_us())
            print("phone: offered", name, length)
            await self.control(enc_accept(t))  # the UI would ask first
            await self.maybe_ready()
        elif m[0] == "map":
            _, t, first, cvs = m
            ib = self.inbound
            if ib and ib["id"] == t:
                ib["cvs"][first:first + len(cvs)] = cvs; ib["pages"].add(first); await self.maybe_ready()
        elif m[0] == "accept":
            if self.outbound and self.outbound["id"] == m[1]:
                self.outbound["accepted"] = True
                for first in range(0, len(self.outbound["cvs"]), CHUNK_MAP_PAGE_LEN):
                    await self.control(enc_map(m[1], first, self.outbound["cvs"][first:first + CHUNK_MAP_PAGE_LEN]))
        elif m[0] == "ready":
            if self.outbound and self.outbound["id"] == m[1]: self.outbound["ready"] = True
        elif m[0] in ("decline", "cancel"):
            print("phone: peer ended transfer", m)

    async def maybe_ready(self):
        ib = self.inbound
        if ib["ready"]: return
        if not ib["layout"].single():
            if len(ib["pages"]) != -(-ib["layout"].count // CHUNK_MAP_PAGE_LEN): return
            if fold_root(ib["cvs"], ib["layout"]) != ib["root"]: raise RuntimeError("tree does not fold to root")
        else:
            ib["cvs"] = []
        if ib["layout"].count == 0 and ib["root"] != blake3_hash(b""):
            raise RuntimeError("an empty file must have the empty root")
        ib["ready"] = True; ib["started"] = now_us()
        await self.control(enc_ready(ib["id"]))
        if ib["layout"].count == 0:
            await self.events.put(("received",))  # nothing to wait for

    async def offer(self, transfer_id):
        payload = open(self.send_path, "rb").read()
        cvs, root = await asyncio.get_running_loop().run_in_executor(POOL, build_tree, payload)
        layout = ChunkLayout(len(payload))
        sched = Scheduler(layout)
        for lane in self.lanes.values(): sched.add_lane(lane.id, *HINTS[lane.medium])
        self.outbound = dict(id=transfer_id, payload=payload, cvs=cvs, sched=sched, accepted=False, ready=False)
        await self.control(enc_offer(transfer_id, [(os.path.basename(self.send_path), len(payload), root)]))
        while not (self.outbound["accepted"] and self.outbound["ready"]): await asyncio.sleep(0.01)
        assignments = []
        if sched.complete():
            await self.events.put(("sent",))  # an empty file: no chunks, no acks
        while not sched.complete():
            for index, lane in sched.detect_stalls(now_ms()): pass
            a = sched.next_assignment(now_ms())
            if a is None: await asyncio.sleep(0.005); continue
            index, lane_id, length, dup = a
            assignments.append(a)
            print("phone: chunk", index, "-> lane", lane_id, "dup" if dup else "", {l: (st.est.bw, st.est.rtt) for l, st in sched.lanes.items()})
            body = struct.pack("<I", index) + payload[index * CHUNK_LEN: index * CHUNK_LEN + length]
            asyncio.create_task(self.lanes[lane_id].send(K_CHUNK, body))
        return assignments

    async def pinger(self):
        while True:
            await asyncio.sleep(1)
            for lane in list(self.lanes.values()):
                if lane.ping is None:
                    lane.ping = (lane.next_nonce, now_us()); lane.next_nonce += 1
                    await lane.send(K_KEEPALIVE, enc_keepalive(lane.ping[0], False))


POOL = None


def safe_name(offered):
    """FFSPKit ReceiveFile.safeName."""
    last = offered.replace("\\", "/").split("/")[-1]
    bad = lambda c: ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F or c in "\u200e\u200f:" or 0x202A <= ord(c) <= 0x202E or 0x2066 <= ord(c) <= 0x2069
    cleaned = "".join("_" if bad(c) else c for c in last).lstrip(". \t").rstrip()
    return (cleaned or "received").encode()[:200].decode("utf-8", "ignore")


async def main():
    global POOL
    POOL = ProcessPoolExecutor(4)
    port, send_path, inbox, suite = int(sys.argv[1]), sys.argv[2], sys.argv[3], AES if sys.argv[4] == "aes" else CHACHA
    phone = Phone(suite, inbox, send_path)
    await phone.dial_first("127.0.0.1", port)
    asyncio.create_task(phone.pinger())
    await asyncio.sleep(float(os.environ.get("PHONE_CONFIRM_DELAY", "0.5")))  # the person reads the code
    await phone.confirm_link()
    while (await phone.events.get())[0] != "received": pass
    ib = phone.inbound
    os.makedirs(inbox, exist_ok=True)
    path = os.path.join(inbox, ib["name"])
    assert not os.path.exists(path), "a received file must not replace one already there"
    open(path, "wb").write(ib["buf"])
    print("phone: received", ib["name"], len(ib["buf"]), "bytes, chunks per lane", ib["per_lane"], "lanes up", sorted(phone.lanes))
    assignments = await phone.offer(1)
    while (await phone.events.get())[0] != "sent": pass
    per = {}
    for i, l, n, d in assignments: per[l] = per.get(l, 0) + 1
    print("phone: sent", len(phone.outbound["payload"]), "bytes; assignments per lane", per, "duplicates", sum(1 for a in assignments if a[3]))
    await asyncio.sleep(0.5)


asyncio.run(main())
