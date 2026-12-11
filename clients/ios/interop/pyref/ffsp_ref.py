"""Python reference for the FFSP wire format, written as a line-by-line mirror of the Swift
FFSPKit sources so that the interop test against the real Rust crate also checks the algorithms
the Swift port uses (BLAKE3 tree, Noise XX, lane key schedule, nonce layout, codecs).

Only the AEAD/X25519 primitives come from `cryptography` (CryptoKit plays that role on iOS) and
BLAKE2s from hashlib (FFSPKit carries its own BLAKE2s because CryptoKit has none).
"""
from __future__ import annotations

import hashlib
import hmac as _hmac  # noqa: F401  (Noise HMAC is built by hand below, like the Swift code)
import os
import struct

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives import serialization

MASK32 = 0xFFFFFFFF

# ---------------------------------------------------------------- BLAKE3 (mirrors BLAKE3.swift)
B3_OUT_LEN = 32
B3_BLOCK_LEN = 64
B3_CHUNK_LEN = 1024
CHUNK_START, CHUNK_END, PARENT, ROOT = 1 << 0, 1 << 1, 1 << 2, 1 << 3
KEYED_HASH, DERIVE_KEY_CONTEXT, DERIVE_KEY_MATERIAL = 1 << 4, 1 << 5, 1 << 6
B3_IV = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]
B3_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]


def _rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & MASK32


def _g(s, a, b, c, d, mx, my):
    s[a] = (s[a] + s[b] + mx) & MASK32
    s[d] = _rotr(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & MASK32
    s[b] = _rotr(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b] + my) & MASK32
    s[d] = _rotr(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & MASK32
    s[b] = _rotr(s[b] ^ s[c], 7)


def b3_compress(cv, block_words, counter, block_len, flags):
    s = list(cv) + B3_IV[:4] + [counter & MASK32, (counter >> 32) & MASK32, block_len, flags]
    m = list(block_words)
    for r in range(7):
        _g(s, 0, 4, 8, 12, m[0], m[1]); _g(s, 1, 5, 9, 13, m[2], m[3])
        _g(s, 2, 6, 10, 14, m[4], m[5]); _g(s, 3, 7, 11, 15, m[6], m[7])
        _g(s, 0, 5, 10, 15, m[8], m[9]); _g(s, 1, 6, 11, 12, m[10], m[11])
        _g(s, 2, 7, 8, 13, m[12], m[13]); _g(s, 3, 4, 9, 14, m[14], m[15])
        if r < 6:
            m = [m[B3_PERM[i]] for i in range(16)]
    for i in range(8):
        s[i] ^= s[i + 8]
        s[i + 8] ^= cv[i]
    return s


def _words(block: bytes):
    block = block + bytes(64 - len(block))
    return list(struct.unpack("<16I", block))


def _wbytes(words):
    return struct.pack("<%dI" % len(words), *words)


class _Output:
    def __init__(self, cv, block_words, counter, block_len, flags):
        self.cv, self.block_words, self.counter, self.block_len, self.flags = cv, block_words, counter, block_len, flags

    def chaining_value(self):
        return b3_compress(self.cv, self.block_words, self.counter, self.block_len, self.flags)[:8]

    def root_bytes(self, n=32):
        out = b""
        oc = 0
        while len(out) < n:
            w = b3_compress(self.cv, self.block_words, oc, self.block_len, self.flags | ROOT)
            out += _wbytes(w)
            oc += 1
        return out[:n]


class _ChunkState:
    def __init__(self, key, counter, flags):
        self.cv = list(key); self.counter = counter; self.flags = flags
        self.block = b""; self.blocks_compressed = 0

    def length(self):
        return B3_BLOCK_LEN * self.blocks_compressed + len(self.block)

    def _start(self):
        return CHUNK_START if self.blocks_compressed == 0 else 0

    def update(self, data: bytes):
        i = 0
        while i < len(data):
            if len(self.block) == B3_BLOCK_LEN:
                self.cv = b3_compress(self.cv, _words(self.block), self.counter, B3_BLOCK_LEN, self.flags | self._start())[:8]
                self.blocks_compressed += 1
                self.block = b""
            take = min(B3_BLOCK_LEN - len(self.block), len(data) - i)
            self.block += data[i:i + take]
            i += take

    def output(self):
        return _Output(self.cv, _words(self.block), self.counter, len(self.block), self.flags | self._start() | CHUNK_END)


def _parent_output(left, right, key, flags):
    return _Output(key, list(left) + list(right), 0, B3_BLOCK_LEN, PARENT | flags)


class Blake3:
    """BLAKE3 hasher with the two hazmat extras FFSP needs: an input offset and a non-root
    finalize (the chaining value of the subtree the input forms)."""

    def __init__(self, key_words=None, flags=0):
        self.key = list(key_words) if key_words else list(B3_IV)
        self.flags = flags
        self.base_counter = 0
        self.chunk = _ChunkState(self.key, 0, flags)
        self.stack = []
        self.chunks_done = 0  # counted from the offset, which FFSP keeps subtree-aligned

    @classmethod
    def keyed(cls, key: bytes):
        return cls(list(struct.unpack("<8I", key)), KEYED_HASH)

    @classmethod
    def derive_key(cls, context: str):
        ctx = cls(None, DERIVE_KEY_CONTEXT)
        ctx.update(context.encode())
        key = ctx.finalize()
        return cls(list(struct.unpack("<8I", key)), DERIVE_KEY_MATERIAL)

    def set_input_offset(self, offset: int):
        assert offset % B3_CHUNK_LEN == 0 and self.chunks_done == 0 and self.chunk.length() == 0
        self.base_counter = offset // B3_CHUNK_LEN
        self.chunk = _ChunkState(self.key, self.base_counter, self.flags)

    def _push_cv(self, cv):
        self.stack.append(cv)
        self.chunks_done += 1
        total = self.chunks_done
        while total & 1 == 0:
            right = self.stack.pop(); left = self.stack.pop()
            self.stack.append(_parent_output(left, right, self.key, self.flags).chaining_value())
            total >>= 1

    def update(self, data: bytes):
        i = 0
        while i < len(data):
            if self.chunk.length() == B3_CHUNK_LEN:
                cv = self.chunk.output().chaining_value()
                self._push_cv(cv)
                self.chunk = _ChunkState(self.key, self.base_counter + self.chunks_done, self.flags)
            take = min(B3_CHUNK_LEN - self.chunk.length(), len(data) - i)
            self.chunk.update(data[i:i + take])
            i += take
        return self

    def _final_output(self):
        out = self.chunk.output()
        for left in reversed(self.stack):
            out = _parent_output(left, out.chaining_value(), self.key, self.flags)
        return out

    def finalize(self, n=32) -> bytes:
        return self._final_output().root_bytes(n)

    def finalize_non_root(self) -> bytes:
        return _wbytes(self._final_output().chaining_value())


def blake3_hash(data: bytes) -> bytes:
    return Blake3().update(data).finalize()


def blake3_keyed(key: bytes, data: bytes) -> bytes:
    return Blake3.keyed(key).update(data).finalize()


def merge_subtrees_non_root(left: bytes, right: bytes) -> bytes:
    return _wbytes(_parent_output(struct.unpack("<8I", left), struct.unpack("<8I", right), B3_IV, 0).chaining_value())


def merge_subtrees_root(left: bytes, right: bytes) -> bytes:
    return _parent_output(struct.unpack("<8I", left), struct.unpack("<8I", right), B3_IV, 0).root_bytes()


def left_subtree_len(input_len: int) -> int:
    full_chunks = (input_len - 1) // B3_CHUNK_LEN
    p = 1
    while p * 2 <= full_chunks:
        p *= 2
    return p * B3_CHUNK_LEN


# ---------------------------------------------------------------- chunk tree (ChunkTree.swift)
CHUNK_LEN = 1 << 20
CHUNK_MAP_PAGE_LEN = 256


class ChunkLayout:
    def __init__(self, total_len):
        self.total_len = total_len
        self.count = -(-total_len // CHUNK_LEN)

    def single(self):
        return self.count <= 1

    def len_at(self, i):
        return min(CHUNK_LEN, self.total_len - i * CHUNK_LEN)


def chunk_cv(offset: int, payload: bytes) -> bytes:
    h = Blake3(); h.set_input_offset(offset); h.update(payload)
    return h.finalize_non_root()


def _fold(cvs, length, root):
    if not root and len(cvs) == 1:
        return cvs[0]
    left_len = left_subtree_len(length)
    boundary = left_len // CHUNK_LEN
    l = _fold(cvs[:boundary], left_len, False)
    r = _fold(cvs[boundary:], length - left_len, False)
    return merge_subtrees_root(l, r) if root else merge_subtrees_non_root(l, r)


def fold_root(cvs, layout: ChunkLayout) -> bytes:
    assert len(cvs) == layout.count and layout.count >= 2
    return _fold(cvs, layout.total_len, True)


def build_tree(payload: bytes):
    layout = ChunkLayout(len(payload))
    if layout.single():
        return [], blake3_hash(payload)
    cvs = [chunk_cv(i * CHUNK_LEN, payload[i * CHUNK_LEN:i * CHUNK_LEN + layout.len_at(i)]) for i in range(layout.count)]
    return cvs, fold_root(cvs, layout)


def verify_chunk(root, layout, cvs, index, payload) -> bool:
    if len(payload) != layout.len_at(index):
        return False
    if layout.single():
        return blake3_hash(payload) == root
    return chunk_cv(index * CHUNK_LEN, payload) == cvs[index]


# ---------------------------------------------------------------- BLAKE2s + Noise (Noise.swift)
def blake2s(data: bytes) -> bytes:
    return hashlib.blake2s(data).digest()


def hmac_blake2s(key: bytes, data: bytes) -> bytes:
    key = key.ljust(64, b"\0") if len(key) <= 64 else blake2s(key).ljust(64, b"\0")
    ipad = bytes(k ^ 0x36 for k in key); opad = bytes(k ^ 0x5C for k in key)
    return blake2s(opad + blake2s(ipad + data))


def noise_hkdf(ck: bytes, ikm: bytes):
    temp = hmac_blake2s(ck, ikm)
    o1 = hmac_blake2s(temp, b"\x01")
    o2 = hmac_blake2s(temp, o1 + b"\x02")
    return o1, o2


def _noise_nonce(n: int) -> bytes:
    return b"\0\0\0\0" + struct.pack("<Q", n)  # Noise ChaChaPoly: 32 zero bits, then LE64 counter


def x25519_pub(priv: X25519PrivateKey) -> bytes:
    return priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def x25519_priv_bytes(priv: X25519PrivateKey) -> bytes:
    return priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())


class NoiseXX:
    PROTOCOL = b"Noise_XX_25519_ChaChaPoly_BLAKE2s"

    def __init__(self, initiator: bool, static: X25519PrivateKey, ephemeral: X25519PrivateKey | None = None):
        self.initiator = initiator
        self.s = static
        self.e = ephemeral
        self.rs = self.re = None
        self.h = self.PROTOCOL.ljust(32, b"\0") if len(self.PROTOCOL) <= 32 else blake2s(self.PROTOCOL)
        self.ck = self.h
        self.k = None; self.n = 0
        self.mix_hash(b"")  # empty prologue
        self.step = 0

    def mix_hash(self, data):
        self.h = blake2s(self.h + data)

    def mix_key(self, ikm):
        self.ck, temp = noise_hkdf(self.ck, ikm)
        self.k, self.n = temp, 0

    def enc_hash(self, pt):
        if self.k is None:
            ct = pt
        else:
            ct = ChaCha20Poly1305(self.k).encrypt(_noise_nonce(self.n), pt, self.h); self.n += 1
        self.mix_hash(ct)
        return ct

    def dec_hash(self, ct):
        if self.k is None:
            pt = ct
        else:
            pt = ChaCha20Poly1305(self.k).decrypt(_noise_nonce(self.n), ct, self.h); self.n += 1
        self.mix_hash(ct)
        return pt

    @staticmethod
    def dh(priv, pub_bytes):
        return priv.exchange(X25519PublicKey.from_public_bytes(pub_bytes))

    def is_my_turn(self):
        return (self.step % 2 == 0) == self.initiator

    def finished(self):
        return self.step == 3

    def write_message(self) -> bytes:
        out = b""
        if self.step == 0:  # -> e
            self.e = self.e or X25519PrivateKey.generate()
            ep = x25519_pub(self.e); out += ep; self.mix_hash(ep)
        elif self.step == 1:  # <- e, ee, s, es
            self.e = self.e or X25519PrivateKey.generate()
            ep = x25519_pub(self.e); out += ep; self.mix_hash(ep)
            self.mix_key(self.dh(self.e, self.re))
            out += self.enc_hash(x25519_pub(self.s))
            self.mix_key(self.dh(self.s, self.re))
        elif self.step == 2:  # -> s, se
            out += self.enc_hash(x25519_pub(self.s))
            self.mix_key(self.dh(self.s, self.re))
        out += self.enc_hash(b"")
        self.step += 1
        return out

    def read_message(self, msg: bytes):
        i = 0
        if self.step == 0:
            self.re = msg[:32]; self.mix_hash(self.re); i = 32
        elif self.step == 1:
            self.re = msg[:32]; self.mix_hash(self.re); i = 32
            self.mix_key(self.dh(self.e, self.re))
            self.rs = self.dec_hash(msg[i:i + 48]); i += 48
            self.mix_key(self.dh(self.e, self.rs))
        elif self.step == 2:
            self.rs = self.dec_hash(msg[i:i + 48]); i += 48
            self.mix_key(self.dh(self.e, self.rs))
        payload = self.dec_hash(msg[i:])
        assert payload == b""
        self.step += 1

    def split(self):
        return noise_hkdf(self.ck, b"")


SESSION_SECRET_CONTEXT = "crownos.ffsp.v1 session secret"
LINK_SECRET_CONTEXT = "crownos.ffsp.v1 link secret"
LANE_KEY_CONTEXT = "crownos.ffsp.v1 lane key"
DEVICE_ID_CONTEXT = "crownos.ffsp.v1.device-id"
INITIATOR, RESPONDER = 1, 2


def handshake_outcome(hs: NoiseXX, pairing=True):
    k1, k2 = hs.split()
    session = Blake3.derive_key(SESSION_SECRET_CONTEXT).update(k1 + k2 + hs.h).finalize()
    link = Blake3.derive_key(LINK_SECRET_CONTEXT).update(k1 + k2).finalize() if pairing else None
    return session, link


def lane_key(session_secret: bytes, direction: int, lane: int) -> bytes:
    return Blake3.derive_key(LANE_KEY_CONTEXT).update(session_secret + bytes([direction]) + struct.pack("<H", lane)).finalize()


def device_id(public_key: bytes) -> bytes:
    return Blake3.derive_key(DEVICE_ID_CONTEXT).update(public_key).finalize()


def verification_code(transcript: bytes) -> int:
    return struct.unpack("<I", blake3_keyed(bytes(32), transcript)[:4])[0] % 1_000_000


# ---------------------------------------------------------------- frames (Wire.swift, LaneCipher.swift)
HEADER_LEN, TAG_LEN = 8, 16
K_HANDSHAKE, K_CONTROL, K_CHUNK, K_ACK, K_REPORT, K_KEEPALIVE = 1, 2, 3, 4, 5, 6
AES, CHACHA = 2, 1


def header_bytes(kind, lane, seq, body_len) -> bytes:
    assert body_len <= 0xFFFFFF
    return struct.pack("<I", body_len)[:3] + bytes([kind]) + struct.pack("<HH", lane, seq & 0xFFFF)


def parse_header(b: bytes):
    body_len = b[0] | (b[1] << 8) | (b[2] << 16)
    kind = b[3]
    if not 1 <= kind <= 6:
        raise ValueError("unknown frame kind %d" % kind)
    lane, seq = struct.unpack("<HH", b[4:8])
    return body_len, kind, lane, seq


class LaneCipher:
    def __init__(self, suite, key, lane):
        self.aead = AESGCM(key) if suite == AES else ChaCha20Poly1305(key)
        self.lane = lane; self.counter = 0

    def nonce(self):
        return struct.pack("<Q", self.counter) + b"\0\0\0\0"  # LE64 counter, then 4 zero bytes

    def seal(self, kind, body: bytes) -> bytes:
        header = header_bytes(kind, self.lane, self.counter & 0xFFFF, len(body))
        sealed = self.aead.encrypt(self.nonce(), body, header)
        self.counter += 1
        return header + sealed

    def open(self, header: bytes, sealed: bytes) -> bytes:
        body_len, kind, lane, seq = parse_header(header)
        if seq != self.counter & 0xFFFF:
            raise ValueError("sequence desync: expected %d got %d" % (self.counter & 0xFFFF, seq))
        if len(sealed) != body_len + TAG_LEN:
            raise ValueError("missing tag")
        body = self.aead.decrypt(self.nonce(), sealed, header)
        self.counter += 1
        return body


# ---------------------------------------------------------------- control codecs (Control.swift)
OP_OFFER, OP_ACCEPT, OP_DECLINE, OP_CANCEL, OP_MAP, OP_INVITE, OP_MARK, OP_READY = range(1, 9)


def w_str(s: str) -> bytes:
    b = s.encode(); return struct.pack("<H", len(b)) + b


class Reader:
    def __init__(self, b): self.b, self.i = b, 0
    def take(self, n):
        if self.i + n > len(self.b): raise ValueError("truncated")
        v = self.b[self.i:self.i + n]; self.i += n; return v
    def u8(self): return self.take(1)[0]
    def u16(self): return struct.unpack("<H", self.take(2))[0]
    def u32(self): return struct.unpack("<I", self.take(4))[0]
    def u64(self): return struct.unpack("<Q", self.take(8))[0]
    def string(self): return self.take(self.u16()).decode()
    def done(self): return self.i == len(self.b)


def enc_offer(t, entries):
    out = bytes([OP_OFFER]) + struct.pack("<II", t, len(entries))
    for name, length, root in entries:
        out += w_str(name) + struct.pack("<Q", length) + root
    return out


def enc_accept(t, resume: bytes | None = None):
    return bytes([OP_ACCEPT]) + struct.pack("<I", t) + (b"\x01" + resume if resume is not None else b"\x00")


def enc_end(op, t, reason): return bytes([op]) + struct.pack("<IB", t, reason)


def enc_map(t, first, cvs): return bytes([OP_MAP]) + struct.pack("<III", t, first, len(cvs)) + b"".join(cvs)


def enc_invite(lane, medium, endpoint): return bytes([OP_INVITE]) + struct.pack("<HB", lane, medium) + w_str(endpoint)


def enc_mark(label): return bytes([OP_MARK]) + w_str(label)


def enc_ready(t): return bytes([OP_READY]) + struct.pack("<I", t)


def enc_ack(t, deliveries):
    return struct.pack("<IH", t, len(deliveries)) + b"".join(struct.pack("<IHI", i, l, at) for i, l, at in deliveries)


def enc_keepalive(nonce, echo): return struct.pack("<QB", nonce, 1 if echo else 0)


def enc_lane_report(bw, rtt, by, ch): return struct.pack("<IIQI", bw, rtt, by, ch)


def enc_bitmap(count, present):
    words = [0] * (-(-count // 64))
    for i in present: words[i // 64] |= 1 << (i % 64)
    return b"".join(struct.pack("<Q", w) for w in words)


def parse_control(b: bytes):
    r = Reader(b); op = r.u8()
    if op == OP_OFFER:
        t = r.u32(); n = r.u32(); entries = []
        for _ in range(n): entries.append((r.string(), r.u64(), r.take(32)))
        m = ("offer", t, entries)
    elif op == OP_ACCEPT:
        t = r.u32(); flag = r.u8(); rest = r.take(len(b) - r.i) if flag else None
        m = ("accept", t, rest)
    elif op in (OP_DECLINE, OP_CANCEL):
        m = ("decline" if op == OP_DECLINE else "cancel", r.u32(), r.u8())
    elif op == OP_MAP:
        t = r.u32(); first = r.u32(); n = r.u32(); m = ("map", t, first, [r.take(32) for _ in range(n)])
    elif op == OP_INVITE:
        m = ("invite", r.u16(), r.u8(), r.string())
    elif op == OP_MARK:
        m = ("mark", r.string())
    elif op == OP_READY:
        m = ("ready", r.u32())
    else:
        raise ValueError("unknown opcode %d" % op)
    if not r.done(): raise ValueError("trailing bytes")
    return m


# ---------------------------------------------------------------- discovery (Discovery.swift)
def ephemeral_id(link_secret: bytes, epoch: int) -> bytes:
    return blake3_keyed(link_secret, struct.pack("<Q", epoch))[:16]


def advertisement(device_class, eid, epoch, caps) -> bytes:
    return bytes([1, device_class]) + eid + bytes([epoch & 0xFF]) + struct.pack("<H", caps) + b"\0\0\0"
