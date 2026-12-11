"""Checks the Python mirror of FFSPKit against vectors printed by the real Rust crate."""
import struct, sys
sys.path.insert(0, sys.argv[2])
from ffsp_ref import *

V = dict(l.strip().split("=", 1) for l in open(sys.argv[1]) if "=" in l)
inp = lambda n: bytes(i % 251 for i in range(n))
fails = 0
def check(name, got):
    global fails
    want = V[name]
    if got != want:
        fails += 1; print("FAIL", name, "\n  got ", got, "\n  want", want)
H = lambda b: b.hex()
for k in [k for k in V if k.startswith("blake3.hash.")]:
    n = int(k.split(".")[-1]); d = inp(n)
    check(k, H(blake3_hash(d)))
    check(f"blake3.keyed.{n}", H(blake3_keyed(bytes([7]) * 32, d)))
    check(f"blake3.derive.{n}", H(Blake3.derive_key("crownos.ffsp.v1 test context").update(d).finalize()))
payload = inp(3 * (1 << 20) + 12345)
cvs, root = build_tree(payload)
for i, cv in enumerate(cvs): check(f"tree.cv.{i}", H(cv))
check("tree.root", H(root))
h = Blake3(); h.set_input_offset(1 << 20); h.update(bytes([1, 2, 3])); check("tree.cv_small_at_1mib", H(h.finalize_non_root()))
check("tree.merge_non_root", H(merge_subtrees_non_root(bytes([1]) * 32, bytes([2]) * 32)))
check("tree.merge_root", H(merge_subtrees_root(bytes([1]) * 32, bytes([2]) * 32)))
secret = bytes(range(32))
for dn, d in (("initiator", INITIATOR), ("responder", RESPONDER)):
    for lane in (1, 2, 513): check(f"lane_key.{dn}.{lane}", H(lane_key(secret, d, lane)))
check("device_id", H(device_id(bytes((i * 3) & 255 for i in range(32)))))
check("verification_code", "%06d" % verification_code(bytes(255 - i for i in range(32))))
for sn, suite in (("aes", AES), ("chacha", CHACHA)):
    c = LaneCipher(suite, lane_key(secret, RESPONDER, 1), 1)
    for n in range(3): check(f"frame.{sn}.{n}", H(c.seal(K_KEEPALIVE, enc_keepalive(0x0102030405060708 + n, False))))
    # and open what Rust sealed
    o = LaneCipher(suite, lane_key(secret, RESPONDER, 1), 1)
    for n in range(3):
        f = bytes.fromhex(V[f"frame.{sn}.{n}"]); assert o.open(f[:8], f[8:]) == enc_keepalive(0x0102030405060708 + n, False)
check("ctl.offer", H(enc_offer(7, [("photo.heic", len(payload), root)])))
check("ctl.accept", H(enc_accept(7)))
bm = enc_bitmap(70, [0, 65])
check("ctl.accept_resume", H(enc_accept(7, blake3_hash(b"x") + struct.pack("<Q", 70 << 20) + bm)))
check("ctl.decline", H(enc_end(OP_DECLINE, 7, 4)))
check("ctl.cancel", H(enc_end(OP_CANCEL, 7, 5)))
check("ctl.chunkmap.0", H(enc_map(7, 0, cvs)))
check("ctl.invite", H(enc_invite(2, 4, "172.20.10.2:7424")))
check("ctl.mark", H(enc_mark("wifi+usb")))
check("ctl.ready", H(enc_ready(7)))
check("ack", H(enc_ack(7, [(3, 2, 123456), (0, 1, 7)])))
check("keepalive.echo", H(enc_keepalive(42, True)))
check("lane_report", H(enc_lane_report(400000, 4000, 1 << 33, 9)))
check("header", H(header_bytes(K_CHUNK, 2, 0x1234, (1 << 20) + 4)))
ep = int(V["epoch"]); eid = ephemeral_id(bytes([9]) * 32, ep)
check("ephemeral_id", H(eid))
check("advertisement", H(advertisement(1, eid, ep, (1 << 0) | (1 << 3) | (1 << 5))))
for k in V:
    if k.startswith("ctl.") : parse_control(bytes.fromhex(V[k]))
print("vectors checked:", len(V), "failures:", fails)
sys.exit(1 if fails else 0)
