# FFSP wire specification (as implemented)

Extracted from the code, not from documentation:

| Repository | Commit |
|---|---|
| Crown-OS/ffsp-protocol | `e214fae` |
| Crown-OS/fileshare-linux | `3fd9b8f` |
| Crown-OS/crownlink-android | `494486b` |

Every byte layout below was checked against the Rust crate. `interop/harness` prints vectors from
`ffsp-protocol`, `blake3` and `snow`. `interop/pyref` is a Python mirror of the Swift code. It
matches all 80 vectors and the snow Noise transcript. It also completed real two-lane transfers in
both directions against the Rust engine (see "Verification" at the end).

All integers are **little-endian**. There is no big-endian field anywhere in the protocol.

---

## 1. Transport and roles

* A **lane** is one byte stream (TCP, Android AOA bulk endpoints, or Bluetooth Classic RFCOMM)
  carrying frames back to back. Frames are self-delimiting, so there is no extra length prefix.
* fileshare-linux is **always the session initiator**. It listens on TCP **7423**
  (`--port`, bound to the address of `net::preferred_interface()`, wireless first). The phone
  dials, and Linux writes Noise message 1.
* The initiator is the only side that allocates lane ids (`LaneRegistry`, starting at 1, never
  reissued).
* `ProtocolVersion = 1`.

## 2. Frame header (8 bytes)

```
offset size field
0      3    body_len    u24 LE, 0 ..= 0xFF_FFFF, excludes the 16-byte tag
3      1    kind        FrameKind
4      2    lane        u16 LE (0 = handshake, data lanes start at 1)
6      2    seq         u16 LE = low 16 bits of the lane's AEAD counter
8      n    body        ciphertext of the frame body
8+n    16   tag         AEAD tag
```

The 8 header bytes are both the stream length prefix and the AEAD **associated data**. On
receive, `seq` must equal `counter & 0xFFFF`. It is only a desync check: the nonce uses the full
64-bit counter.

| kind | name | body |
|---|---|---|
| 0 | (unassigned, rejected) | |
| 1 | Handshake | Noise message, **not** encrypted by the lane |
| 2 | Control | opcode byte + fields (section 6) |
| 3 | Chunk | `u32 index` + chunk bytes |
| 4 | ChunkAck | section 7 |
| 5 | LaneReport | 20 bytes (parsed by Rust, never sent) |
| 6 | KeepAlive | `u64 nonce` + `u8 is_echo` |

Example: `0400100302003412` is a Chunk frame header for lane 2, seq 0x1234, body length 1 MiB + 4.

## 3. Handshake: Noise_XX_25519_ChaChaPoly_BLAKE2s

* Pattern **XX**, empty prologue, empty payloads. A handshake message that carries a payload is
  rejected. The engine always passes "no known peer key",
  so it uses XX even when it reconnects to a paired device. An IK name
  (`Noise_IK_25519_ChaChaPoly_BLAKE2s`) is defined for reconnects but never used.
* Message sizes: msg1 = 32 (`e`), msg2 = 96 (`e, ee, s, es`), msg3 = 64 (`s, se`).
* Each message travels in a Handshake frame: kind 1, lane 0, `seq` counted per sender from 0
  (Linux sends seq 0 and 1, the phone sends seq 0). The body is the Noise message, then **16 zero
  bytes** where a tag would be. `body_len` does not count them.

  ```
  20 00 00 01 00 00 00 00 | 32-byte e | 00 x16          <- Linux msg1
  60 00 00 01 00 00 00 00 | 96 bytes  | 00 x16          <- phone msg2
  40 00 00 01 00 00 01 00 | 64 bytes  | 00 x16          <- Linux msg3
  ```
* Noise's ChaChaPoly nonce = `00 00 00 00 || LE64(n)`, HKDF with HMAC-BLAKE2s (64-byte block).
* After msg3 the **same connection becomes lane 1** (`FIRST_LANE`).

### Confirming a new device

* A device either end has never linked with is **not trusted until a person compares the
  six-digit code** (`VerificationCode`, from the handshake hash) on both screens and says yes on
  each. ffsp-protocol emits `LinkRequested { device, code }` and waits for
  `ConfirmLink { peer, accepted }` (`LinkPolicy::Confirm`, the default). `LinkPolicy::AcceptAll`
  keeps the old behaviour for a host that has no person to ask.
* Until confirmed, each end answers KeepAlives so the lane stays up, **holds** up to 16 control
  messages and replays them once confirmed, and drops chunks, acks and lane reports. Nothing is
  stored until the person says yes; a refusal closes the session and stores nothing.
* An unanswered request is refused after two minutes. A handshake has ten seconds to finish, and
  at most eight run at once.
* A remembered device must present the same static key; a different key is refused, not
  silently re-paired. FFSPKit checks this when dialing a remembered computer.

## 4. Key schedule

`(k1, k2)` = raw Noise split (snow `dangerously_get_raw_split`, the same order on both sides).
`h` = handshake hash. All derivations are BLAKE3 `derive_key(context, material)`:

| value | context | material |
|---|---|---|
| session secret | `crownos.ffsp.v1 session secret` | `k1 ‖ k2 ‖ h` |
| link secret (pairing only) | `crownos.ffsp.v1 link secret` | `k1 ‖ k2` |
| lane key | `crownos.ffsp.v1 lane key` | `session ‖ direction(u8) ‖ lane(u16 LE)` |
| device id | `crownos.ffsp.v1.device-id` | static X25519 public key |

* `direction`: Initiator = 1 (Linux), Responder = 2 (phone). A side **seals with its own
  direction and opens with the peer's**.
* Verification code shown to the user: `u32_le(BLAKE3_keyed(key = 32 zero bytes, h)[0..4]) %
  1_000_000`, printed as 6 digits. (The fileshare-linux rig accepts the link automatically.)

## 5. Lane AEAD

* Suite 1 = ChaCha20-Poly1305, suite 2 = AES-256-GCM, 32-byte lane key.
* **Nonce = `LE64(counter) ‖ 00 00 00 00`.** This is the opposite of Noise's layout.
* One counter per lane per direction. It starts at 0 when the lane is keyed, increments per
  frame and never wraps. A failed tag closes the lane.
* Every lane joined by invite starts at counter 0 under its own lane key. There is **no second
  handshake** on joined lanes.

Example (AES-256-GCM, lane 1, counter 0, KeepAlive ping with nonce 0x0102030405060708, keys from
the vectors file):
`09000006 01000000 8395719308ce1e572d0f3b3aadee890353187b77db6252348e`.

## 6. Control messages (frame kind 2)

Strings are `u16 LE byte length ‖ UTF-8`. Trailing bytes are an error. Opcodes `0x80..=0xFF`
belong to the platform and are passed through.

| op | name | fields |
|---|---|---|
| 1 | TransferOffer | `u32 transfer, u32 count (≤1024), count × (str name, u64 len, [32] root)` |
| 2 | TransferAccept | `u32 transfer, u8 has_resume, [ResumeState]` |
| 3 | TransferDecline | `u32 transfer, u8 reason` |
| 4 | TransferCancel | `u32 transfer, u8 reason` |
| 5 | ChunkMap | `u32 transfer, u32 first, u32 count (≤256), count × [32] CV` |
| 6 | LaneInvite | `u16 lane, u8 medium, str endpoint` |
| 7 | BenchmarkMark | `str label` |
| 8 | TransferReady | `u32 transfer` |

* `ResumeState` = `[32] root, u64 total_len, ceil(chunks/64) × u64 LE bitmap words` (the exact
  word count is enforced).
* `reason`: 1 UserRejected, 2 NotEnoughSpace, 3 Unsupported, 4 Busy, 5 UserCancelled, 6 Failed.
* `medium`: 1 Loopback, 2 WifiInfra, 3 WifiDirect, 4 UsbAccessory, 5 BluetoothLe,
  6 BluetoothClassic.
* LaneInvite example: `06 0200 04 1000 "172.20.10.2:7424"` invites lane 2 as UsbAccessory at that
  address.
* Control rides the lane with the **lowest RTT** that can carry control.

## 7. Chunks, hashing and acks

* `CHUNK_LEN = 1 MiB` (1024 BLAKE3 chunks, so each transfer chunk is a whole BLAKE3 subtree).
  The last chunk is shorter. A transfer carries one file.
* Chunk CV = BLAKE3 **subtree chaining value** of the chunk bytes hashed at input offset
  `index × 1 MiB` (`hazmat::set_input_offset` + `finalize_non_root`).
* Root = the CVs folded up the BLAKE3 tree (split at `left_subtree_len`, `merge_subtrees_root` at
  the top). It equals `blake3::hash(file)`.
* A **single-chunk file (≤ 1 MiB) sends no CVs**. The chunk is checked against the root directly.
* Chunk frame body: `u32 index ‖ bytes`.
* ChunkAck body (frame kind 4, not a control opcode):
  `u32 transfer, u16 count, count × (u32 index, u16 lane_it_arrived_on, u32 arrived_at_micros)`.
  `arrived_at_micros` counts from the start of the transfer at the receiver and saturates.
  The receiver acks **every chunk, on the lane that carried it**. The lane id in the ack is what
  the sender's scheduler credits.
* KeepAlive: each side pings every lane every **1 s** (one ping outstanding per lane). The peer
  echoes the nonce with `is_echo = 1`. The round trip feeds that lane's RTT estimate.

### Transfer sequence

```
sender                          receiver
TransferOffer  ───────────────▶
               ◀─────────────── TransferAccept
ChunkMap × ceil(n/256) ───────▶  (checks fold(CVs) == root)
               ◀─────────────── TransferReady
Chunk frames, striped (ECF) ──▶  check CV, write at index × 1 MiB
               ◀─────────────── ChunkAck per chunk, on its lane
```

* Chunks that arrive before Ready have no sink and are dropped. A chunk that fails its CV check
  closes its lane.
* **Nothing touches the receiver's disk before Accept.** An offer is checked (one transfer at a
  time, else Busy; larger than the receive cap, else NotEnoughSpace) and shown to the person.
  On Accept the bytes go to a hidden part file that only this transfer created; when the last
  chunk verifies it is moved into place under the offered name reduced to one safe component, or
  `name (n).ext` if that is taken. It never replaces or writes through an existing file.
* The receiver sends TransferReady only after it has accepted, for every file size. (Earlier
  ffsp-protocol sent Ready for a single-chunk file as soon as the offer arrived.)
* An **empty file** has no chunks: the receiver checks the root is BLAKE3 of nothing, sends Ready
  and completes; the sender completes on Ready.
* A ChunkMap page must start on a page boundary and be exactly as long as that page of the tree.

## 8. Earliest Completion First scheduler

From `transfer/scheduler.rs`, `assignment.rs` and `estimator.rs` (ported in `Scheduler.swift`):

* `drain(bytes) = bytes × 8000 / kbps` µs. `completion(lane, len) = drain(queued + len) + rtt/2`.
* The next chunk is the first requeued chunk, else the next unsent one. It goes to the
  **eligible lane with the earliest completion** (ties go to the lower lane id). A lane is
  eligible if it is the **fastest** lane (highest kbps, ties to the lower id), or if it would
  finish this chunk no later than the fastest lane would finish the whole remaining backlog
  (`backlog chunks × 1 MiB`).
* In-flight cap per lane: **1 until the lane has a measurement**, then `ceil(kbps / 64000)`
  clamped to `[1, 4]`.
* Service time runs from `max(sent_at, lane idle_since)`. Estimates use an EWMA with weight 1/4.
  The first measurement replaces the hint.
* Stall deadline = `sent + drain(ahead)/1000 + max(3 × drain(len)/1000, 1000)` ms. A stall caps the
  lane estimate at `(ahead + len) × 8000 / elapsed` and requeues the chunk first.
* **Tail duplication**: when remaining chunks ≤ 2 × working lanes, an in-flight chunk (oldest
  first) is copied to a lane that would finish it **strictly before** its holder. The first ack
  wins, and the other copies are retired.
* Starting hints (kbps / RTT µs): Wi-Fi 400000 / 4000, USB 280000 / 500, BLE 400 / 60000 (control
  only, 4 KiB frames), Bluetooth Classic 1600 / 30000. Bulk frame ceiling 4 MiB. The pump ticks
  every 100 ms.
* Lanes in the same **radio group** contend (Wi-Fi with Wi-Fi Direct, BT with BT, USB with USB),
  and only one lane per group carries bulk data. The group comes from the **channel's**
  `LaneProfile`, not from the invite's medium. That is why fileshare-linux's `usbnet` medium gives the
  IP-over-USB listener the `USB_ACCESSORY` profile.
* `MarginalContributionProbe` (park a lane that adds less than 5%) exists but is not wired into
  the runtime.

## 9. Discovery and Bluetooth

**There are no BLE GATT services or characteristics in FFSP.** Nothing connects over BLE, and
nothing is read or written. You can search ffsp-protocol, fileshare-linux and crownlink-android:
the only BLE use is a legacy **advertisement** with Service Data under the 16-bit UUID
**0xFCF1** (`0000FCF1-0000-1000-8000-00805F9B34FB`), AD type 0x16:

```
0   1   version = 1
1   1   device class (1 laptop, 2 desktop, 3 phone, 4 tablet)
2   16  ephemeral id = BLAKE3_keyed(link_secret, LE64(epoch))[0..16]
18  1   epoch low byte, epoch = unix_seconds / 900
19  2   capabilities u16 LE
21  3   reserved zero
```

Capabilities: bit0 WIFI_INFRA, bit1 WIFI_DIRECT, bit2 BLUETOOTH_LE, bit3 BLUETOOTH_CLASSIC,
bit4 USB_ACCESSORY, bit5 AES_HARDWARE.

* mDNS: `_crowncrate._tcp` with TXT `d=<hex of the same 24 bytes>`, `p=<port>`.
* The Bluetooth **bulk lane** is Bluetooth Classic RFCOMM (SDP UUID `0000FCF1-…`). iOS apps
  cannot open RFCOMM, so an iPhone can never use fileshare-linux's `bluetooth` medium.
* crownlink-android also uses `0000fcf2-…` ("LLTS_SERVICE"). That is a separate protocol and not
  part of FFSP.
* fileshare-linux 3fd9b8f contains `BleBeacon` and `MdnsBeacon` but **never starts them**, so
  first contact with an iPhone is by IP address and port.
* iOS can scan for the beacon (`BeaconScanner.swift`) but cannot transmit one:
  `CBPeripheralManager` will not advertise service data. A future BLE lane for iOS would have to
  be L2CAP CoC, which is not in the protocol.

## 10. Known protocol gaps that affect an iOS client

1. **No cipher-suite negotiation.** Each side picks AES-256-GCM if it thinks both sides
   accelerate AES. `Session::new` takes the remote capabilities from the stored link record,
   which stores *local* capabilities, or from local config on first contact. So each side
   effectively decides from its own AES-NI bit. A Linux box with AES-NI uses AES-256-GCM, and one
   without uses ChaCha20-Poly1305. FFSPKit defaults to `SuitePolicy.detectFromPeer`: it reads
   the first sealed frame on lane 1 and keeps whichever suite opens it. Linux pings every lane
   within a second and sends its invites right away, so that frame always comes.
2. **Phone can't initiate lanes.** Lane ids come from the initiator only, and fileshare-linux is
   always the initiator. The phone can only join lanes Linux invites.
3. **No IP-over-USB lane in stock fileshare-linux.** Its `usb` medium is Android Open Accessory
   (vendor 18d1:2d00 via `nusb`), which an iPhone cannot speak. An iPhone's USB tether (ipheth)
   appears in `net::enumerate()` as just another interface. fileshare-linux's `usbnet` medium (branch fix/consent-and-hardening) adds one.
4. Its default `--mediums bluetooth,wifi,usb` starts with RFCOMM. For an iPhone, Wi-Fi has to be
   first.

## 11. Verification run in this sandbox

* `cargo test` in ffsp-protocol with the consent and hardening changes: 203 unit tests, 5
  end-to-end tests and 11 hostile-peer tests pass.
* `phone_peer.py` (updated to mirror FFSPKit's confirmation, held control and empty-file
  handling) against `linux_peer` built on the changed engine, which answers `LinkRequested`
  with `ConfirmLink`: a 3.5 MB file to the phone and a 2.6 MB file back, then empty files both
  ways, with the phone confirming before and after Linux. All byte-identical.
* `interop/harness` → `vectors.txt` (80 values) and `noise_check` (snow transcript).
* `interop/pyref/test_vectors.py`: 80 of 80 values match.
* `interop/pyref/phone_peer.py` against `interop/harness` `linux_peer` (the real Rust engine as
  initiator, Wi-Fi lane + invited USB-profile lane on loopback). It ran the Noise XX handshake,
  suite AES-256-GCM, adopted lane 2, received a 3 MiB + 12345 B file over both lanes, then sent a
  2 MiB + 777 B file striped by the ECF scheduler (including a tail duplicate). Both files were
  byte-identical after transfer. It repeated the run with single-chunk files (70000 B and 5000 B).
* fileshare-linux's `usbnet` medium: `cargo build`, `cargo clippy` and `cargo test` are clean,
  built with the real crownui UI crate.
* The Swift sources were syntax-checked with tree-sitter-swift. **They were not compiled.** This
  sandbox has no Swift toolchain, and download.swift.org is blocked here. Run `swift test` on a
  Mac first.
