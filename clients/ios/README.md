# CrownLink for iOS: FFSPKit prototype

A Swift 5.9/6 + SwiftUI client for CrownOS's FFSP protocol. It is written to match fileshare-linux
byte for byte, including the link confirmation and receive checks this repo now enforces: a new
computer is trusted only after the person compares the six-digit code, a remembered computer must
keep its key, an incoming file is taken only after the person accepts it, and a received file
never replaces one already on the phone.

| Path | What it is |
|---|---|
| `SPEC.md` | The wire spec extracted from the Rust code: frames, Noise XX, key schedule, nonces, control messages, chunk tree, acks, the ECF scheduler, discovery, and the protocol gaps an iOS client hits |
| `Sources/FFSPKit/` | The protocol library (Swift package, iOS 17 / macOS 14) |
| `App/CrownLink/` | SwiftUI app sources and the Info.plist keys to merge |
| `Tests/FFSPKitTests/` | XCTest against vectors printed by the real Rust crates (ffsp-protocol, blake3, snow) |
| `LINUX_IPHETH_GUIDE.md` | Arch and Aurora setup for iPhone USB tethering (usbmuxd, ipheth, NetworkManager/networkd, firewall) |
| `interop/` | The sandbox checks: Rust vector and peer harness, Python mirror of FFSPKit, and the live test script |

## Status

* **Not compiled.** This sandbox has no Swift toolchain. The sources pass a tree-sitter-swift
  parse, and the code was reviewed by hand for type errors. Expect a few small compile fixes on
  the first Xcode build, then run `swift test`.
* The **algorithms are verified**. `interop/pyref/ffsp_ref.py` mirrors FFSPKit function for
  function. It matches all 80 Rust vectors and snow's Noise transcript. Its phone peer completed
  two-lane transfers in both directions against the real Rust engine, with byte-identical files.
* Not tested on an iPhone. The parts that are inferred, not verified, are listed in the guide
  and in the comments of `Transport.swift`.

## FFSPKit files

| File | Contents |
|---|---|
| `Wire.swift` | 8-byte LE frame header, frame kinds, constants, `Medium`, `Capabilities` |
| `Control.swift` | All control opcodes, ResumeState bitmap, ChunkFrame, ChunkAck, KeepAlive, LaneReport |
| `BLAKE3.swift` | BLAKE3 with input offset, non-root finalize and subtree merge (CryptoKit has none) |
| `BLAKE2s.swift` | BLAKE2s-256 and HMAC for Noise |
| `Noise.swift` | Noise_XX_25519_ChaChaPoly_BLAKE2s, both roles, on CryptoKit Curve25519 + ChaChaPoly |
| `KeySchedule.swift` | Session and link secrets, per-direction lane keys, device id, 6-digit code |
| `LaneCipher.swift` | AES-256-GCM / ChaCha20-Poly1305 lanes, nonce `LE64(counter) ‖ 0000`, handshake frames |
| `ChunkTree.swift` | 1 MiB chunk CVs, tree fold to the root, per-chunk verification |
| `Scheduler.swift` | Earliest Completion First striping, in-flight caps, stalls, tail duplication |
| `Transport.swift` | NWConnection lanes pinned to `.wifi` or `.wiredEthernet`, with a hotspot-bridge fallback |
| `PeerEngine.swift` | The session actor: dial, handshake (responder), lane invites, send and receive, keepalive |
| `Discovery.swift`, `BeaconScanner.swift` | 0xFCF1 beacon parsing, ephemeral ids, CoreBluetooth scanner (no GATT exists) |
| `PeerStore.swift` | Keychain identity and paired computers |

## Building the app

1. In Xcode, make a new iOS App target named CrownLink (iOS 17+), then add this folder as a local
   package and link `FFSPKit`.
2. Replace the template's Swift files with `App/CrownLink/*.swift`. Merge the keys from
   `App/CrownLink/Info.plist` into the target's Info (Local Network, Bonjour
   `_crowncrate._tcp`, Bluetooth).
3. On the computer: `fileshare-linux --mediums wifi,usbnet receive` (see the guide). In the app,
   enter the computer's Wi-Fi address and tap Connect.

## Re-running the checks

```sh
cd interop/harness && cargo run --release --bin vectors > ../vectors.txt
cargo run --release --bin noise_check
python3 -I ../pyref/test_vectors.py ../vectors.txt ../pyref
cargo build --release && ../run/go.sh <file-from-linux> <file-from-phone> aes
```

`harness/Cargo.toml` builds against this repository. The Python mirror needs `cryptography`.
`PHONE_CONFIRM_DELAY=3 ../run/go.sh …` makes the phone confirm the link after Linux does, which
exercises the held control messages.
