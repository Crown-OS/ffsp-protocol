//! Prints reference vectors computed by the real ffsp-protocol crate, one `key=hex` per line.
use blake3::hazmat::{HasherExt, Mode, merge_subtrees_non_root, merge_subtrees_root};
use ffsp_protocol::control::*;
use ffsp_protocol::crypto::{CipherSuite, Direction, LaneCipher, SessionSecret};
use ffsp_protocol::device::{Capabilities, DeviceClass, DeviceId};
use ffsp_protocol::discovery::{Advertisement, Epoch, ephemeral_id};
use ffsp_protocol::link::{LinkSecret, VerificationCode};
use ffsp_protocol::medium::Medium;
use ffsp_protocol::transfer::*;
use ffsp_protocol::wire::*;

fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }
fn input(len: usize) -> Vec<u8> { (0..len).map(|i| (i % 251) as u8).collect() }

fn main() {
    // BLAKE3 basics (official test-vector input pattern)
    for len in [0usize, 1, 63, 64, 65, 1023, 1024, 1025, 2048, 3073, 8193, 1 << 20, (1 << 20) + 1, 3 * (1 << 20) + 12345] {
        let data = input(len);
        println!("blake3.hash.{len}={}", hex(blake3::hash(&data).as_bytes()));
        let key = [7u8; 32];
        println!("blake3.keyed.{len}={}", hex(blake3::keyed_hash(&key, &data).as_bytes()));
        let mut d = blake3::Hasher::new_derive_key("crownos.ffsp.v1 test context");
        d.update(&data);
        println!("blake3.derive.{len}={}", hex(d.finalize().as_bytes()));
    }
    // Chunk chaining values at offsets, and fold
    let payload = input(3 * (1 << 20) + 12345);
    let layout = ChunkLayout::new(payload.len() as u64).unwrap();
    let cvs = chaining_values_of(&payload, &layout).unwrap();
    for (i, cv) in cvs.iter().enumerate() { println!("tree.cv.{i}={}", hex(cv)); }
    println!("tree.root={}", hex(fold_root(&cvs, &layout).unwrap().as_bytes()));
    let mut h = blake3::Hasher::new(); h.set_input_offset(1 << 20); h.update(&[1, 2, 3]);
    println!("tree.cv_small_at_1mib={}", hex(&h.finalize_non_root()));
    let a = [1u8; 32]; let b = [2u8; 32];
    println!("tree.merge_non_root={}", hex(&merge_subtrees_non_root(&a, &b, Mode::Hash)));
    println!("tree.merge_root={}", hex(merge_subtrees_root(&a, &b, Mode::Hash).as_bytes()));

    // Key schedule
    let secret = SessionSecret::from_bytes(core::array::from_fn(|i| i as u8));
    for (dname, d) in [("initiator", Direction::Initiator), ("responder", Direction::Responder)] {
        for lane in [1u16, 2, 513] {
            println!("lane_key.{dname}.{lane}={}", hex(secret.lane_key(d, LaneId::new(lane)).as_bytes()));
        }
    }
    let pubkey: [u8; 32] = core::array::from_fn(|i| (i * 3) as u8);
    println!("device_id={}", hex(DeviceId::from_public_key(&pubkey).as_bytes()));
    let transcript: [u8; 32] = core::array::from_fn(|i| (255 - i) as u8);
    println!("verification_code={:06}", VerificationCode::from_transcript(&transcript).as_u32());

    // Sealed frames
    for (sname, suite) in [("aes", CipherSuite::Aes256Gcm), ("chacha", CipherSuite::ChaCha20Poly1305)] {
        let key = secret.lane_key(Direction::Responder, LaneId::new(1));
        let mut c = LaneCipher::new(suite, &key, LaneId::new(1));
        for n in 0..3u8 {
            let mut body: Vec<u8> = KeepAlive::ping(0x0102030405060708 + u64::from(n)).to_bytes().to_vec();
            let header = c.seal(FrameKind::KeepAlive, &mut body).unwrap();
            println!("frame.{sname}.{n}={}{}", hex(&header), hex(&body));
        }
    }

    // Control encodings
    let t = TransferId::new(7);
    let manifest = Manifest::new(vec![FileEntry::new("photo.heic".into(), 3 * (1 << 20) + 12345, fold_root(&cvs, &layout).unwrap()).unwrap()]);
    println!("ctl.offer={}", hex(&ControlMessage::TransferOffer { transfer: t, manifest }.to_bytes().unwrap()));
    println!("ctl.accept={}", hex(&ControlMessage::TransferAccept { transfer: t, resume: None }.to_bytes().unwrap()));
    let mut bm = ChunkBitmap::new(70); bm.insert(ChunkIndex::new(0)); bm.insert(ChunkIndex::new(65));
    let rs = ResumeState::new(blake3::hash(b"x"), 70 * (1 << 20), bm);
    println!("ctl.accept_resume={}", hex(&ControlMessage::TransferAccept { transfer: t, resume: Some(rs) }.to_bytes().unwrap()));
    println!("ctl.decline={}", hex(&ControlMessage::TransferDecline { transfer: t, reason: EndReason::Busy }.to_bytes().unwrap()));
    println!("ctl.cancel={}", hex(&ControlMessage::TransferCancel { transfer: t, reason: EndReason::UserCancelled }.to_bytes().unwrap()));
    for page in ChunkMapPage::paginate(t, &cvs) {
        println!("ctl.chunkmap.{}={}", page.first.as_u32(), hex(&ControlMessage::ChunkMap(page.clone()).to_bytes().unwrap()));
    }
    println!("ctl.invite={}", hex(&ControlMessage::LaneInvite(LaneInvite { lane: LaneId::new(2), medium: Medium::UsbAccessory, endpoint: "172.20.10.2:7424".into() }).to_bytes().unwrap()));
    println!("ctl.mark={}", hex(&ControlMessage::BenchmarkMark { label: "wifi+usb".into() }.to_bytes().unwrap()));
    println!("ctl.ready={}", hex(&ControlMessage::TransferReady { transfer: t }.to_bytes().unwrap()));
    let ack = ChunkAck::new(t, vec![Delivery { index: ChunkIndex::new(3), lane: LaneId::new(2), arrived_at_micros: 123456 }, Delivery { index: ChunkIndex::new(0), lane: LaneId::new(1), arrived_at_micros: 7 }]);
    println!("ack={}", hex(&ack.to_bytes().unwrap()));
    println!("keepalive.echo={}", hex(&KeepAlive::ping(42).echo().to_bytes()));
    println!("lane_report={}", hex(&LaneReport { bandwidth_kbps: 400_000, rtt_micros: 4000, delivered_bytes: 1 << 33, delivered_chunks: 9 }.to_bytes()));
    println!("header={}", hex(&FrameHeader::new(FrameKind::Chunk, LaneId::new(2), SequenceNumber::new(0x1234), (1 << 20) + 4).unwrap().to_bytes()));

    // Discovery
    let link = LinkSecret::from_bytes([9u8; 32]);
    let epoch = Epoch::from_unix_seconds(1_800_000_000);
    let id = ephemeral_id(&link, epoch);
    println!("epoch={}", epoch.as_u64());
    println!("ephemeral_id={}", hex(id.as_bytes()));
    let adv = Advertisement::new(DeviceClass::Laptop, id, epoch, Capabilities::WIFI_INFRA | Capabilities::BLUETOOTH_CLASSIC | Capabilities::AES_HARDWARE);
    println!("advertisement={}", hex(&adv.to_bytes()));
}
