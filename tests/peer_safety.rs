//! What a peer that has not been trusted, or a trusted peer that misbehaves, can and cannot do.
//!
//! The victim is the real engine. The other end speaks the wire protocol by hand with the
//! crate's own public pieces (a Noise XX handshake, the lane key schedule and `LaneCipher`), so
//! each test is exactly what a hostile device on the same network could send.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ffsp_protocol::control::{ChunkMapPage, ControlMessage, TransferId};
use ffsp_protocol::crypto::{CipherSuite, Direction, LaneCipher};
use ffsp_protocol::device::{Capabilities, DeviceId};
use ffsp_protocol::engine::{
    Diagnostic, Engine, EngineCommand, EngineConfig, EngineEvent, EngineEvents, TransferOutcome,
    start,
};
use ffsp_protocol::link::{Handshake, LinkRecord, LinkStore, LinkStoreError, generate_identity};
use ffsp_protocol::medium::{LaneChannel, Medium, loopback_channel_pair};
use ffsp_protocol::transfer::{ChunkLayout, FileEntry, Manifest, chaining_values_of};
use ffsp_protocol::wire::{
    ChunkIndex, FrameHeader, FrameKind, LaneId, SequenceNumber, TAG_LEN, chunk_header_bytes,
};

#[derive(Debug, Default)]
struct MemoryLinks(Mutex<BTreeMap<DeviceId, LinkRecord>>);

impl MemoryLinks {
    fn count(&self) -> usize {
        self.0.lock().unwrap().len()
    }
}

impl LinkStore for MemoryLinks {
    fn load(&self, device: &DeviceId) -> Result<Option<LinkRecord>, LinkStoreError> {
        Ok(self.0.lock().unwrap().get(device).cloned())
    }
    fn store(&self, record: &LinkRecord) -> Result<(), LinkStoreError> {
        self.0.lock().unwrap().insert(record.device, record.clone());
        Ok(())
    }
    fn remove(&self, device: &DeviceId) -> Result<(), LinkStoreError> {
        self.0.lock().unwrap().remove(device);
        Ok(())
    }
    fn all(&self) -> Result<Vec<LinkRecord>, LinkStoreError> {
        Ok(self.0.lock().unwrap().values().cloned().collect())
    }
}

fn scratch(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("ffsp-safety-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).unwrap();
    path
}

/// Every file in a directory, hidden ones included, sorted.
fn listing(directory: &PathBuf) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// A peer holding one keyed lane to the victim.
struct Peer {
    device: DeviceId,
    channel: LaneChannel,
    out: LaneCipher,
    inc: LaneCipher,
}

impl Peer {
    async fn send(&mut self, kind: FrameKind, body: Vec<u8>) {
        let mut body = body;
        let header = self.out.seal(kind, &mut body).unwrap();
        let (tx, _) = self.channel.halves_mut();
        tx.send_frame(&header, &body).await.unwrap();
    }

    async fn control(&mut self, message: &ControlMessage) {
        self.send(FrameKind::Control, message.to_bytes().unwrap())
            .await;
    }

    /// The next control message from the victim within `secs`, skipping keepalives.
    async fn next_control(&mut self, secs: u64) -> Option<ControlMessage> {
        let mut frame = vec![0u8; 2 << 20];
        tokio::time::timeout(Duration::from_secs(secs), async {
            loop {
                let (_, rx) = self.channel.halves_mut();
                let len = rx.recv_frame(&mut frame).await.ok()?;
                let header = FrameHeader::parse(&frame[..8]).unwrap();
                let mut sealed = frame[8..len].to_vec();
                let body = self.inc.open(&header, &mut sealed).unwrap().to_vec();
                if header.kind() == FrameKind::Control {
                    return Some(ControlMessage::parse(&body).unwrap());
                }
            }
        })
        .await
        .ok()
        .flatten()
    }

    async fn offer(&mut self, name: &str, content: &[u8]) {
        let entry =
            FileEntry::new(name.into(), content.len() as u64, blake3::hash(content)).unwrap();
        self.control(&ControlMessage::TransferOffer {
            transfer: TransferId::new(1),
            manifest: Manifest::new(vec![entry]),
        })
        .await;
    }

    async fn chunks(&mut self, content: &[u8]) {
        for (index, chunk) in content.chunks(1 << 20).enumerate() {
            let mut body = chunk_header_bytes(ChunkIndex::new(index as u32)).to_vec();
            body.extend_from_slice(chunk);
            self.send(FrameKind::Chunk, body).await;
        }
    }
}

/// Starts a victim engine, as fileshare-linux's listener does, and connects a never-seen peer.
async fn victim_and_stranger(
    destination: PathBuf,
    links: Arc<MemoryLinks>,
    tweak: impl FnOnce(EngineConfig) -> EngineConfig,
) -> (Engine, EngineEvents, Peer) {
    let config = tweak(EngineConfig::new(
        generate_identity().unwrap(),
        links,
        destination,
    ));
    let (engine, events) = start(config);
    let (victim_end, mut peer_end) = loopback_channel_pair(LaneId::new(1), 8 << 20);
    engine
        .send(EngineCommand::AttachLane {
            medium: Medium::WifiInfra,
            endpoint: "10.0.0.66:4000".into(),
            channel: Box::new(victim_end),
            initiate: true,
            adopt: None,
        })
        .unwrap();

    let me = generate_identity().unwrap();
    let device = me.device_id();
    let mut handshake = Handshake::pair_responder(&me).unwrap();
    let mut buffer = vec![0u8; 2048];
    let mut sequence = SequenceNumber::ZERO;
    while !handshake.is_finished() {
        if handshake.is_my_turn() {
            let mut out = [0u8; Handshake::MAX_MESSAGE_LEN];
            let len = handshake.write_message(&mut out).unwrap();
            let header =
                FrameHeader::new(FrameKind::Handshake, LaneId::HANDSHAKE, sequence, len).unwrap();
            let mut body = out[..len].to_vec();
            body.extend_from_slice(&[0u8; TAG_LEN]);
            let (tx, _) = peer_end.halves_mut();
            tx.send_frame(&header.to_bytes(), &body).await.unwrap();
            sequence = sequence.wrapping_next();
        } else {
            let (_, rx) = peer_end.halves_mut();
            rx.recv_frame(&mut buffer).await.unwrap();
            let header = FrameHeader::parse(&buffer[..8]).unwrap();
            handshake
                .read_message(&buffer[8..8 + header.body_len()])
                .unwrap();
        }
    }
    let outcome = handshake.finish().unwrap();
    let lane = LaneId::new(1);
    let suite = CipherSuite::negotiate(Capabilities::empty(), Capabilities::empty());
    let out = LaneCipher::new(
        suite,
        &outcome.session_secret.lane_key(Direction::Responder, lane),
        lane,
    );
    let inc = LaneCipher::new(
        suite,
        &outcome.session_secret.lane_key(Direction::Initiator, lane),
        lane,
    );
    (
        engine,
        events,
        Peer {
            device,
            channel: peer_end,
            out,
            inc,
        },
    )
}

/// Collects events until `stop` says so or `secs` pass.
async fn until(
    events: &mut EngineEvents,
    mut stop: impl FnMut(&EngineEvent) -> bool,
    secs: u64,
) -> Vec<EngineEvent> {
    let mut seen = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(secs), async {
        while let Some(event) = events.next().await {
            let done = stop(&event);
            seen.push(event);
            if done {
                break;
            }
        }
    })
    .await;
    seen
}

/// Connects a stranger and says yes to its code, as a person would.
async fn trusted_peer(destination: PathBuf) -> (Engine, EngineEvents, Peer) {
    let (engine, mut events, peer) =
        victim_and_stranger(destination, Arc::new(MemoryLinks::default()), |c| c).await;
    let seen = until(
        &mut events,
        |e| matches!(e, EngineEvent::LinkRequested { .. }),
        5,
    )
    .await;
    assert!(
        seen.iter().any(
            |e| matches!(e, EngineEvent::LinkRequested { device, .. } if *device == peer.device)
        )
    );
    engine
        .send(EngineCommand::ConfirmLink {
            peer: peer.device,
            accepted: true,
        })
        .unwrap();
    until(
        &mut events,
        |e| matches!(e, EngineEvent::LinkSettled { accepted: true, .. }),
        5,
    )
    .await;
    (engine, events, peer)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_device_waits_for_its_code_and_is_not_stored_until_then() {
    let links = Arc::new(MemoryLinks::default());
    let (engine, mut events, peer) =
        victim_and_stranger(scratch("code"), Arc::clone(&links), |c| c).await;
    let seen = until(
        &mut events,
        |e| matches!(e, EngineEvent::LinkRequested { .. }),
        5,
    )
    .await;
    assert!(
        seen.iter()
            .any(|e| matches!(e, EngineEvent::LinkRequested { .. }))
    );
    assert!(
        !seen
            .iter()
            .any(|e| matches!(e, EngineEvent::LinkSettled { .. })),
        "a stranger was trusted before anyone compared the code"
    );
    assert_eq!(
        links.count(),
        0,
        "a stranger was stored before confirmation"
    );

    engine
        .send(EngineCommand::ConfirmLink {
            peer: peer.device,
            accepted: true,
        })
        .unwrap();
    let seen = until(
        &mut events,
        |e| matches!(e, EngineEvent::LinkSettled { .. }),
        5,
    )
    .await;
    assert!(seen.contains(&EngineEvent::LinkSettled {
        device: peer.device,
        accepted: true
    }));
    assert_eq!(links.count(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_device_leaves_nothing_behind() {
    let links = Arc::new(MemoryLinks::default());
    let (engine, mut events, peer) =
        victim_and_stranger(scratch("refuse"), Arc::clone(&links), |c| c).await;
    until(
        &mut events,
        |e| matches!(e, EngineEvent::LinkRequested { .. }),
        5,
    )
    .await;
    engine
        .send(EngineCommand::ConfirmLink {
            peer: peer.device,
            accepted: false,
        })
        .unwrap();
    let seen = until(
        &mut events,
        |e| matches!(e, EngineEvent::LinkSettled { .. }),
        5,
    )
    .await;
    assert!(seen.contains(&EngineEvent::LinkSettled {
        device: peer.device,
        accepted: false
    }));
    assert_eq!(links.count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unconfirmed_device_cannot_write_anything() {
    let destination = scratch("unconfirmed");
    std::fs::write(destination.join("keep.txt"), b"important").unwrap();
    let (_engine, mut events, mut peer) =
        victim_and_stranger(destination.clone(), Arc::new(MemoryLinks::default()), |c| c).await;
    until(
        &mut events,
        |e| matches!(e, EngineEvent::LinkRequested { .. }),
        5,
    )
    .await;
    let content = b"stranger".to_vec();
    peer.offer("keep.txt", &content).await;
    peer.chunks(&content).await;
    let seen = until(&mut events, |_| false, 2).await;
    assert!(
        !seen
            .iter()
            .any(|e| matches!(e, EngineEvent::TransferOffered { .. })),
        "an offer from an unconfirmed device reached the platform"
    );
    assert_eq!(listing(&destination), vec!["keep.txt"]);
    assert_eq!(
        std::fs::read(destination.join("keep.txt")).unwrap(),
        b"important"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_offer_held_during_confirmation_arrives_after_it() {
    let (engine, mut events, mut peer) =
        victim_and_stranger(scratch("held"), Arc::new(MemoryLinks::default()), |c| c).await;
    until(
        &mut events,
        |e| matches!(e, EngineEvent::LinkRequested { .. }),
        5,
    )
    .await;
    // A phone that offers the moment its own handshake finishes must not lose the offer.
    peer.offer("photo.jpg", b"pixels").await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    engine
        .send(EngineCommand::ConfirmLink {
            peer: peer.device,
            accepted: true,
        })
        .unwrap();
    let seen = until(
        &mut events,
        |e| matches!(e, EngineEvent::TransferOffered { .. }),
        5,
    )
    .await;
    assert!(
        seen.iter()
            .any(|e| matches!(e, EngineEvent::TransferOffered { .. }))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_offer_alone_touches_nothing_on_disk() {
    let destination = scratch("offer-only");
    std::fs::write(destination.join("keys.txt"), b"important").unwrap();
    let (_engine, mut events, mut peer) = trusted_peer(destination.clone()).await;

    peer.offer("keys.txt", b"nope").await;
    let content: Vec<u8> = (0..(3u32 << 20)).map(|i| (i % 251) as u8).collect();
    let layout = ChunkLayout::new(content.len() as u64).unwrap();
    // An unsolicited chunk map and chunks, before anyone said yes.
    for page in ChunkMapPage::paginate(
        TransferId::new(1),
        &chaining_values_of(&content, &layout).unwrap(),
    ) {
        peer.control(&ControlMessage::ChunkMap(page)).await;
    }
    peer.chunks(b"nope").await;

    let seen = until(&mut events, |_| false, 2).await;
    assert!(
        seen.iter()
            .any(|e| matches!(e, EngineEvent::TransferOffered { .. }))
    );
    assert!(
        !seen
            .iter()
            .any(|e| matches!(e, EngineEvent::TransferFinished { .. })),
        "a transfer finished that nobody accepted"
    );
    assert!(
        peer.next_control(1).await.is_none(),
        "the victim told the sender to start without being asked"
    );
    assert_eq!(listing(&destination), vec!["keys.txt"]);
    assert_eq!(
        std::fs::read(destination.join("keys.txt")).unwrap(),
        b"important"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_accepted_file_never_replaces_or_escapes() {
    let destination = scratch("accepted");
    let outside = scratch("accepted-outside");
    std::fs::write(destination.join("thesis.txt"), b"three years of work").unwrap();
    std::fs::write(outside.join("victim.conf"), b"original").unwrap();
    std::os::unix::fs::symlink(outside.join("victim.conf"), destination.join("link.conf")).unwrap();

    for (name, lands_as) in [
        ("Projects/thesis.txt", "thesis (1).txt"),
        ("link.conf", "link (1).conf"),
        (".config/autostart/evil.desktop", "evil.desktop"),
    ] {
        let (engine, mut events, mut peer) = trusted_peer(destination.clone()).await;
        let content = format!("from {name}").into_bytes();
        peer.offer(name, &content).await;
        until(
            &mut events,
            |e| matches!(e, EngineEvent::TransferOffered { .. }),
            5,
        )
        .await;
        engine
            .send(EngineCommand::Accept {
                peer: peer.device,
                transfer: TransferId::new(1),
            })
            .unwrap();
        assert!(matches!(
            peer.next_control(5).await,
            Some(ControlMessage::TransferAccept { .. })
        ));
        assert!(matches!(
            peer.next_control(5).await,
            Some(ControlMessage::TransferReady { .. })
        ));
        peer.chunks(&content).await;
        let seen = until(
            &mut events,
            |e| matches!(e, EngineEvent::TransferFinished { .. }),
            5,
        )
        .await;
        assert!(
            seen.iter().any(|e| matches!(
                e,
                EngineEvent::TransferFinished {
                    outcome: TransferOutcome::Completed,
                    ..
                }
            )),
            "{name}: {seen:?}"
        );
        assert_eq!(
            std::fs::read(destination.join(lands_as)).unwrap(),
            content,
            "{name}"
        );
    }

    assert_eq!(
        std::fs::read(destination.join("thesis.txt")).unwrap(),
        b"three years of work"
    );
    assert_eq!(
        std::fs::read(outside.join("victim.conf")).unwrap(),
        b"original"
    );
    assert!(!destination.join(".config").exists());
    assert!(
        !listing(&destination)
            .iter()
            .any(|name| name.ends_with(".ffsp-part")),
        "a part file was left behind"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_oversized_offer_is_declined() {
    let destination = scratch("oversized");
    let (engine, mut events, mut peer) =
        victim_and_stranger(destination.clone(), Arc::new(MemoryLinks::default()), |c| {
            c.with_max_receive_bytes(1 << 20)
        })
        .await;
    until(
        &mut events,
        |e| matches!(e, EngineEvent::LinkRequested { .. }),
        5,
    )
    .await;
    engine
        .send(EngineCommand::ConfirmLink {
            peer: peer.device,
            accepted: true,
        })
        .unwrap();
    let entry = FileEntry::new("huge.bin".into(), 4_000_000_000_000, blake3::hash(b"")).unwrap();
    peer.control(&ControlMessage::TransferOffer {
        transfer: TransferId::new(1),
        manifest: Manifest::new(vec![entry]),
    })
    .await;
    assert!(matches!(
        peer.next_control(5).await,
        Some(ControlMessage::TransferDecline { .. })
    ));
    assert!(listing(&destination).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_empty_file_finishes() {
    let destination = scratch("empty");
    let (engine, mut events, mut peer) = trusted_peer(destination.clone()).await;
    peer.offer("empty.txt", b"").await;
    until(
        &mut events,
        |e| matches!(e, EngineEvent::TransferOffered { .. }),
        5,
    )
    .await;
    engine
        .send(EngineCommand::Accept {
            peer: peer.device,
            transfer: TransferId::new(1),
        })
        .unwrap();
    let seen = until(
        &mut events,
        |e| matches!(e, EngineEvent::TransferFinished { .. }),
        5,
    )
    .await;
    assert!(seen.iter().any(|e| matches!(
        e,
        EngineEvent::TransferFinished {
            outcome: TransferOutcome::Completed,
            ..
        }
    )));
    assert_eq!(std::fs::read(destination.join("empty.txt")).unwrap(), b"");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tiny_frames_with_huge_counts_do_not_abort_the_process() {
    for body in [
        // TransferOffer naming four billion entries in nine bytes.
        vec![1u8, 1, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF],
        // ChunkMap naming four billion chaining values.
        vec![5u8, 1, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF],
    ] {
        let (_engine, mut events, mut peer) = trusted_peer(scratch("tiny")).await;
        peer.send(FrameKind::Control, body).await;
        // Reaching the next line at all means the process is still alive; the lane is dropped.
        let seen = until(
            &mut events,
            |e| matches!(e, EngineEvent::LaneClosed { .. }),
            5,
        )
        .await;
        assert!(
            seen.iter()
                .any(|e| matches!(e, EngineEvent::LaneClosed { .. }))
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_connection_times_out() {
    let mut config = EngineConfig::new(
        generate_identity().unwrap(),
        Arc::new(MemoryLinks::default()),
        scratch("silent"),
    );
    config.handshake_timeout_millis = 300;
    let (engine, mut events) = start(config);
    let (victim_end, _silent) = loopback_channel_pair(LaneId::new(1), 4096);
    engine
        .send(EngineCommand::AttachLane {
            medium: Medium::WifiInfra,
            endpoint: "silent".into(),
            channel: Box::new(victim_end),
            initiate: true,
            adopt: None,
        })
        .unwrap();
    let seen = until(
        &mut events,
        |e| matches!(e, EngineEvent::Diagnostic(Diagnostic::LaneFailed { .. })),
        5,
    )
    .await;
    assert!(
        seen.iter()
            .any(|e| matches!(e, EngineEvent::Diagnostic(Diagnostic::LaneFailed { reason, .. }) if reason.contains("timed out")))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unanswered_device_is_refused_after_the_wait() {
    let links = Arc::new(MemoryLinks::default());
    let (_engine, mut events, peer) =
        victim_and_stranger(scratch("wait"), Arc::clone(&links), |c| {
            let mut c = c;
            c.link_confirm_timeout_millis = 300;
            c
        })
        .await;
    let seen = until(
        &mut events,
        |e| matches!(e, EngineEvent::LinkSettled { .. }),
        5,
    )
    .await;
    assert!(seen.contains(&EngineEvent::LinkSettled {
        device: peer.device,
        accepted: false
    }));
    assert_eq!(links.count(), 0);
}
