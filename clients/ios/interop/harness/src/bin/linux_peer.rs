//! Stands in for fileshare-linux's Rig: Linux is the session initiator, listens for the phone on
//! a "Wi-Fi" port, invites a second lane on a "USB ethernet" port, sends one file, then receives one.
//! Usage: linux_peer <wifi_port> <usb_port> <file_to_send> <inbox_dir> [expect_name]
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use ffsp_protocol::device::{Capabilities, DeviceClass, DeviceId};
use ffsp_protocol::engine::{AdoptedLane, Diagnostic, EngineCommand, EngineConfig, EngineEvent, Tuning, start};
use ffsp_protocol::link::{LinkRecord, LinkStore, LinkStoreError, generate_identity};
use ffsp_protocol::medium::{LaneProfile, Medium, framed_channel};
use ffsp_protocol::platform::PowerHint;
use ffsp_protocol::wire::LaneId;
use tokio::net::TcpListener;

#[derive(Default)]
struct Mem(Mutex<BTreeMap<DeviceId, LinkRecord>>);
impl LinkStore for Mem {
    fn load(&self, d: &DeviceId) -> Result<Option<LinkRecord>, LinkStoreError> { Ok(self.0.lock().unwrap().get(d).cloned()) }
    fn store(&self, r: &LinkRecord) -> Result<(), LinkStoreError> { self.0.lock().unwrap().insert(r.device, r.clone()); Ok(()) }
    fn remove(&self, d: &DeviceId) -> Result<(), LinkStoreError> { self.0.lock().unwrap().remove(d); Ok(()) }
    fn all(&self) -> Result<Vec<LinkRecord>, LinkStoreError> { Ok(self.0.lock().unwrap().values().cloned().collect()) }
}

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let wifi_port: u16 = args[1].parse().unwrap();
    let usb_port: u16 = args[2].parse().unwrap();
    let send_path = PathBuf::from(&args[3]);
    let inbox = PathBuf::from(&args[4]);
    std::fs::create_dir_all(&inbox).unwrap();

    let caps = Capabilities::WIFI_INFRA | Capabilities::USB_ACCESSORY
        | if ffsp_protocol::crypto::has_aes_hardware() { Capabilities::AES_HARDWARE } else { Capabilities::empty() };
    let config = EngineConfig::new(generate_identity().unwrap(), Arc::new(Mem::default()), inbox.clone())
        .with_name("linux-harness").with_class(DeviceClass::Laptop).with_capabilities(caps)
        .with_tuning(Tuning::for_power(PowerHint::Unconstrained));
    let (engine, mut events) = start(config);

    let wifi = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], wifi_port))).await.unwrap();
    let usb = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], usb_port))).await.unwrap();
    println!("READY");
    let (stream, peer) = wifi.accept().await.unwrap();
    stream.set_nodelay(true).unwrap();
    println!("accepted wifi from {peer}");
    engine.send(EngineCommand::AttachLane {
        medium: Medium::WifiInfra, endpoint: "Wi-Fi".into(),
        channel: Box::new(framed_channel(LaneId::HANDSHAKE, LaneProfile::WIFI_INFRA, stream)),
        initiate: true, adopt: None,
    }).unwrap();

    let device = loop {
        match events.next().await.unwrap() {
            // The person at the computer compares the code and says yes; a short pause so the
            // phone's frames have to be held until then.
            EngineEvent::LinkRequested { device, code } => {
                println!("link requested by {device}, code {code}");
                tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
                engine.send(EngineCommand::ConfirmLink { peer: device, accepted: true }).unwrap();
            }
            EngineEvent::LinkSettled { device, accepted: true } => break device,
            EngineEvent::Diagnostic(Diagnostic::CipherSuiteChosen { suite, .. }) => println!("suite {suite:?}"),
            EngineEvent::Diagnostic(d) => { println!("diag {d:?}"); }
            _ => {}
        }
    };
    println!("linked {device}");

    engine.send(EngineCommand::InviteLane { peer: device, medium: Medium::UsbAccessory, endpoint: format!("127.0.0.1:{usb_port}") }).unwrap();
    let lane = loop {
        if let EngineEvent::LaneInvited { lane, .. } = events.next().await.unwrap() { break lane; }
    };
    let (stream, _) = usb.accept().await.unwrap();
    stream.set_nodelay(true).unwrap();
    engine.send(EngineCommand::AttachLane {
        medium: Medium::UsbAccessory, endpoint: format!("127.0.0.1:{usb_port}"),
        channel: Box::new(framed_channel(LaneId::HANDSHAKE, LaneProfile::USB_ACCESSORY, stream)),
        initiate: true, adopt: Some(AdoptedLane { peer: device, lane }),
    }).unwrap();
    println!("lane {} joined", lane.as_u16());

    engine.send(EngineCommand::Offer { peer: device, path: send_path }).unwrap();
    let mut sent_report = false;
    let mut received = false;
    while !(sent_report && received) {
        match events.next().await.unwrap() {
            EngineEvent::TransferOffered { device, transfer, manifest } => {
                println!("offered {} bytes as {:?}", manifest.total_len(), manifest.entries()[0].name());
                engine.send(EngineCommand::Accept { peer: device, transfer }).unwrap();
            }
            EngineEvent::TransferReport { report, .. } => {
                println!("report role={:?} bytes={} lanes={}", report.role, report.total_bytes, report.lanes.len());
                for l in &report.lanes { println!("  lane {} {:?} carried={} chunks={}", l.lane.as_u16(), l.medium, l.carried_bytes, l.carried_chunks); }
                match report.role {
                    ffsp_protocol::metrics::TransferRole::Sending => sent_report = true,
                    ffsp_protocol::metrics::TransferRole::Receiving => received = true,
                }
            }
            EngineEvent::Diagnostic(d) => println!("diag {d:?}"),
            EngineEvent::LaneClosed { lane, .. } => println!("lane closed {lane:?}"),
            _ => {}
        }
    }
    println!("DONE");
    let _ = engine.shutdown();
}
