use std::collections::BTreeMap;
use std::fs::File;
use std::sync::Arc;

use blake3::Hash;
use blake3::hazmat::ChainingValue;
use tokio::sync::mpsc;

use crate::control::TransferId;
use crate::engine::inbound::SharedSink;
use crate::engine::outbound::Outbound;
use crate::medium::LaneProfile;
use crate::metrics::{LaneMeter, SetupTiming, Timeline};
use crate::session::Session;
use crate::transfer::{ChunkBitmap, ChunkLayout, ChunkScheduler};
use crate::wire::LaneId;

/// One attached lane, from the engine's side of it.
#[derive(Debug)]
pub(crate) struct LaneHandle {
    pub(crate) profile: LaneProfile,
    /// Chunks. Deep, because the scheduler decides how much may be outstanding.
    pub(crate) bulk: mpsc::UnboundedSender<Outbound>,
    /// Acknowledgements, keepalives and control, which overtake queued chunks.
    pub(crate) priority: mpsc::UnboundedSender<Outbound>,
    pub(crate) meter: LaneMeter,
    /// The ping this lane is waiting on, and when it left.
    pub(crate) pending_ping: Option<(u64, u64)>,
    pub(crate) next_nonce: u64,
    pub(crate) last_ping_micros: u64,
    /// When this lane last answered a peer's ping, so a peer that floods pings and never reads
    /// cannot grow the reply queue without limit.
    pub(crate) last_echo_micros: Option<u64>,
}

impl LaneHandle {
    pub(crate) fn send_bulk(&self, item: Outbound) -> bool {
        self.bulk.send(item).is_ok()
    }

    pub(crate) fn send_priority(&self, item: Outbound) -> bool {
        self.priority.send(item).is_ok()
    }
}

/// A payload this end is sending.
#[derive(Debug)]
pub(crate) struct OutboundTransfer {
    pub(crate) id: TransferId,
    pub(crate) scheduler: ChunkScheduler,
    pub(crate) layout: ChunkLayout,
    pub(crate) source: Arc<File>,
    pub(crate) name: String,
    pub(crate) chaining_values: Vec<ChainingValue>,
    pub(crate) started_micros: u64,
    /// The peer has agreed, but may not yet hold the verification tree.
    pub(crate) accepted: bool,
    /// The peer can verify a chunk the moment it lands.
    pub(crate) ready: bool,
    /// Reads in flight, so the pump knows the pool is busier than it looks.
    pub(crate) loading: usize,
    pub(crate) abandoned: u32,
}

/// A payload this end is receiving.
#[derive(Debug)]
pub(crate) struct InboundTransfer {
    pub(crate) id: TransferId,
    pub(crate) layout: ChunkLayout,
    pub(crate) bitmap: ChunkBitmap,
    pub(crate) name: String,
    pub(crate) root: Hash,
    pub(crate) chaining_values: Vec<ChainingValue>,
    /// The first index of each page that has landed, so completeness is counted rather than
    /// inferred from the values themselves.
    pub(crate) pages: std::collections::BTreeSet<u32>,
    /// The part file chunks are written into. Absent until this end accepts: an offer alone
    /// touches nothing on disk.
    pub(crate) destination: Option<Arc<File>>,
    /// Where that part file is, so it can be named on completion or removed on failure.
    pub(crate) part_path: Option<std::path::PathBuf>,
    /// The plain name the file will take once it verifies.
    pub(crate) safe_name: String,
    pub(crate) started_micros: u64,
    /// This end said yes. Chunk maps and chunks are ignored until then.
    pub(crate) accepted: bool,
    /// The verification tree is complete and chunks are being written.
    pub(crate) ready: bool,
}

impl InboundTransfer {
    /// Whether verification can begin.
    ///
    /// A payload of one chunk has no tree: its root is the chunk's own hash, and the verifier
    /// wants an empty vector.
    pub(crate) fn tree_is_complete(&self) -> bool {
        if self.layout.is_single_subtree() {
            return true;
        }
        let expected =
            (self.layout.count() as usize).div_ceil(crate::control::CHUNK_MAP_PAGE_LEN as usize);
        self.pages.len() == expected
    }

    /// Takes one page of the verification tree, if it is the shape the layout calls for.
    ///
    /// A page must start on a page boundary, stay inside the payload and carry exactly the
    /// values that range needs; anything else from the peer is ignored rather than trusted to
    /// size an allocation.
    pub(crate) fn absorb_page(&mut self, first: u32, values: &[ChainingValue]) -> bool {
        let page = crate::control::CHUNK_MAP_PAGE_LEN;
        let count = self.layout.count();
        if self.layout.is_single_subtree() || !first.is_multiple_of(page) || first >= count {
            return false;
        }
        let expected = (count - first).min(page) as usize;
        if values.len() != expected {
            return false;
        }
        self.pages.insert(first);
        let needed = self.layout.count() as usize;
        if self.chaining_values.len() != needed {
            self.chaining_values.resize(needed, [0u8; 32]);
        }
        for (offset, value) in values.iter().enumerate() {
            let Some(slot) = self.chaining_values.get_mut(first as usize + offset) else {
                continue;
            };
            *slot = *value;
        }
        true
    }
}

/// Everything the engine holds about one peer.
#[derive(Debug)]
pub(crate) struct PeerState {
    pub(crate) session: Session,
    pub(crate) lanes: BTreeMap<LaneId, LaneHandle>,
    /// Shared with every reader on this peer, so they know where verified chunks go.
    pub(crate) sink: SharedSink,
    pub(crate) outbound: Option<OutboundTransfer>,
    pub(crate) inbound: Option<InboundTransfer>,
    pub(crate) next_transfer: TransferId,
    pub(crate) setup: SetupTiming,
    pub(crate) timeline: Timeline,
    /// Whether this end allocates lane identifiers.
    pub(crate) allocates_lanes: bool,
    /// Set while a new device waits for a person to confirm its code.
    pub(crate) pending_link: Option<PendingLink>,
}

/// A device that finished a first handshake and is not yet trusted.
#[derive(Debug)]
pub(crate) struct PendingLink {
    /// What to store if the link is accepted. Nothing is written before then.
    pub(crate) record: crate::link::LinkRecord,
    pub(crate) since_micros: u64,
    /// Control frames that arrived before the answer, replayed in order if it is yes.
    pub(crate) held: Vec<(LaneId, crate::engine::inbound::InboundKind)>,
}

impl PendingLink {
    /// How many early control frames are held for replay; the rest are dropped.
    pub(crate) const MAX_HELD: usize = 16;
}

impl PeerState {
    /// The lane control frames should take: the lowest measured round trip that can carry them.
    pub(crate) fn control_lane(&self) -> Option<LaneId> {
        self.session
            .control_lane()
            .ok()
            .filter(|lane| self.lanes.contains_key(lane))
            .or_else(|| self.lanes.keys().next().copied())
    }
}
