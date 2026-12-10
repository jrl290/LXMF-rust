use std::path::PathBuf;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::sync::{Arc, Mutex, Weak, mpsc};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use rand::Rng;
use rmpv::Value;
use rmpv::encode::write_value;
use rmpv::decode::read_value;
use rmp_serde;
use serde::{Deserialize, Serialize};

use once_cell::sync::Lazy;

use reticulum_rust::destination::{Destination, DestinationType, ALLOW_ALL, ALLOW_LIST, PROVE_ALL};
use app_links::{self as rns_app_links, AppLinks};
use reticulum_rust::identity::{Identity, HASHLENGTH, TRUNCATED_HASHLENGTH};
use reticulum_rust::link::{Link, LinkHandle};
use reticulum_rust::packet::Packet;
use reticulum_rust::reticulum::Reticulum;
use reticulum_rust::resource::{Resource, ResourceAdvertisement, ResourceStatus};
use reticulum_rust::transport::Transport;
use reticulum_rust::{hexrep, log, prettyhexrep, prettytime, LOG_DEBUG, LOG_ERROR, LOG_NOTICE, LOG_VERBOSE, LOG_WARNING};

use crate::handlers::{delivery_announce_handler, propagation_announce_handler};
use crate::lx_message::{LXMessage, mark_delivered_shared, link_packet_timed_out_shared, mark_propagated_shared, propagation_packet_timed_out_shared, request_prop_fallback_shared, transfer_progress_reporter};
use crate::lx_stamper;
use crate::lxmf::{pn_announce_data_is_valid, APP_NAME, FIELD_TICKET};
use crate::lxm_peer::LXMPeer;
use crate::display_name;
use crate::name_ledger::{self, NameLedger};

fn now() -> f64 {
	SystemTime::now()
		.duration_since(UNIX_EPOCH)
		.map(|d| d.as_secs_f64())
		.unwrap_or(0.0)
}

// decode_hex moved to reticulum_rust::decode_hex
fn decode_hex(hex: &str) -> Option<Vec<u8>> {
	reticulum_rust::decode_hex(hex)
}

/// Progress of a PROPAGATED message once its payload is handed to the held
/// propagation link, as LXMF/LXMessage.py `send` sets it: 0.50 for one link
/// packet (the node's proof takes it to 1.0), 0.10 for a Resource, whose
/// own progress then moves it on (`transfer_progress_reporter`). Until
/// 2026-09-29 this was 0.50 either way.
fn held_link_send_progress(packed_len: usize) -> f64 {
	match rns_app_links::link_representation(packed_len) {
		rns_app_links::LinkRepresentation::Resource => 0.10,
		rns_app_links::LinkRepresentation::Packet => 0.50,
	}
}

/// Process-wide weak ref to the most recently constructed `LXMRouter`.
/// Set by `LXMRouter::new`.  Used by `message_send_via_app_links` and
/// other callers that need to enqueue messages without a router handle.
///
/// Multi-router processes (rare; typically test harnesses) get
/// last-router-wins semantics.  Production binaries construct exactly one.
static GLOBAL_ROUTER: Lazy<Mutex<Option<Weak<Mutex<LXMRouter>>>>> =
	Lazy::new(|| Mutex::new(None));

/// Returns the current global router if one has been registered and is
/// still alive.
pub fn global_router() -> Option<Arc<Mutex<LXMRouter>>> {
	GLOBAL_ROUTER
		.lock()
		.ok()
		.and_then(|g| g.as_ref().and_then(|w| w.upgrade()))
}

#[derive(Clone)]
pub struct PropagationEntry {
	pub destination_hash: Vec<u8>,
	pub filepath: String,
	pub received: f64,
	pub size: usize,
	pub handled_peers: Vec<Vec<u8>>,
	pub unhandled_peers: Vec<Vec<u8>>,
	pub stamp_value: f64,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct TicketEntry {
	pub expires: f64,
	pub ticket: Vec<u8>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct AvailableTickets {
	pub outbound: HashMap<Vec<u8>, TicketEntry>,
	pub inbound: HashMap<Vec<u8>, HashMap<Vec<u8>, TicketEntry>>,
	pub last_deliveries: HashMap<Vec<u8>, f64>,
}

/// Re-export of the Reticulum-rust `AppLinkSpec` so existing callers that
/// referenced `lxmf_rust::lxm_router::AppLinkSpec` keep compiling.
///
/// The spec, registry and lifecycle live in `app_links`
/// (separate crate). LXMF only mirrors the active outbound `LinkHandle`
/// into its own `outbound_links` map for the existing DIRECT-send picker.
pub use app_links::AppLinkSpec;

/// Called once when a carried request of the message get ends: `Some(answer)`
/// (msgpack), the answer as LXMF's `/get` gives it, or `None` when none came.
pub type CarrierDone = Box<dyn FnOnce(Option<Vec<u8>>) + Send>;

/// How a carried upload ended (`PropagationCarrier::upload`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CarriedUpload {
    /// The propagation node holds the message, as when it proves an upload.
    Held,
    /// The node refused it, with one of LXMF's error codes
    /// (`LXMPeer::ERROR_*`).
    Refused(u8),
    /// Nothing proved the upload, as when its receipt times out.
    NotProved,
}

/// Called once when a carried upload ends.
pub type UploadDone = Box<dyn FnOnce(CarriedUpload) + Send>;

/// A way to the outbound propagation node that the app holds, which carries
/// the router's two propagation operations in place of a link to the node's
/// `lxmf.propagation` destination (`set_propagation_carrier`). The app owns
/// that way: when it is up, and when it closes. So the router opens no link
/// to the node while a carrier reaches it; it hands each operation to the
/// app, in LXMF's own terms.
#[derive(Clone)]
pub struct PropagationCarrier {
    /// The outbound propagation node (its `lxmf.propagation` hash) this
    /// carrier reaches. The router uses it only while that is its outbound
    /// propagation node, so another node's traffic never goes on it.
    pub node: Vec<u8>,
    /// Upload one message: its `propagation_packed`, the upload as LXMF sends
    /// it to a propagation node. Call the completion once, never from inside
    /// this call: the router may hold its own lock and the message's while it
    /// hands the upload over.
    pub upload: Arc<dyn Fn(Vec<u8>, UploadDone) + Send + Sync>,
    /// Send one request of the message get: the data of LXMF's `/get`
    /// (msgpack). Call the completion once with the answer as `/get` gives
    /// it, never from inside this call.
    pub get: Arc<dyn Fn(Vec<u8>, CarrierDone) + Send + Sync>,
    /// The stamp cost the node takes an upload at by this way: the router
    /// stamps each upload it carries at it, and asks no announce for it.
    pub stamp_cost: f64,
}

/// One request of the two-phase message get (`send_sync_request`).
#[derive(Clone, Copy, Debug)]
enum SyncStep {
    /// `[nil, nil]`: what the node holds for us.
    List,
    /// `[wants, haves, limit]`: fetch the wanted, purge the had.
    Get,
    /// `[nil, haves]`: purge what was fetched.
    Ack,
}

pub struct LXMRouter {
	pub pending_inbound: Vec<Vec<u8>>,
	pub pending_outbound: Vec<Arc<Mutex<LXMessage>>>,
	pub failed_outbound: Vec<Arc<Mutex<LXMessage>>>,
	pub outbound_links: HashMap<Vec<u8>, LinkHandle>,
	// inbound_links moved to AppLinks::inbound_links — see AppLinks::register_inbound
	pub backchannel_identified_links: HashMap<Vec<u8>, bool>,
	pub delivery_destinations: HashMap<Vec<u8>, Destination>,
	pub delivery_stamp_costs: HashMap<Vec<u8>, f64>,
	/// DISPLAY_NAMES.md §4.1: the Message Display Name, cleaned, or none.
	/// Router-wide: it names every outbound message whatever its source
	/// (device or distro). Set from `register_delivery_identity`'s
	/// `display_name` and changed at runtime by `set_message_display_name`.
	pub message_display_name: Option<String>,
	/// DISPLAY_NAMES.md §2.2: the Announce Display Name, cleaned, or none
	/// (the default: announces carry nil). Changed by
	/// `set_announce_display_name`, which refreshes every delivery
	/// destination's app_data at once.
	pub announce_display_name: Option<String>,
	/// DISPLAY_NAMES.md §4.1: who has confirmed receiving which name.
	pub name_ledger: Arc<NameLedger>,

	pub prioritised_list: Vec<Vec<u8>>,
	pub ignored_list: Vec<Vec<u8>>,
	pub allowed_list: Vec<Vec<u8>>,
	pub control_allowed_list: Vec<Vec<u8>>,
	pub delivery_filter_strangers: bool,
	pub delivery_allowed_list: HashSet<Vec<u8>>,
	pub auth_required: bool,
	pub retain_synced_on_node: bool,

	pub default_sync_strategy: u8,
	pub processing_inbound: bool,
	pub processing_count: u64,
	pub name: Option<String>,

	pub propagation_node: bool,
	pub propagation_node_start_time: Option<f64>,
	pub storagepath: String,
	pub ratchetpath: String,
	/// Retichat iOS only (Reticulum-rust PARITY-AUDIT-1.5.2.md A29, a named
	/// departure, off by default): a directory that receives, after every
	/// write of a delivery destination's ratchet file, the identical file
	/// under the same name. See `set_ratchets_mirror_dir`.
	pub ratchets_mirror_dir: Option<String>,
	/// Retichat iOS Notification Service Extension only (A29): the delivery
	/// destinations' ratchets are read-only here. See `set_ratchets_frozen`.
	pub ratchets_frozen: bool,
	pub messagepath: Option<String>,

	pub outbound_propagation_node: Option<Vec<u8>>,
	/// Active propagation-node link mirrored from the AppLinks registry.
	/// AppLinks owns the lifecycle; LXMF only reuses the live handle for
	/// sync requests and propagated sends.
	pub outbound_propagation_link: Option<LinkHandle>,
	/// Wall-clock time (seconds since epoch) at which `outbound_propagation_link`
	/// was created. AppLinks-owned propagation links never enter the pending
	/// mirror here, so this remains `None` for the persistent propagation path.
	pub outbound_propagation_link_created_at: Option<f64>,
	/// link_id of the propagation link on which we have already issued an
	/// `identify`. Used to avoid sending a fresh `identify` packet on every
	/// poll cycle when the link is already up.
	pub outbound_propagation_link_identified_id: Option<Vec<u8>>,
	/// How a propagation node is reached through the app's link to it rather
	/// than a link to its `lxmf.propagation` destination
	/// (`set_propagation_carrier`); used only while it is the outbound
	/// propagation node (`carrier`).
	pub outbound_propagation_carrier: Option<PropagationCarrier>,

	pub message_storage_limit: Option<u64>,
	pub information_storage_limit: Option<u64>,
	pub propagation_per_transfer_limit: f64,
	pub propagation_per_sync_limit: f64,
	pub delivery_per_transfer_limit: f64,
	pub propagation_stamp_cost: f64,
	pub propagation_stamp_cost_flexibility: f64,
	pub peering_cost: f64,
	pub max_peering_cost: f64,
	pub retain_on_propagation_success: bool,
	pub sequential_validation: bool,
	pub static_sequential: bool,
	pub max_inbound_syncs: usize,
	pub enforce_ratchets: bool,
	pub enforce_stamps: bool,
	pub pending_deferred_stamps: HashMap<Vec<u8>, Arc<Mutex<LXMessage>>>,
	pub throttled_peers: HashMap<Vec<u8>, f64>,

	pub wants_download_on_path_available_from: Option<Vec<u8>>,
	pub wants_download_on_path_available_to: Option<Identity>,
	pub wants_download_on_path_available_timeout: f64,
	pub propagation_transfer_state: u8,
	pub propagation_transfer_progress: f64,
	pub propagation_transfer_last_result: Option<usize>,
	pub propagation_transfer_last_duplicates: Option<usize>,
	pub propagation_transfer_max_messages: Option<usize>,
	pub prioritise_rotating_unreachable_peers: bool,
	pub active_propagation_links: Vec<LinkHandle>,
	pub validated_peer_links: HashMap<Vec<u8>, bool>,
	pub locally_delivered_transient_ids: HashMap<Vec<u8>, f64>,
	pub locally_processed_transient_ids: HashMap<Vec<u8>, f64>,
	pub outbound_stamp_costs: HashMap<Vec<u8>, (f64, f64)>,
	pub available_tickets: AvailableTickets,

	pub outbound_processing_lock: Mutex<()>,
	pub cost_file_lock: Mutex<()>,
	pub ticket_file_lock: Mutex<()>,
	pub stamp_gen_lock: Mutex<()>,
	pub(crate) state_store: Mutex<Option<crate::state_store::StateStore>>,
	pub(crate) peer_store: Mutex<Option<crate::peer_store::PeerStore>>,
	pub exit_handler_running: bool,

	pub identity: Identity,
	pub propagation_destination: Destination,
	pub control_destination: Option<Destination>,
	pub client_propagation_messages_received: u64,
	pub client_propagation_messages_served: u64,
	pub unpeered_propagation_incoming: u64,
	pub unpeered_propagation_rx_bytes: u64,

	pub autopeer: bool,
	pub autopeer_maxdepth: u8,
	pub max_peers: usize,
	pub from_static_only: bool,
	pub static_peers: Vec<Vec<u8>>,
	pub peers: HashMap<Vec<u8>, Arc<Mutex<LXMPeer>>>,
	pub propagation_entries: HashMap<Vec<u8>, PropagationEntry>,
	pub peer_distribution_queue: VecDeque<(Vec<u8>, Option<Vec<u8>>)>,

	pub delivery_callback: Option<Arc<dyn Fn(&LXMessage) + Send + Sync>>,
	pub announce_callback: Option<Arc<dyn Fn(&[u8], Option<String>) + Send + Sync>>,
	/// Fires when propagation sync completes with the count of messages received.
	pub sync_complete_callback: Option<Arc<dyn Fn(u32) + Send + Sync>>,
	/// Destination hashes we care about (contacts, pending targets).
	/// Announces from destinations NOT in this set are ignored.
	pub watched_destinations: HashSet<Vec<u8>>,
	/// Phase 3: app_links spec/lifecycle moved to
	/// `app_links::AppLinks`. LXMF mirrors the active outbound
	/// `LinkHandle` for each app-link destination into `outbound_links` via a
	/// status callback registered in `LXMRouter::new`, so the existing
	/// DIRECT-send picker, dual-link sweep, and clean_links skip continue to
	/// work without changes.
	pub self_handle: Option<Weak<Mutex<LXMRouter>>>,
	/// Fires when an outbound message changes delivery state.
	/// Args: message hash bytes, new state byte (LXMessage::DELIVERED etc.).
	pub message_state_callback: Option<Arc<dyn Fn(&[u8], u8) + Send + Sync>>,
	/// Per-destination packet callbacks for persistent APP_LINK handles.
	/// Installed onto the live LinkHandle whenever the corresponding
	/// app-link reaches ACTIVE.
	pub app_link_packet_callbacks: HashMap<Vec<u8>, Arc<dyn Fn(&[u8]) + Send + Sync>>,
	/// Channel to wake the job thread for immediate process_outbound.
	/// Link-established callbacks send on this instead of calling
	/// process_outbound inline, which would block the TCP read thread.
	pub outbound_wake_tx: mpsc::Sender<()>,
}

/// The mirror of delivery destination `dest_hash`'s ratchet file in `dir`:
/// the same file name the router gives the primary (`<hexhash>.ratchets`).
pub fn ratchets_mirror_file(dir: &str, dest_hash: &[u8]) -> String {
	format!("{}/{}.ratchets", dir.trim_end_matches('/'), hexrep(dest_hash, false))
}

impl LXMRouter {
	pub const MAX_DELIVERY_ATTEMPTS: u32 = 2;
	pub const PROCESSING_INTERVAL: u64 = 2;
	pub const DELIVERY_RETRY_WAIT: f64 = 2.0;
	pub const PATH_REQUEST_WAIT: f64 = 7.0;
	pub const MAX_PATHLESS_TRIES: u32 = 1;
	// TCP default. When slower interfaces (RNode/Serial/LoRa) are added,
	// look up the dest's path entry via_interface and use a longer timeout.
	pub const DIRECT_LINK_TIMEOUT: f64 = 8.0;
	pub const SLOW_INTERFACE_BITRATE: u64 = 2000;
	pub const AIRTIME_AWARE_MTU_TIME: f64 = 0.5;
	pub const LINK_MAX_INACTIVITY: f64 = 20.0 * 60.0;
	pub const P_LINK_MAX_INACTIVITY: f64 = 3.0 * 60.0;
	pub const DELIVERY_LINK_COST: f64 = 3.25;
	pub const PROPAGATION_LINK_COST: f64 = 3.25;

	pub const MESSAGE_EXPIRY: f64 = 30.0 * 24.0 * 60.0 * 60.0;
	pub const STAMP_COST_EXPIRY: f64 = 45.0 * 24.0 * 60.0 * 60.0;

	pub const NODE_ANNOUNCE_DELAY: u64 = 20;

	pub const MAX_PEERS: usize = 20;
	pub const AUTOPEER: bool = true;
	pub const AUTOPEER_MAXDEPTH: u8 = 4;
	pub const FASTEST_N_RANDOM_POOL: usize = 2;
	pub const ROTATION_HEADROOM_PCT: f64 = 10.0;
	pub const ROTATION_AR_MAX: f64 = 0.5;

	pub const PEERING_COST: f64 = 23.2;
	pub const MAX_PEERING_COST: f64 = 31.5;
	pub const PROPAGATION_COST_MIN: f64 = 13.0;
	pub const PROPAGATION_COST_FLEX: f64 = 3.0;
	pub const PROPAGATION_COST: f64 = 22.5;
	pub const SEQUENTIAL_VALIDATION: bool = true;
	pub const STATIC_SEQUENTIAL: bool = false;
	pub const MAX_INBOUND_SYNCS: usize = 3;
	pub const PROPAGATION_LIMIT: f64 = 256.0;
	pub const SYNC_LIMIT: f64 = Self::PROPAGATION_LIMIT * 40.0;
	pub const DELIVERY_LIMIT: f64 = 1000.0;

	/// Hard cap on the propagation-node path-request job. Aligned with
	/// DESIGN_PRINCIPLES.md §1 send-latency budget: if Transport can't
	/// produce a path in 5 s the propagation node is unreachable and we
	/// abandon the sync attempt rather than spinning forever.
	///
	/// Retained only for non-AppLinks callers and regression comparison.
	/// The iOS/host propagation path now uses a persistent AppLinks-owned
	/// `lxmf.propagation` link instead of this special-cased path job.
	pub const PR_PATH_TIMEOUT: f64 = 5.0;
	/// Maximum time (seconds) a propagation-sync link may remain in
	/// `STATE_PENDING` before it is considered stuck and forcibly torn down so
	/// the next sync request can establish a fresh link with a fresh path.
	pub const PR_LINK_PENDING_TIMEOUT: f64 = 30.0;
	pub const PN_STAMP_THROTTLE: f64 = 180.0;

	pub const JOB_OUTBOUND_INTERVAL: u64 = 1;
	pub const JOB_STAMPS_INTERVAL: u64 = 1;
	pub const JOB_LINKS_INTERVAL: u64 = 1;
	pub const JOB_TRANSIENT_INTERVAL: u64 = 60;
	pub const JOB_STORE_INTERVAL: u64 = 120;
	pub const JOB_PEERSYNC_INTERVAL: u64 = 6;
	pub const JOB_PEERINGEST_INTERVAL: u64 = Self::JOB_PEERSYNC_INTERVAL;
	pub const JOB_ROTATE_INTERVAL: u64 = 56 * Self::JOB_PEERINGEST_INTERVAL;

	pub const PR_IDLE: u8 = 0x00;
	pub const PR_PATH_REQUESTED: u8 = 0x01;
	pub const PR_LINK_ESTABLISHING: u8 = 0x02;
	pub const PR_LINK_ESTABLISHED: u8 = 0x03;
	pub const PR_REQUEST_SENT: u8 = 0x04;
	pub const PR_RECEIVING: u8 = 0x05;
	pub const PR_RESPONSE_RECEIVED: u8 = 0x06;
	pub const PR_COMPLETE: u8 = 0x07;
	pub const PR_NO_PATH: u8 = 0xf0;
	pub const PR_LINK_FAILED: u8 = 0xf1;
	pub const PR_TRANSFER_FAILED: u8 = 0xf2;
	pub const PR_NO_IDENTITY_RCVD: u8 = 0xf3;
	pub const PR_NO_ACCESS: u8 = 0xf4;
	pub const PR_FAILED: u8 = 0xfe;

	pub const PR_ALL_MESSAGES: usize = 0x00;
	pub const DUPLICATE_SIGNAL: &'static str = "lxmf_duplicate";

	pub const STATS_GET_PATH: &'static str = "/pn/get/stats";
	pub const SYNC_REQUEST_PATH: &'static str = "/pn/peer/sync";
	pub const UNPEER_REQUEST_PATH: &'static str = "/pn/peer/unpeer";

	pub fn new(
		identity: Option<Identity>,
		storagepath: String,
		autopeer: Option<bool>,
		autopeer_maxdepth: Option<u8>,
		propagation_limit: Option<f64>,
		delivery_limit: Option<f64>,
		sync_limit: Option<f64>,
		enforce_ratchets: bool,
		enforce_stamps: bool,
		static_peers: Vec<Vec<u8>>,
		max_peers: Option<usize>,
		from_static_only: bool,
		sync_strategy: u8,
		propagation_cost: f64,
		propagation_cost_flexibility: f64,
		peering_cost: f64,
		max_peering_cost: f64,
		name: Option<String>,
	) -> Result<Arc<Mutex<Self>>, String> {
		let identity = identity.unwrap_or_else(|| Identity::new(true));
		let storagepath = format!("{}/lxmf", storagepath);
		let ratchetpath = format!("{}/ratchets", storagepath);
		let propagation_limit = propagation_limit.unwrap_or(Self::PROPAGATION_LIMIT);
		let delivery_limit = delivery_limit.unwrap_or(Self::DELIVERY_LIMIT);
		let mut propagation_cost = propagation_cost;
		if propagation_cost < Self::PROPAGATION_COST_MIN {
			propagation_cost = Self::PROPAGATION_COST_MIN;
		}

		let mut propagation_destination = Destination::new_inbound(
			Some(identity.clone()),
			DestinationType::Single,
			APP_NAME.to_string(),
			vec!["propagation".to_string()],
		)?;
		propagation_destination.set_link_cost(Self::PROPAGATION_LINK_COST);

		let (outbound_wake_tx, outbound_wake_rx) = mpsc::channel::<()>();

		let router = Arc::new(Mutex::new(LXMRouter {
			pending_inbound: Vec::new(),
			pending_outbound: Vec::new(),
			failed_outbound: Vec::new(),
			outbound_links: HashMap::new(),
			// inbound_links lives in AppLinks::REGISTRY.inbound_links
			backchannel_identified_links: HashMap::new(),
			delivery_destinations: HashMap::new(),
			delivery_stamp_costs: HashMap::new(),
			message_display_name: None,
			announce_display_name: None,
			name_ledger: Arc::new(NameLedger::open(&storagepath)),
			prioritised_list: Vec::new(),
			ignored_list: Vec::new(),
			allowed_list: Vec::new(),
			control_allowed_list: Vec::new(),
			delivery_filter_strangers: false,
			delivery_allowed_list: HashSet::new(),
			auth_required: false,
			retain_synced_on_node: false,
			default_sync_strategy: sync_strategy,
			processing_inbound: false,
			processing_count: 0,
			name,
			propagation_node: false,
			propagation_node_start_time: None,
			storagepath,
			ratchetpath,
			ratchets_mirror_dir: None,
			ratchets_frozen: false,
			messagepath: None,
			outbound_propagation_node: None,
			outbound_propagation_link: None,
			outbound_propagation_link_created_at: None,
			outbound_propagation_link_identified_id: None,
			outbound_propagation_carrier: None,
			message_storage_limit: None,
			information_storage_limit: None,
			propagation_per_transfer_limit: propagation_limit,
			propagation_per_sync_limit: sync_limit.unwrap_or(propagation_limit),
			delivery_per_transfer_limit: delivery_limit,
			propagation_stamp_cost: propagation_cost,
			propagation_stamp_cost_flexibility: propagation_cost_flexibility,
			peering_cost,
			max_peering_cost,
			retain_on_propagation_success: false,
			sequential_validation: Self::SEQUENTIAL_VALIDATION,
			static_sequential: Self::STATIC_SEQUENTIAL,
			max_inbound_syncs: Self::MAX_INBOUND_SYNCS,
			enforce_ratchets,
			enforce_stamps,
			pending_deferred_stamps: HashMap::new(),
			throttled_peers: HashMap::new(),
			wants_download_on_path_available_from: None,
			wants_download_on_path_available_to: None,
			wants_download_on_path_available_timeout: 0.0,
			propagation_transfer_state: Self::PR_IDLE,
			propagation_transfer_progress: 0.0,
			propagation_transfer_last_result: None,
			propagation_transfer_last_duplicates: None,
			propagation_transfer_max_messages: None,
			prioritise_rotating_unreachable_peers: false,
			active_propagation_links: Vec::new(),
			validated_peer_links: HashMap::new(),
			locally_delivered_transient_ids: HashMap::new(),
			locally_processed_transient_ids: HashMap::new(),
			outbound_stamp_costs: HashMap::new(),
			available_tickets: AvailableTickets::default(),
			outbound_processing_lock: Mutex::new(()),
			cost_file_lock: Mutex::new(()),
			ticket_file_lock: Mutex::new(()),
			stamp_gen_lock: Mutex::new(()),
			state_store: Mutex::new(None),
			peer_store: Mutex::new(None),
			exit_handler_running: false,
			identity,
			propagation_destination,
			control_destination: None,
			client_propagation_messages_received: 0,
			client_propagation_messages_served: 0,
			unpeered_propagation_incoming: 0,
			unpeered_propagation_rx_bytes: 0,
			autopeer: autopeer.unwrap_or(Self::AUTOPEER),
			autopeer_maxdepth: autopeer_maxdepth.unwrap_or(Self::AUTOPEER_MAXDEPTH),
			max_peers: max_peers.unwrap_or(Self::MAX_PEERS),
			from_static_only,
			static_peers,
			peers: HashMap::new(),
			propagation_entries: HashMap::new(),
			peer_distribution_queue: VecDeque::new(),
			delivery_callback: None,
			announce_callback: None,
			sync_complete_callback: None,
			watched_destinations: HashSet::new(),

			self_handle: None,
			message_state_callback: None,
			app_link_packet_callbacks: HashMap::new(),
			outbound_wake_tx,
		}));

		// Register announce handlers BEFORE any locking to avoid deadlock
		// (Python does this early in __init__ before loading cached state)
		let router_clone_for_handlers = router.clone();
		let delivery_handler = delivery_announce_handler(router_clone_for_handlers.clone());
		Transport::register_announce_handler(delivery_handler);
		let propagation_handler = propagation_announce_handler(router_clone_for_handlers.clone());
		Transport::register_announce_handler(propagation_handler);

		// AppLinks owns direct-link lifecycle for watched destinations.
		// EphemeralLink app-links still wake the outbound thread when a
		// destination becomes Ready, while persistent app-links may also
		// hand us a held-open outbound `LinkHandle` via the `link`
		// parameter. `handle_outbound` still owns short-lived delivery
		// links for non-persistent DIRECT sends, while propagation-node
		// sync mirrors the active `lxmf.propagation` handle from AppLinks
		// instead of creating its own outbound link.
		//
		// Callbacks fire on the path-race worker thread; do not lock the
		// router here — spawn a worker that takes the lock.
		let router_for_status_cb = Arc::downgrade(&router);
		AppLinks::register_status_callback(Arc::new(move |dest_hash, status, link| {
			{
				let weak = router_for_status_cb.clone();
				let dest_owned = dest_hash.to_vec();
				let link_handle = link.clone();
				std::thread::spawn(move || {
					let arc = match weak.upgrade() { Some(a) => a, None => return };
					let mut router = match arc.lock() { Ok(g) => g, Err(_) => return };
					let is_propagation_dest = router
						.outbound_propagation_node
						.as_ref()
						.map(|hash| hash == &dest_owned)
						.unwrap_or(false);
					match status {
						rns_app_links::APP_LINK_ACTIVE => {
							if let Some(handle) = link_handle {
								if is_propagation_dest {
									router.install_propagation_link_packet_callback(&handle);
									router.outbound_propagation_link = Some(handle);
									router.outbound_propagation_link_created_at = None;
									router.outbound_propagation_link_identified_id = None;
									if matches!(
										router.propagation_transfer_state,
										LXMRouter::PR_PATH_REQUESTED | LXMRouter::PR_LINK_ESTABLISHING
									) {
										let identity = router.identity.clone();
										let max_messages = router.propagation_transfer_max_messages;
										router.request_messages_from_propagation_node(identity, max_messages);
									}
								} else {
									router.install_registered_app_link_packet_callback(&dest_owned, &handle);
									router.outbound_links.insert(dest_owned.clone(), handle);
								}
							}
							let _ = router.outbound_wake_tx.send(());
						}
						rns_app_links::APP_LINK_DISCONNECTED => {
							if is_propagation_dest {
								let no_path = router
									.outbound_propagation_node
									.as_ref()
									.map(|hash| !Transport::has_path(hash))
									.unwrap_or(false);
								router.clear_outbound_propagation_link_ref();
								if matches!(
									router.propagation_transfer_state,
									LXMRouter::PR_PATH_REQUESTED | LXMRouter::PR_LINK_ESTABLISHING
								) {
									router.acknowledge_sync_completion(Some(if no_path {
										LXMRouter::PR_NO_PATH
									} else {
										LXMRouter::PR_LINK_FAILED
									}));
								} else if matches!(
									router.propagation_transfer_state,
									LXMRouter::PR_LINK_ESTABLISHED
										| LXMRouter::PR_REQUEST_SENT
										| LXMRouter::PR_RECEIVING
								) {
									router.acknowledge_sync_completion(Some(LXMRouter::PR_TRANSFER_FAILED));
								}
							} else {
								router.outbound_links.remove(&dest_owned);
								// LXMF/LXMRouter.py announces a delivery destination only
								// when the application asks. Until 2026-09-22 every closed
								// direct link re-announced all delivery destinations here;
								// public transport nodes rate-limit announces per
								// destination and blocked the Android app for it
								// (Reticulum-rust PARITY-AUDIT-1.5.2.md B22).
							}
						}
						rns_app_links::APP_LINK_NONE => {
							if is_propagation_dest {
								router.clear_outbound_propagation_link_ref();
							} else {
								router.outbound_links.remove(&dest_owned);
							}
						}
						_ => {}
					}
				});
			}
		}));

		if let Ok(mut router_guard) = router.lock() {
			router_guard.self_handle = Some(Arc::downgrade(&router));
			router_guard.load_cached_state();
		}

		// Register as the process-wide global router so
		// `AppLinks::send(message)` can route via this instance without
		// callers threading a router reference through every layer. See
		// the `Sendable for Arc<Mutex<LXMessage>>` impl below.
		if let Ok(mut g) = GLOBAL_ROUTER.lock() {
			*g = Some(Arc::downgrade(&router));
		}

		let job_router = Arc::downgrade(&router);
		thread::spawn(move || {
			while let Some(router) = job_router.upgrade() {
				if let Ok(mut router) = router.lock() {
					router.jobs();
				}
				// Wait for the processing interval, but wake early if a
				// link_established callback signals that outbound work is ready.
				// This keeps the TCP read thread free — callbacks just send on
				// the channel instead of calling process_outbound inline.
				let _ = outbound_wake_rx.recv_timeout(Duration::from_secs(Self::PROCESSING_INTERVAL));
			}
		});

		Ok(router)
	}

	pub fn update_stamp_cost(&mut self, destination_hash: &[u8], stamp_cost: Option<f64>) {
		if let Some(cost) = stamp_cost {
			log(
				format!("Updating outbound stamp cost for {} to {}", prettyhexrep(destination_hash), cost),
				LOG_DEBUG,
				false,
				false,
			);
			let ts = now();
			self.outbound_stamp_costs.insert(destination_hash.to_vec(), (ts, cost));
			if let Ok(guard) = self.state_store.lock() {
				if let Some(store) = guard.as_ref() {
					store.update_stamp_cost(destination_hash, ts, Some(cost));
				}
			}
		} else {
			self.outbound_stamp_costs.remove(destination_hash);
			if let Ok(guard) = self.state_store.lock() {
				if let Some(store) = guard.as_ref() {
					store.remove_stamp_cost(destination_hash);
				}
			}
		}
	}

	pub fn get_outbound_stamp_cost(&self, destination_hash: &[u8]) -> Option<f64> {
		self.outbound_stamp_costs
			.get(destination_hash)
			.map(|entry| entry.1)
	}

	pub fn announce(&mut self, destination_hash: &[u8], attached_interface: Option<String>) -> bool {
		let app_data = self.get_announce_app_data(destination_hash);
		if let Some(destination) = self.delivery_destinations.get_mut(destination_hash) {
			let dest_hex = reticulum_rust::hexrep(destination_hash, false);
			match destination.announce(app_data.as_deref(), false, attached_interface, None, true) {
				Ok(_) => {
					reticulum_rust::log(format!("[LXMF] Announce sent dest={}", dest_hex), reticulum_rust::LOG_NOTICE, false, false);
					// Sync the destination to Transport so its ratchet keys are current
					// (rotate_ratchets() runs during announce, generating new keys).
					// Guard: if RNS 1.6.2 timebase-deferred this announce, destination.ratchets
					// was not rotated/reloaded yet — avoid overwriting Transport's active ratchets
					// with an empty Vec when a ratchet file already exists on disk.
					let deferred_empty_ratchets = destination.ratchets.as_ref().is_some_and(|r| r.is_empty())
						&& destination.ratchets_path.as_ref().is_some_and(|p| std::path::Path::new(p).exists());
					if !deferred_empty_ratchets {
						Transport::update_destination(destination.clone());
					}
					true
				}
				Err(e) => {
					reticulum_rust::log(format!("[LXMF] Announce FAILED dest={}: {}", dest_hex, e), reticulum_rust::LOG_ERROR, false, false);
					false
				}
			}
		} else {
			let dest_hex = reticulum_rust::hexrep(destination_hash, false);
			reticulum_rust::log(format!("[LXMF] Announce: delivery destination {} not registered", dest_hex), reticulum_rust::LOG_ERROR, false, false);
			false
		}
	}

	fn update_delivery_announce_app_data(&mut self, destination_hash: &[u8]) {
		let app_data = self.get_announce_app_data(destination_hash);
		if let Some(destination) = self.delivery_destinations.get_mut(destination_hash) {
			destination.set_default_app_data(app_data.clone());
		}
		// The auto-announce daemon and path responses announce Transport's own
		// copy of the destination, with the published entry's app_data. Keep
		// that entry current, so the next automatic announce carries a changed
		// name (DISPLAY_NAMES.md §2.2) or stamp cost too. Transport's copy is
		// not replaced: it holds the ratchets the daemon rotates.
		// Only an existing entry is updated, checked and written under one
		// Transport lock: an unpublish racing this change stays unpublished.
		Transport::update_published_app_data(destination_hash, app_data.clone());
		// A path request for a destination that is not published is answered
		// with Transport's copy's default app_data: the iOS notification
		// extension runs a copy of the delivery destination it never
		// publishes, and the app's is unpublished until its first publish.
		// Keep that copy current too, in place (its ratchets are kept).
		Transport::update_registered_default_app_data(destination_hash, app_data);
	}

	pub fn get_announce_app_data(&self, destination_hash: &[u8]) -> Option<Vec<u8>> {
		if !self.delivery_destinations.contains_key(destination_hash) {
			return None;
		}

		// DISPLAY_NAMES.md §2.2 / DESIGN_PRINCIPLES.md §9: the announce is heard
		// by the whole network, so it carries ONLY the Announce Display Name —
		// a separate field the user fills in explicitly, labelled as public —
		// and nil by default. Never put the Message Display Name (or any other
		// name) here. Upstream's format, so every LXMF client can show it.
		let display_name = match &self.announce_display_name {
			Some(name) => Value::Binary(name.as_bytes().to_vec()),
			None => Value::Nil,
		};

		let raw_cost = self
			.delivery_stamp_costs
			.get(destination_hash)
			.copied()
			.filter(|c| c.is_finite() && *c > 0.0 && *c < reticulum_rust::transport::STAMP_COST_CAP)
			.map(crate::lx_stamper::quantize_cost);
		let ceil_cost = raw_cost
			.map(|c| Value::Integer((c.ceil() as i64).into()))
			.unwrap_or(Value::Nil);
		let frac_cost = raw_cost.map(Value::F64).unwrap_or(Value::Nil);
		let supported_functionality = Value::Array(vec![Value::Integer(
			crate::lxmf::SF_COMPRESSION.into(),
		)]);

		let mut buf = Vec::new();
		// LXMF 1.3.2 4-element format: [display_name, ceil(cost)|nil, [SF_COMPRESSION], cost_f64|nil]
		let payload = Value::Array(vec![display_name, ceil_cost, supported_functionality, frac_cost]);
		if write_value(&mut buf, &payload).is_ok() {
			Some(buf)
		} else {
			None
		}
	}

	/// DISPLAY_NAMES.md §4.1: set the Message Display Name at runtime (no
	/// stack restart). The name is cleaned (§3); returns what will be sent,
	/// `None` when it cleans to nothing.
	pub fn set_message_display_name(&mut self, name: Option<&str>) -> Option<String> {
		self.message_display_name = name.and_then(|n| display_name::clean(n.as_bytes()));
		self.message_display_name.clone()
	}

	/// DISPLAY_NAMES.md §2.2: set the Announce Display Name at runtime. The
	/// name is cleaned with the announce rules (§3; "Anonymous Peer" is
	/// none), and the app_data of every delivery destination is refreshed at
	/// once, so the next announce carries it. Returns the stored name.
	pub fn set_announce_display_name(&mut self, name: Option<&str>) -> Option<String> {
		self.announce_display_name = name.and_then(|n| display_name::clean_announce(n.as_bytes()));
		let hashes: Vec<Vec<u8>> = self.delivery_destinations.keys().cloned().collect();
		for hash in hashes {
			self.update_delivery_announce_app_data(&hash);
		}
		self.announce_display_name.clone()
	}

	/// DISPLAY_NAMES.md §4.1: decide, once, whether `lxm` carries the Message
	/// Display Name, and write the decision into its fields.
	pub fn prepare_display_name(&self, lxm: &mut LXMessage) {
		self.name_ledger.prepare_outbound(self.message_display_name.as_deref(), lxm, name_ledger::unix_now());
	}

	pub fn get_propagation_node_announce_metadata(&self) -> Value {
		let mut entries = vec![
			(
				Value::Integer((crate::lxmf::PN_META_IMPL_NAME as i64).into()),
				Value::String("lxmd".into()),
			),
			(
				Value::Integer((crate::lxmf::PN_META_VERSION as i64).into()),
				Value::String(crate::version::VERSION.into()),
			),
		];
		if let Some(name) = &self.name {
			entries.push((
				Value::Integer((crate::lxmf::PN_META_NAME as i64).into()),
				Value::Binary(name.as_bytes().to_vec()),
			));
		}
		Value::Map(entries)
	}

	pub fn get_propagation_node_app_data(&self) -> Vec<u8> {
		let node_state = self.propagation_node && !self.from_static_only;
		let prop_cost = crate::lx_stamper::quantize_cost(self.propagation_stamp_cost);
		let prop_flex = crate::lx_stamper::quantize_cost(self.propagation_stamp_cost_flexibility);
		let peer_cost = crate::lx_stamper::quantize_cost(self.peering_cost);
		let ceil_costs = Value::Array(vec![
			Value::Integer((prop_cost.ceil() as i64).into()),
			Value::Integer((prop_flex.ceil() as i64).into()),
			Value::Integer((peer_cost.ceil() as i64).into()),
		]);
		let frac_costs = Value::Array(vec![
			Value::F64(prop_cost),
			Value::F64(prop_flex),
			Value::F64(peer_cost),
		]);

		let announce_data = Value::Array(vec![
			Value::Boolean(false),
			Value::Integer((now() as i64).into()),
			Value::Boolean(node_state),
			Value::Integer((self.propagation_per_transfer_limit as i64).into()),
			Value::Integer((self.propagation_per_sync_limit as i64).into()),
			ceil_costs,
			self.get_propagation_node_announce_metadata(),
			frac_costs,
		]);

		let mut buf = Vec::new();
		let _ = write_value(&mut buf, &announce_data);
		buf
	}

	pub fn announce_propagation_node(&self) {
		let router_weak = self.self_handle.clone();
		thread::spawn(move || {
			thread::sleep(Duration::from_secs(Self::NODE_ANNOUNCE_DELAY));
			if let Some(router_arc) = router_weak.and_then(|w| w.upgrade()) {
				if let Ok(mut router) = router_arc.lock() {
					let app_data = router.get_propagation_node_app_data();
					// Set default_app_data so path responses also include
					// the propagation node config (stamp cost, limits, etc.)
					router
						.propagation_destination
						.set_default_app_data(Some(app_data.clone()));
					let _ = router
						.propagation_destination
						.announce(Some(&app_data), false, None, None, true);
					if router.control_allowed_list.len() > 1 {
						if let Some(control_dest) = router.control_destination.as_mut() {
							let _ = control_dest.announce(None, false, None, None, true);
						}
					}
				}
			}
		});
	}

	pub fn enable_propagation(&mut self) -> Result<(), String> {
		let messagepath = format!("{}/messagestore", self.storagepath);
		self.messagepath = Some(messagepath.clone());
		// On Synology/userns-remap hosts, create_dir_all may fail even
		// though the directory already exists.  Tolerate that.
		if let Err(e) = fs::create_dir_all(&self.storagepath) {
			if !std::path::Path::new(&self.storagepath).is_dir() {
				return Err(format!("Cannot create storage dir {}: {e}", self.storagepath));
			}
		}
		if let Err(e) = fs::create_dir_all(&messagepath) {
			if !std::path::Path::new(&messagepath).is_dir() {
				return Err(format!("Cannot create messagestore dir {}: {e}", messagepath));
			}
		}

		self.propagation_entries.clear();

		let start = now();
		log("Indexing messagestore...", LOG_NOTICE, false, false);
		if let Ok(entries) = fs::read_dir(&messagepath) {
			for entry in entries.flatten() {
				let filename = entry.file_name().to_string_lossy().to_string();
				if filename.contains(".tmp.") {
					let _ = fs::remove_file(entry.path());
					continue;
				}
				let components: Vec<&str> = filename.split('_').collect();
				if components.len() < 3 {
					continue;
				}

				let hex_len = (HASHLENGTH / 8) * 2;
				if components[0].len() != hex_len {
					continue;
				}

				let received: f64 = match components[1].parse() {
					Ok(value) if value > 0.0 => value,
					_ => continue,
				};

				let stamp_value: f64 = match components[2].parse() {
					Ok(value) => value,
					Err(_) => continue,
				};

				let filepath = entry.path().to_string_lossy().to_string();
				let msg_size = entry.metadata().map(|m| m.len() as usize).unwrap_or(0);

				if msg_size < LXMessage::DESTINATION_LENGTH {
					continue;
				}
				// Lazy startup indexing: read only the 16-byte destination hash header
				// instead of loading full multi-MB message bodies into RAM on boot.
				let mut dest_buf = [0u8; LXMessage::DESTINATION_LENGTH];
				let read_ok = fs::File::open(&filepath)
					.and_then(|mut f| std::io::Read::read_exact(&mut f, &mut dest_buf))
					.is_ok();
				if !read_ok {
					continue;
				}
				let destination_hash = dest_buf.to_vec();

				let transient_id = match decode_hex(components[0]) {
					Some(bytes) => bytes,
					None => continue,
				};

				self.propagation_entries.insert(
					transient_id,
					PropagationEntry {
						destination_hash,
						filepath,
						received,
						size: msg_size,
						handled_peers: Vec::new(),
						unhandled_peers: Vec::new(),
						stamp_value,
					},
				);
			}
		}

		let elapsed = now() - start;
		let mps = if elapsed > 0.0 {
			(self.propagation_entries.len() as f64 / elapsed).floor() as usize
		} else {
			0
		};
		log(
			format!(
				"Indexed {} messages in {}, {} msgs/s",
				self.propagation_entries.len(),
				prettytime(elapsed, false, false),
				mps
			),
			LOG_NOTICE,
			false,
			false,
		);

		log("Rebuilding peer synchronisation states...", LOG_NOTICE, false, false);
		let peer_db_path = PathBuf::from(&self.storagepath).join(crate::peer_store::DB_FILE);
		if let Ok(store) = crate::peer_store::PeerStore::open(peer_db_path) {
			let stored_peers = store.load_all();
			if let Ok(mut guard) = self.peer_store.lock() {
				*guard = Some(store);
			}
			for sp in stored_peers {
				if let Some(router_weak) = self.self_handle.clone() {
					if let Ok(peer) = LXMPeer::from_stored_parts(&sp.record, sp.handled_ids, sp.unhandled_ids, router_weak) {
						if self.static_peers.contains(&peer.destination_hash) && peer.last_heard == 0.0 {
							Transport::request_path(&peer.destination_hash, None, None, None, None);
						}
						if peer.identity.is_some() {
							let dest_hash = peer.destination_hash.clone();
							self.peers.insert(dest_hash, Arc::new(Mutex::new(peer)));
						}
					}
				}
			}
		}
		let peers_storage_path = format!("{}/peers", self.storagepath);
		if let Ok(peers_data) = fs::read(&peers_storage_path) {
			if !peers_data.is_empty() {
				if let Ok(serialised_peers) = rmp_serde::from_slice::<Vec<Vec<u8>>>(&peers_data) {
					let mut imported = 0usize;
					for peer_bytes in serialised_peers.into_iter() {
						if let Some(router_weak) = self.self_handle.clone() {
							if let Ok(peer) = LXMPeer::from_bytes(&peer_bytes, router_weak) {
								if self.static_peers.contains(&peer.destination_hash) && peer.last_heard == 0.0 {
									Transport::request_path(&peer.destination_hash, None, None, None, None);
								}
								if peer.identity.is_some() {
									let dest_hash = peer.destination_hash.clone();
									self.peers.entry(dest_hash).or_insert_with(|| Arc::new(Mutex::new(peer)));
									imported += 1;
								}
							}
						}
					}
					if imported > 0 {
						self.save_peers();
						let _ = fs::rename(&peers_storage_path, format!("{}.imported", peers_storage_path));
					}
				} else {
					log(format!("Could not load propagation node peering data from {}", peers_storage_path), LOG_ERROR, false, false);
				}
			}
		}

		for static_peer in self.static_peers.clone() {
			if !self.peers.contains_key(&static_peer) {
				log(
					format!("Activating static peering with {}", prettyhexrep(&static_peer)),
					LOG_NOTICE,
					false,
					false,
				);
				if let Some(router_weak) = self.self_handle.clone() {
					let peer = LXMPeer::new(router_weak, static_peer.clone(), self.default_sync_strategy);
					if peer.last_heard == 0.0 {
						Transport::request_path(&static_peer, None, None, None, None);
					}
					self.peers.insert(static_peer, Arc::new(Mutex::new(peer)));
				}
			}
		}

		let node_stats_path = format!("{}/node_stats", self.storagepath);
		if let Ok(data) = fs::read(&node_stats_path) {
			if let Ok(stats) = rmp_serde::from_slice::<HashMap<String, u64>>(&data) {
				if let Some(value) = stats.get("client_propagation_messages_received") {
					self.client_propagation_messages_received = *value;
				}
				if let Some(value) = stats.get("client_propagation_messages_served") {
					self.client_propagation_messages_served = *value;
				}
				if let Some(value) = stats.get("unpeered_propagation_incoming") {
					self.unpeered_propagation_incoming = *value;
				}
				if let Some(value) = stats.get("unpeered_propagation_rx_bytes") {
					self.unpeered_propagation_rx_bytes = *value;
				}
			}
		}

		self.propagation_node = true;
		self.propagation_node_start_time = Some(now());

		let router_weak = self.self_handle.clone();
		self.propagation_destination.set_link_established_callback(Some(Arc::new(move |link| {
			if let Some(router_arc) = router_weak.as_ref().and_then(|w| w.upgrade()) {
				if let Ok(mut router) = router_arc.lock() {
					router.propagation_link_established(link);
				}
			}
		})));

		let router_weak_packet = self.self_handle.clone();
		self.propagation_destination.set_packet_callback(Some(Arc::new(move |data, packet| {
			if let Some(router_arc) = router_weak_packet.as_ref().and_then(|w| w.upgrade()) {
				if let Ok(mut router) = router_arc.lock() {
					router.propagation_packet(data, packet);
				}
			}
		})));

		let router_weak_offer = self.self_handle.clone();
		self.propagation_destination.register_request_handler(
			LXMPeer::OFFER_REQUEST_PATH.to_string(),
			Some(Arc::new(move |path, data, request_id, remote_identity, _link, requested_at| {
				if let Some(router_arc) = router_weak_offer.as_ref().and_then(|w| w.upgrade()) {
					if let Ok(mut router) = router_arc.lock() {
						return router.offer_request(path, data, request_id, remote_identity, requested_at);
					}
				}
				Vec::new()
			})),
			ALLOW_ALL,
			None,
			false,
		)?;

		let router_weak3 = self.self_handle.clone();
		self.propagation_destination.register_request_handler(
			LXMPeer::MESSAGE_GET_PATH.to_string(),
			Some(Arc::new(move |path, data, request_id, remote_identity, _link, requested_at| {
				if let Some(router_arc) = router_weak3.as_ref().and_then(|w| w.upgrade()) {
					if let Ok(mut router) = router_arc.lock() {
						return router.message_get_request(path, data, request_id, remote_identity, requested_at);
					}
				}
				Vec::new()
			})),
			ALLOW_ALL,
			None,
			false,
		)?;

		self.control_allowed_list = vec![self.identity.hash.clone().expect("Router identity hash missing")];
		let mut control_destination = Destination::new_inbound(
			Some(self.identity.clone()),
			DestinationType::Single,
			APP_NAME.to_string(),
			vec!["propagation".to_string(), "control".to_string()],
		)?;

		let allow_list = Some(self.control_allowed_list.clone());
		let router_weak4 = self.self_handle.clone();
		control_destination.register_request_handler(
			Self::STATS_GET_PATH.to_string(),
			Some(Arc::new(move |path, data, request_id, remote_identity, _link, requested_at| {
				if let Some(router_arc) = router_weak4.as_ref().and_then(|w| w.upgrade()) {
					if let Ok(mut router) = router_arc.lock() {
						return router.stats_get_request(path, data, request_id, remote_identity, requested_at);
					}
				}
				Vec::new()
			})),
			ALLOW_LIST,
			allow_list.clone(),
			false,
		)?;

		let router_weak5 = self.self_handle.clone();
		control_destination.register_request_handler(
			Self::SYNC_REQUEST_PATH.to_string(),
			Some(Arc::new(move |path, data, request_id, remote_identity, _link, requested_at| {
				if let Some(router_arc) = router_weak5.as_ref().and_then(|w| w.upgrade()) {
					if let Ok(mut router) = router_arc.lock() {
						return router.peer_sync_request(path, data, request_id, remote_identity, requested_at);
					}
				}
				Vec::new()
			})),
			ALLOW_LIST,
			allow_list.clone(),
			false,
		)?;

		let router_weak6 = self.self_handle.clone();
		control_destination.register_request_handler(
			Self::UNPEER_REQUEST_PATH.to_string(),
			Some(Arc::new(move |path, data, request_id, remote_identity, _link, requested_at| {
				if let Some(router_arc) = router_weak6.as_ref().and_then(|w| w.upgrade()) {
					if let Ok(mut router) = router_arc.lock() {
						return router.peer_unpeer_request(path, data, request_id, remote_identity, requested_at);
					}
				}
				Vec::new()
			})),
			ALLOW_LIST,
			allow_list,
			false,
		)?;

		Transport::register_destination(self.propagation_destination.clone());
		Transport::register_destination(control_destination.clone());
		self.control_destination = Some(control_destination);

		// Set default_app_data immediately so path responses include
		// propagation node config (stamp cost, limits, etc.) even
		// before the deferred initial announce fires.
		let app_data = self.get_propagation_node_app_data();
		self.propagation_destination.set_default_app_data(Some(app_data));

		// Update the already-registered destination so Transport has
		// the copy with default_app_data set.
		Transport::update_destination(self.propagation_destination.clone());

		self.announce_propagation_node();
		Ok(())
	}

	pub fn disable_propagation(&mut self) {
		self.propagation_node = false;
		self.announce_propagation_node();
	}

	pub fn cancel_propagation_node_requests(&mut self) {
		self.clear_outbound_propagation_link_ref();
		self.acknowledge_sync_completion(None);
	}

	pub fn set_message_storage_limit(
		&mut self,
		kilobytes: Option<u64>,
		megabytes: Option<u64>,
		gigabytes: Option<u64>,
	) -> Result<(), String> {
		let mut limit_bytes = 0u64;
		if let Some(kb) = kilobytes {
			limit_bytes = limit_bytes.saturating_add(kb.saturating_mul(1000));
		}
		if let Some(mb) = megabytes {
			limit_bytes = limit_bytes.saturating_add(mb.saturating_mul(1_000_000));
		}
		if let Some(gb) = gigabytes {
			limit_bytes = limit_bytes.saturating_add(gb.saturating_mul(1_000_000_000));
		}

		if limit_bytes == 0 {
			self.message_storage_limit = None;
			return Ok(());
		}

		self.message_storage_limit = Some(limit_bytes);
		Ok(())
	}

	pub fn message_storage_limit(&self) -> Option<u64> {
		self.message_storage_limit
	}

	pub fn set_information_storage_limit(
		&mut self,
		kilobytes: Option<u64>,
		megabytes: Option<u64>,
		gigabytes: Option<u64>,
	) -> Result<(), String> {
		let mut limit_bytes = 0u64;
		if let Some(kb) = kilobytes {
			limit_bytes = limit_bytes.saturating_add(kb.saturating_mul(1000));
		}
		if let Some(mb) = megabytes {
			limit_bytes = limit_bytes.saturating_add(mb.saturating_mul(1_000_000));
		}
		if let Some(gb) = gigabytes {
			limit_bytes = limit_bytes.saturating_add(gb.saturating_mul(1_000_000_000));
		}

		if limit_bytes == 0 {
			self.information_storage_limit = None;
			return Ok(());
		}

		self.information_storage_limit = Some(limit_bytes);
		Ok(())
	}

	pub fn information_storage_limit(&self) -> Option<u64> {
		self.information_storage_limit
	}

	pub fn information_storage_size(&self) -> Option<u64> {
		None
	}

	pub fn delivery_link_available(&self, destination_hash: &[u8]) -> bool {
		self.outbound_links.contains_key(destination_hash)
			|| AppLinks::has_inbound(destination_hash)
	}

	pub fn set_active_propagation_node(&mut self, destination_hash: Vec<u8>) -> Result<(), String> {
		self.set_outbound_propagation_node(destination_hash)
	}

	pub fn set_retain_node_lxms(&mut self, retain: bool) {
		self.retain_synced_on_node = retain;
	}

	pub fn get_size(&self, transient_id: &[u8]) -> Option<usize> {
		self.propagation_entries.get(transient_id).map(|entry| entry.size)
	}

	pub fn get_weight(&self, transient_id: &[u8]) -> f64 {
		if let Some(entry) = self.propagation_entries.get(transient_id) {
			let age_weight = ((now() - entry.received) / 60.0 / 60.0 / 24.0 / 4.0).max(1.0);
			let priority_weight = if self.prioritised_list.contains(&entry.destination_hash) {
				0.1
			} else {
				1.0
			};
			priority_weight * age_weight * entry.size as f64
		} else {
			0.0
		}
	}

	pub fn get_stamp_value(&self, transient_id: &[u8]) -> Option<f64> {
		self.propagation_entries.get(transient_id).map(|entry| entry.stamp_value)
	}

	pub fn process_outbound(&mut self) {
		// DESIGN_PRINCIPLES §1 ("Panic at the end", James, 2026-10-10): the
		// threads the pass's debug panics run on are not joined; each panics
		// on its own, holding nothing.
		let _ = self.process_outbound_pass();
	}

	/// One pass over the outbound queue ([`Self::process_outbound`]).
	/// Returns the threads on which, in a debug build, the §1 violations of
	/// the sends it let go of panic (`app_links::assert_after_the_outcome`);
	/// tests join them. Empty in a release build.
	pub(crate) fn process_outbound_pass(&mut self) -> Vec<thread::JoinHandle<()>> {
		log(format!("[POB] enter pending={}", self.pending_outbound.len()), LOG_VERBOSE, false, false);
		let _guard = match self.outbound_processing_lock.lock() {
			Ok(guard) => {
				guard
			}
			Err(_err) => {
				return Vec::new();
			}
		};

		let mut index = 0;
		// §1: the violations recorded on each send this pass lets go of (its
		// transfers' silences, its total time), asserted (debug) at its end
		// (`send_violations`).
		let mut concluded_violations: Vec<Vec<String>> = Vec::new();
		let mut backchannel_setup_links: Vec<(LinkHandle, Vec<u8>)> = Vec::new();
		let mut propagation_links_to_open: Vec<(Vec<u8>, String)> = Vec::new();
		while index < self.pending_outbound.len() {
			let message = self.pending_outbound[index].clone();
			let mut remove = false;
			let message_lock = message.lock();
			if let Ok(mut lxm) = message_lock {
				let message_label = lxm
					.message_id
					.as_ref()
					.or(lxm.hash.as_ref())
					.map(|id| hexrep(id, false))
					.unwrap_or_else(|| prettyhexrep(&lxm.destination_hash));
				// (unconditional per-message state log removed — generated 900k+ lines/25s
				// because every outbound_wake wakes the job loop; individual action
				// branches below already log their transitions)

				// NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §1
				//
				// §1 is a DEVELOPER ASSERTION, not a production fallback.
				//
				// If a message sits in the outbound pipeline longer than
				// SEND_LATENCY_LIMIT_SECS (5 s), some upstream component
				// is broken — wrong ordering, missing readiness signal,
				// silent retry loop, etc. The correct response is to
				// FIX THE CODE, not to "gracefully" fail the message at
				// runtime (which would just hide the bug).
				//
				// Therefore:
				//   * every build   → log loudly ([SEND-ASSERT] + an
				//                     ERROR line), record the line on
				//                     the message (`send_violations`),
				//                     but DO NOT mutate state. The
				//                     message remains stuck, the user
				//                     sees the bug, the log surfaces
				//                     it, and we fix the upstream cause
				//                     in the next iteration. Do NOT
				//                     call fail_message / remove here
				//                     — that would launder a §1
				//                     violation into a normal
				//                     failed-send and let the bug ship
				//                     to the next release.
				//   * debug builds  → also panic, with the recorded
				//                     line, which names the message and
				//                     its method and state ("Panic at
				//                     the end", James, 2026-10-10):
				//                     once this pass has let go of the
				//                     message, its outcome decided and
				//                     handled, on a thread of its own
				//                     (end of `process_outbound_pass`),
				//                     never here. This pass holds the
				//                     router's lock (its caller's), the
				//                     message's and
				//                     `outbound_processing_lock`: a
				//                     panic here poisoned them, every
				//                     later pass returned at the
				//                     poisoned processing lock, and all
				//                     messaging stopped. A message the
				//                     pass keeps keeps its record, for
				//                     the pass that lets go of it.
				//
				// Do not add any "graceful" handling. Do not add a retry.
				// Do not silently downgrade method. If §1 fires we
				// change the code, not the behavior.
				//
				// DESIGN_PRINCIPLES §1, bulk transfers (James, 2026-09-30): a
				// send whose payload goes as a Resource is NOT measured by
				// its total time: a photo legitimately takes minutes. From
				// its Resource's advertisement on, the transfer must show
				// progress (a request served, its proof) at least every
				// 5 s; a longer silence is the §1 violation, and it is
				// never used to fail the send: the Resource's own events
				// (concluded, failed, link closed) decide it. So it is not
				// asserted as above ("Panic at the end", James, 2026-10-10):
				// here, in every build, it is logged ([SEND-ASSERT] + an
				// ERROR line) and recorded on the message
				// (`send_violations`), with no state change. This pass
				// holds the router's lock (its caller's), the message's and
				// `outbound_processing_lock`: a panic here poisoned them,
				// the message's next `if let Ok(..) = lock()` (its progress,
				// its proof: `mark_delivered_shared`) skipped, and every
				// later pass returned at the poisoned processing lock, so
				// the assertion decided the send. In a debug build the
				// recorded violations panic once this pass has let go of
				// the message, its outcome decided and handled, on a thread
				// of their own (end of `process_outbound_pass`).
				// `transfer_silence` hands each silence over once, whether
				// it is still running or ended between two passes. Each
				// Resource is watched from its advertisement to its end: a
				// tier handover's path race and link setup lie between two
				// Resources and are not a silence. The events come from
				// `transfer_progress_reporter` (AppLinks) and the Resource's
				// own callbacks (LXMessage::as_resource). Until the payload
				// is handed over as a Resource the assertion below measures
				// the send from its start, as it does a packet send
				// (`measured_by_transfer_progress`). Until 2026-10-01 it
				// measured these sends throughout, and a moving 14-part
				// photo on the Pixel tripped it at 5.23 s, 0.8 s after its
				// last part request.
				// NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §1
				if let Some(silence) = lxm.transfer_silence(now()) {
					let msg = format!(
						"DESIGN_PRINCIPLES §1 VIOLATION: POB message [{}] \
						 Resource transfer silent for {:.2}s{} (limit {:.1}s \
						 between progress events; total time is not measured) \
						 — method={} state={} progress={:.2} — FIX THE CODE.",
						message_label, silence.seconds,
						if silence.ended { ", over before this pass" } else { "" },
						reticulum_rust::send_assertion::SEND_LATENCY_LIMIT_SECS,
						lxm.method, lxm.state, lxm.progress,
					);
					eprintln!("[SEND-ASSERT] {}", msg);
					log(&msg, LOG_ERROR, false, false);
					lxm.send_violations.push(msg);
					// Intentionally no state change: the silence is
					// never used to fail the send (§1, bulk transfers).
				}

				if !LXMessage::is_success_state(lxm.state)
					&& lxm.state != LXMessage::CANCELLED
					&& lxm.state != LXMessage::REJECTED
					&& lxm.state != LXMessage::FAILED
					// NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §1
					// PROPAGATED messages wait for a propagation-node link to reach
					// STATE_ACTIVE (up to 18 s per link-establishment cycle) before
					// uploading.  The 5 s §1 wall-clock threshold does not apply here;
					// the correct guardrail is MAX_DELIVERY_ATTEMPTS (link-cycle count),
					// which is enforced below in the PROPAGATED branch.
					&& lxm.method != LXMessage::PROPAGATED
					// §1, bulk transfers: a payload handed over to go as a
					// Resource is measured by its progress, above, not by its
					// total time. Until the hand-over it is measured here.
					// NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §1
					&& !lxm.measured_by_transfer_progress()
				{
					if let Some(ts) = lxm.timestamp {
						let elapsed = now() - ts;
						if elapsed > reticulum_rust::send_assertion::SEND_LATENCY_LIMIT_SECS
							&& !lxm.violation_reported  // log once per send attempt — NEVER REMOVE EVER §1
						{
							lxm.violation_reported = true;
							let msg = format!(
								"DESIGN_PRINCIPLES §1 VIOLATION: POB message [{}] \
								 stuck for {:.2}s (limit {:.1}s) — method={} \
								 attempts={} state={} — FIX THE CODE.",
								message_label, elapsed,
								reticulum_rust::send_assertion::SEND_LATENCY_LIMIT_SECS,
								lxm.method, lxm.delivery_attempts, lxm.state,
							);
							// "Panic at the end" (see the comment block
							// above): in every build logged and recorded
							// here; in a debug build it panics once this
							// pass has let go of the message, its outcome
							// handled, on a thread of its own.
							eprintln!("[SEND-ASSERT] {}", msg);
							log(&msg, LOG_ERROR, false, false);
							lxm.send_violations.push(msg);
							// Intentionally no state change — see
							// comment block above.
						}
					}
				}

				if lxm.state == LXMessage::DELIVERED {
					// DISPLAY_NAMES.md §4.1: the recipient has the name it carried.
					self.name_ledger.record_delivered(&lxm, name_ledger::unix_now());

					if lxm.include_ticket {
						let ts = now();
						self.available_tickets
							.last_deliveries
							.insert(lxm.destination_hash.clone(), ts);
						if let Ok(guard) = self.state_store.lock() {
							if let Some(store) = guard.as_ref() {
								store.mark_last_ticket_delivery(&lxm.destination_hash, ts);
							}
						}
					}

					// Fire state-change callback so the app knows without polling.
					if let Some(hash) = lxm.hash.as_ref() {
						self.fire_message_state(hash, LXMessage::DELIVERED);
					}

					// Prepare link for backchannel communications (matches Python LXMRouter.py L2527-2540)
					// After delivery, we identify on our outbound link and set up delivery callbacks
					// so the remote peer can send messages BACK to us on the same link.
					if lxm.method == LXMessage::DIRECT {
						let dest_hash = lxm.destination_hash.clone();
						if let Some(direct_link) = self.outbound_links.get(&dest_hash).cloned() {
							let is_initiator = direct_link.initiator;
							if is_initiator {
								// Step 1: Identify if not already done
								if !self.backchannel_identified_links.contains_key(&dest_hash) {
									let source_hash = lxm.source_hash.clone();
									let backchannel_identity = self.delivery_destinations.get(&source_hash)
										.and_then(|d| d.identity.clone());
									if let Some(identity) = backchannel_identity {
										match direct_link.identify(&identity) {
											Ok(()) => {
												self.backchannel_identified_links.insert(dest_hash.clone(), true);
												log(format!(
													"Performed backchannel identification on outbound link to {}",
													hexrep(&dest_hash, false)
												), LOG_NOTICE, false, false);
											},
											Err(e) => {
												log(format!(
													"Backchannel identify error: {}",
													e
												), LOG_NOTICE, false, false);
											},
										}
									}
								}
								// Step 2: ALWAYS set up delivery callbacks on the outbound link
								// so we can RECEIVE messages from the peer on this same link.
								// This must happen even if identify was done earlier (pre-send).
								// Deferred until after the loop to avoid borrow conflict with _guard.
								backchannel_setup_links.push((direct_link.clone(), dest_hash.clone()));
							}
						}
					}

					remove = true;
				} else if lxm.method == LXMessage::DIRECT && lxm.state == LXMessage::SENT {
					// NEVER REMOVE EVER — §1,§3: DIRECT fire-and-forget terminal.
					// Bytes were transmitted over an active link; SENT was set immediately
					// in send_with_handle DIRECT PACKET branch. No retry (§3). §1 satisfied.
					// Note: if DELIVERED fired first (fast LRPROOF, e.g. Retichat↔Retichat)
					// the DELIVERED branch above this one wins — SENT is never reached.
					if let Some(hash) = lxm.hash.as_ref() {
						self.fire_message_state(hash, LXMessage::SENT);
					}
					remove = true;
				} else if lxm.method == LXMessage::PROPAGATED && lxm.state == LXMessage::SENT {
					if let Some(hash) = lxm.hash.as_ref() {
						self.fire_message_state(hash, LXMessage::SENT);
					}
					remove = true;
				} else if lxm.state == LXMessage::CANCELLED {
					if let Some(hash) = lxm.hash.as_ref() {
						self.fire_message_state(hash, LXMessage::CANCELLED);
					}
					if let Some(callback) = lxm.failed_callback() {
						callback(&lxm);
					}
					remove = true;
				} else if lxm.state == LXMessage::REJECTED {
					if let Some(hash) = lxm.hash.as_ref() {
						self.fire_message_state(hash, LXMessage::REJECTED);
					}
					if let Some(callback) = lxm.failed_callback() {
						callback(&lxm);
					}
					remove = true;
				} else {
					if lxm.progress < 0.01 {
						lxm.progress = 0.01;
					}

					match lxm.method {
						LXMessage::OPPORTUNISTIC => {
							if lxm.delivery_attempts <= Self::MAX_DELIVERY_ATTEMPTS {
								let dest_hash = lxm.destination_hash.clone();
								if lxm.next_delivery_attempt.map(|t| now() > t).unwrap_or(true) {
									if lxm.delivery_attempts >= Self::MAX_PATHLESS_TRIES && !Transport::has_path(&dest_hash) {
										log(
											format!("Requesting path to {} after {} pathless tries", prettyhexrep(&dest_hash), lxm.delivery_attempts),
											LOG_DEBUG,
											false,
											false,
										);
										lxm.delivery_attempts += 1;
										Transport::request_path(&dest_hash, None, None, None, None);
										lxm.next_delivery_attempt = Some(now() + Self::PATH_REQUEST_WAIT);
										lxm.progress = 0.01;
									} else if lxm.delivery_attempts == Self::MAX_PATHLESS_TRIES + 1
										&& Transport::has_path(&dest_hash)
									{
										log(
											format!("Rediscovering path to {} after failed opportunistic attempt", prettyhexrep(&dest_hash)),
											LOG_DEBUG,
											false,
											false,
										);
										lxm.delivery_attempts += 1;
										if let Some(reticulum) = Reticulum::get_instance() {
											if let Ok(reticulum) = reticulum.lock() {
												let _ = reticulum.drop_path(&dest_hash);
											}
										}
										let dest_clone = dest_hash.clone();
										thread::spawn(move || {
											thread::sleep(Duration::from_millis(500));
											Transport::request_path(&dest_clone, None, None, None, None);
										});
										lxm.next_delivery_attempt = Some(now() + Self::PATH_REQUEST_WAIT);
										lxm.progress = 0.01;
									} else {
										lxm.delivery_attempts += 1;
										lxm.next_delivery_attempt = Some(now() + Self::DELIVERY_RETRY_WAIT);
										match lxm.send_with_handle(Some(message.clone())) {
										Ok(_) => {}
										Err(_e) => {}
										}
									}
								}
							} else {
								self.fail_message(&mut lxm);
								remove = true;
							}
						}
						LXMessage::DIRECT => {
							let dest_hash = lxm.destination_hash.clone();

						if AppLinks::contains(&dest_hash) {
							// ── AppLinks-owned DIRECT send ─────────────────────────
							//
							// AppLinks drives the full 3-tier send hierarchy:
							//   Tier 1: inbound link (peer opened to us)
							//   Tier 2: cached outbound link from a previous tier-3
							//   Tier 3: expire_path + race_path + new link + send
							//
							// Process-outbound just manages message lifecycle state.
							// AppLinks::send fires on a background thread; the
							// on_delivered / on_all_tiers_failed callbacks flip
							// receipt_timed_out / state and the next POB tick sees them.
							//
							// NEVER ADD A PROPAGATED DOWNGRADE HERE.
							// NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §1

							// Terminal states.
							if lxm.state == LXMessage::SENT || lxm.state == LXMessage::DELIVERED {
								remove = true;
							}

							// Timer P signal: AppLinks fired on_propagation_needed (5 s without
							// delivery and without transfer progress).
							// Signal the caller to start a parallel propagation send while
							// the direct send is still running.
							// NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §1
							if !remove && lxm.needs_prop_fallback {
								lxm.needs_prop_fallback = false;
								if !LXMessage::is_success_state(lxm.state) {
									if let Some(hash) = lxm.hash.as_ref() {
										self.fire_message_state(hash, LXMessage::PROP_FALLBACK_REQUESTED);
									}
								}
							}

							// SENDING: AppLinks::send is in flight.
							// Timer P is handled above even while SENDING; everything else waits
							// for the next non-SENDING tick.
							// index increments at end of loop body so the next job tick re-checks.
							// NEVER REMOVE EVER — do NOT add `continue` here; it skips the
							// `if remove { pending_outbound.remove(index) }` cleanup at the end
							// of the while loop body (which is outside this if-let block).
							if !remove && lxm.state != LXMessage::SENDING {

							// Failure: on_failed fired. Every tier AppLinks fired has failed on
							// its own event, or no tier could fire (app-links SendOutcome). A
							// packet tier fails on its receipt timeout, or the backstop when
							// that callback never comes. A Resource tier fails only when its
							// Resource concludes without COMPLETE, never on a clock. Until
							// 2026-09-29 tier 3 alone decided this, while tier 1's Resource
							// could still be moving.
							// AppLinks::send is a one-shot 3-tier call; fail immediately.
							// No retry (§3).
							// NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §1,§3
							if lxm.receipt_timed_out {
								log(
									format!("[POB][{}] DIRECT AppLinks all tiers failed (receipt_timed_out)",
										message_label),
									LOG_NOTICE, false, false,
								);
								lxm.receipt_timed_out = false;
								self.fail_message(&mut lxm);
								remove = true;
								// NEVER REMOVE EVER — do NOT use `continue` or early-return here.
								// Fall through; state=FAILED so the OUTBOUND block below won't fire.
							}

							// OUTBOUND: kick off the tier chain.
							if lxm.state == LXMessage::OUTBOUND && !remove {
								// Pack the message if not already packed.
								// pack(true) stores bytes in lxm.packed and returns Result<(), String>.
								let packed = if let Some(p) = lxm.packed.clone() {
									p
								} else {
									match lxm.pack(true) {
										Ok(()) => match lxm.packed.clone() {
											Some(p) => p,
											None => {
												log(format!("[POB][{}] DIRECT pack succeeded but packed is None — failing", message_label), LOG_ERROR, false, false);
												self.fail_message(&mut lxm);
												remove = true;
												Vec::new()
											}
										},
										Err(e) => {
											log(format!("[POB][{}] DIRECT pack failed: {} — failing", message_label, e), LOG_ERROR, false, false);
											self.fail_message(&mut lxm);
											remove = true;
											Vec::new()
										}
									}
								};
								if packed.is_empty() {
									log(format!("[POB][{}] DIRECT empty packed bytes — failing", message_label), LOG_ERROR, false, false);
									self.fail_message(&mut lxm);
									remove = true;
								}

								if !remove {
									lxm.state = LXMessage::SENDING;
									lxm.violation_reported = false; // reset for this new send attempt — NEVER REMOVE EVER §1
									lxm.begin_transfer_watch(); // §1, bulk transfers: watched from this attempt's own advertisement
									// §1, bulk transfers: a payload over the link MDU goes to
									// AppLinks as a Resource, whose race and link have their
									// own §1 bounds: from here it is measured by its progress.
									// NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §1
									lxm.note_handed_to_app_links();
									lxm.progress = 0.05;
									log(format!("[POB][{}] DIRECT AppLinks::send starting", message_label), LOG_NOTICE, false, false);

									let msg_del = message.clone();
									let msg_prop = message.clone();
									let msg_fail = message.clone();
									let wake_tx_prop = self.outbound_wake_tx.clone();
									AppLinks::send_with_compression(
										&dest_hash,
										packed,
										crate::lxmf::peer_accepts_compression(&dest_hash),
										Arc::new(move || {
											// NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §1
											mark_delivered_shared(&msg_del);
										}),
										Arc::new(move || {
											// Timer P: 5 s without delivery and without the
											// transfer moving (a Resource making progress defers it).
											// Set the flag; wake POB to fire PROP_FALLBACK_REQUESTED
											// immediately so the caller can start a parallel prop send.
											// Waits for the message lock (this pass may still hold
											// it) — request_prop_fallback_shared says why that is safe.
											// NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §1
											request_prop_fallback_shared(&msg_prop, &wake_tx_prop);
										}),
										Arc::new(move || {
											// on_failed: every tier that fired has failed on its
											// own event, or no tier could fire. Fires once; a
											// proof after it still reaches on_delivered.
											// NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §1
											// No receipt, so no link to tear down: AppLinks owns its links.
											link_packet_timed_out_shared(&msg_fail, None);
										}),
										// A message over the link MDU travels as a Resource:
										// its fraction moves progress to 0.10 + 0.90 × fraction
										// while SENDING (LXMF/LXMessage.py
										// `__update_transfer_progress`), so the app's bar moves.
										Some(transfer_progress_reporter(&message)),
									);
								}
							}

							} // end !remove && state != SENDING guard
						} else {
							// ── Non-AppLinks DIRECT: manual link management ─────────
							// (legacy path for destinations opened without AppLinks::open)

						let direct_link = self.outbound_links.get(&dest_hash).cloned();

							if let Some(link_arc) = direct_link {
								let status: u8 = link_arc.status();
								log(format!("[POB][{}] DIRECT has-link status={}", message_label, status), LOG_NOTICE, false, false);
							if status == reticulum_rust::link::STATE_ACTIVE {
								// Happy path: link is up — send now.
								if lxm.progress < 0.05 { lxm.progress = 0.05; }
								if lxm.state != LXMessage::SENDING {
									log(format!("[POB][{}] DIRECT ACTIVE sending", message_label), LOG_NOTICE, false, false);
									let snap = link_arc.snapshot().ok();
									if let Some(ref snap) = snap {
										if snap.initiator && !self.backchannel_identified_links.contains_key(&dest_hash) {
											let source_identity = lxm.source().and_then(|s| s.identity.clone());
											if let Some(identity) = source_identity {
												log(format!("[POB][{}] Pre-send identify on link {}", message_label, hexrep(&snap.link_id, false)), LOG_NOTICE, false, false);
												if let Err(e) = link_arc.identify(&identity) {
													log(format!("[POB][{}] identify error: {}", message_label, e), LOG_NOTICE, false, false);
												} else {
													log(format!("[POB][{}] Pre-send identify OK", message_label), LOG_NOTICE, false, false);
													self.backchannel_identified_links.insert(dest_hash.clone(), true);
												}
											}
										}
									}
									if let Ok(link_destination) = link_arc.build_link_destination() {
										lxm.set_delivery_destination(link_destination);
									}
									lxm.set_delivery_link(link_arc.clone());
									if let Err(err) = lxm.send_with_handle(Some(message.clone())) {
										log(format!("[POB][{}] DIRECT send FAILED: {}", message_label, err), LOG_NOTICE, false, false);
										lxm.state = LXMessage::OUTBOUND;
										lxm.clear_delivery_link();
										log(format!("[POB][{}] DIRECT send error → downgrading to PROPAGATED", message_label), LOG_NOTICE, false, false);
										lxm.method = LXMessage::PROPAGATED;
									} else {
										log(format!("[POB][{}] DIRECT send OK", message_label), LOG_NOTICE, false, false);
										if !backchannel_setup_links.iter().any(|(l, _)| l.same_link(&link_arc)) {
											backchannel_setup_links.push((link_arc.clone(), dest_hash.clone()));
										}
									}
								}
							} else if status == reticulum_rust::link::STATE_CLOSED {
								// Link closed after we grabbed it.
								// NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §1,§3
								let was_sending = lxm.state == LXMessage::SENDING;
								if was_sending {
									lxm.state = LXMessage::OUTBOUND;
									lxm.resource_representation = None;
								}
								lxm.clear_delivery_link();
								self.outbound_links.remove(&dest_hash);
								self.backchannel_identified_links.remove(&dest_hash);
								log(
									format!("[POB][{}] DIRECT link CLOSED → requesting new path", message_label),
									LOG_NOTICE, false, false,
								);
								// NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §1
								lxm.delivery_attempts += 1;
								if lxm.delivery_attempts >= Self::MAX_DELIVERY_ATTEMPTS {
									log(
										format!("[POB][{}] DIRECT max link-closure count ({}) — failing",
											message_label, lxm.delivery_attempts),
										LOG_NOTICE, false, false,
									);
									self.fail_message(&mut lxm);
									remove = true;
								} else {
									Transport::request_path(&dest_hash, None, None, None, None);
									// NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §1,§3
									lxm.next_delivery_attempt = Some(now() + Self::PATH_REQUEST_WAIT);
								}
							} else {
								log(
									format!("[POB][{}] DIRECT link PENDING (status={}), waiting", message_label, status),
									LOG_NOTICE, false, false,
								);
							}
						} else {
								// No link exists — establish one (matching Python LXMRouter behavior).
								if lxm.next_delivery_attempt.map(|t| now() > t).unwrap_or(true) {
									lxm.delivery_attempts += 1;
									lxm.next_delivery_attempt = Some(now() + Self::DELIVERY_RETRY_WAIT);

									if lxm.delivery_attempts <= Self::MAX_DELIVERY_ATTEMPTS {
										if Transport::has_path(&dest_hash) {
											// NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §1:
											// Send PATH_REQ concurrently with the LRREQ.  The relay's
											// routing table for this dest may have aged out even if our
											// local path entry is still valid.  PATH_REQ triggers a
											// fresh announce so the relay refreshes while the LRREQ is
											// in flight.  If LRREQ succeeds, PATH_REQ is a cheap extra.
											Transport::request_path(&dest_hash, None, None, None, None);
											log(format!("[POB][{}] DIRECT no link → establishing link (attempt {})", message_label, lxm.delivery_attempts), LOG_NOTICE, false, false);
											let destination = match Destination::from_destination_hash(&dest_hash, "lxmf", &["delivery"]) {
												Ok(d) => d,
												Err(e) => {
													log(format!("[POB][{}] DIRECT dest resolve failed: {}", message_label, e), LOG_ERROR, false, false);
													// Will retry on next process_outbound cycle
													continue;
												}
											};
											match Link::new_outbound(destination, reticulum_rust::link::MODE_AES256_CBC) {
												Ok(link) => {
													let handle = LinkHandle::spawn(link);
													let wake_tx = self.outbound_wake_tx.clone();
													handle.set_link_established_callback(Some(Arc::new(move |_| {
														log("[POB] Direct delivery link ESTABLISHED", LOG_NOTICE, false, false);
														let _ = wake_tx.send(());
													})));
													// Initiate runs on a background thread so we don't
													// hold the router mutex across the link-actor
													// round-trip + Transport::outbound. Runtime
													// registration now happens INSIDE the actor's
													// LinkMsg::Initiate handler (after the real
													// link_id is derived) so callers must not
													// pre-register the handle here — doing so would
													// register under the placeholder id and break
													// LINKPROOF dispatch.
													self.outbound_links.insert(dest_hash.clone(), handle.clone());
													let label_for_thread = message_label.to_string();
													std::thread::spawn(move || {
														if let Err(e) = handle.initiate() {
															log(format!("[POB][{}] DIRECT link initiate failed: {}", label_for_thread, e), LOG_ERROR, false, false);
														}
													});
													lxm.progress = 0.03;
												}
												Err(e) => {
													log(format!("[POB][{}] DIRECT Link::new_outbound failed: {}", message_label, e), LOG_ERROR, false, false);
												}
											}
										} else {
											log(format!("[POB][{}] DIRECT no link, no path → requesting", message_label), LOG_NOTICE, false, false);
											Transport::request_path(&dest_hash, None, None, None, None);
											lxm.next_delivery_attempt = Some(now() + Self::PATH_REQUEST_WAIT);
											lxm.progress = 0.01;
										}
									} else {
										log(format!("[POB][{}] DIRECT max attempts reached", message_label), LOG_NOTICE, false, false);
										self.fail_message(&mut lxm);
										remove = true;
									}
								}
							}
						}
						} // end LXMessage::DIRECT
						LXMessage::PROPAGATED => {
							if self.outbound_propagation_node.is_none() {
								self.fail_message(&mut lxm);
								remove = true;
							} else if lxm.delivery_attempts <= Self::MAX_DELIVERY_ATTEMPTS {
								let node_hash = self.outbound_propagation_node.clone().unwrap();
								let carrier = self.carrier();
								let active_link = if carrier.is_some() {
									None
								} else {
									AppLinks::get_handle(&node_hash)
										.filter(|handle| handle.status() == reticulum_rust::link::STATE_ACTIVE)
								};
								if let Some(carrier) = carrier {
									// The upload goes by the app's way to the node
									// (`set_propagation_carrier`).
									if lxm.state != LXMessage::SENDING
										&& lxm.next_delivery_attempt.map(|t| now() > t).unwrap_or(true)
									{
										match lxm.propagation_packed.clone() {
											Some(pdata) => self.upload_via_carrier(&carrier, &message, &mut lxm, pdata, &message_label),
											None => match lxm.make_propagation_packed() {
												Ok(()) => {
													log(format!("[POB][{}] PROPAGATED re-packed from DIRECT — retrying", message_label), LOG_NOTICE, false, false);
													lxm.state = LXMessage::OUTBOUND;
													lxm.next_delivery_attempt = None;
												}
												Err(e) => {
													log(format!("[POB][{}] PROPAGATED make_propagation_packed failed: {} — failing message", message_label, e), LOG_ERROR, false, false);
													self.fail_message(&mut lxm);
													remove = true;
												}
											},
										}
									}
								} else if active_link.is_some() {
									if lxm.state != LXMessage::SENDING {
										// PROTOCOL: send propagation_packed over the persistent
										// propagation link, exactly as LXMF/LXMessage.py `send`
										// does for PROPAGATED: state SENDING now, SENT only when
										// the node proves the packet (`__mark_propagated`), back
										// to OUTBOUND with the link torn down when the receipt
										// times out (`__link_packet_timed_out`). Until 2026-09-24
										// this set SENT the moment the packet was queued; a link
										// whose interface was gone reported three messages sent
										// that never left the phone.
										// propagation_packed = msgpack([timestamp_f64, [[dest_hash | EC_encrypted(rest) | pn_stamp?]]])
										let propagation_packed = lxm.propagation_packed.clone();
										if let Some(pdata) = propagation_packed {
											let start_progress = held_link_send_progress(pdata.len());
											let msg_ok = message.clone();
											let msg_fail = message.clone();
											let node_fail = node_hash.clone();
											let wake_ok = self.outbound_wake_tx.clone();
											let wake_fail = self.outbound_wake_tx.clone();
											let label_ok = message_label.to_string();
											let label_fail = message_label.to_string();
											// A new attempt: its Resource, if it goes as one, is
											// watched from its own advertisement (§1, bulk transfers).
											lxm.begin_transfer_watch();
											let queued = AppLinks::send_on_held_link(
												&node_hash,
												pdata,
												true,
												Arc::new(move || {
													mark_propagated_shared(&msg_ok);
													log(format!("[POB][{}] PROPAGATED proved by propagation node → SENT", label_ok), LOG_NOTICE, false, false);
													let _ = wake_ok.send(());
												}),
												Arc::new(move || {
													propagation_packet_timed_out_shared(&msg_fail);
													let torn_down = AppLinks::teardown_held_link(&node_fail);
													log(
														format!("[POB][{}] PROPAGATED not proved (receipt timed out or Resource failed) → OUTBOUND, propagation link torn down={}", label_fail, torn_down),
														LOG_NOTICE, false, false,
													);
													let _ = wake_fail.send(());
												}),
												// A Resource's fraction moves progress on from
												// 0.10 (LXMF/LXMessage.py PROPAGATED RESOURCE).
												Some(transfer_progress_reporter(&message)),
											);
											match queued {
												Ok(()) => {
													log(format!("[POB][{}] PROPAGATED queued on persistent app-link, awaiting proof", message_label), LOG_NOTICE, false, false);
													lxm.state = LXMessage::SENDING;
													lxm.progress = start_progress;
												}
												Err(e) => {
													log(format!("[POB][{}] PROPAGATED send failed: {}", message_label, e), LOG_NOTICE, false, false);
													lxm.state = LXMessage::OUTBOUND;
													lxm.delivery_attempts += 1;
													lxm.next_delivery_attempt = Some(now() + Self::DELIVERY_RETRY_WAIT);
												}
											}
										} else {
											match lxm.make_propagation_packed() {
												Ok(()) => {
													log(format!("[POB][{}] PROPAGATED re-packed from DIRECT — retrying", message_label), LOG_NOTICE, false, false);
													lxm.state = LXMessage::OUTBOUND;
													lxm.next_delivery_attempt = None;
												}
												Err(e) => {
													log(format!("[POB][{}] PROPAGATED make_propagation_packed failed: {} — failing message", message_label, e), LOG_ERROR, false, false);
													self.fail_message(&mut lxm);
													remove = true;
												}
											}
										}
									}
								} else {
									let status = self.propagation_app_link_status();
									if lxm.next_delivery_attempt.map(|t| now() > t).unwrap_or(true) {
										match status {
											rns_app_links::APP_LINK_PATH_REQUESTED => {
												log(format!("[POB][{}] PROPAGATED waiting for persistent propagation path", message_label), LOG_DEBUG, false, false);
												lxm.next_delivery_attempt = Some(now() + Self::PATH_REQUEST_WAIT);
											}
											rns_app_links::APP_LINK_ESTABLISHING => {
												log(format!("[POB][{}] PROPAGATED waiting for persistent propagation link", message_label), LOG_DEBUG, false, false);
												lxm.next_delivery_attempt = Some(now() + Self::DELIVERY_RETRY_WAIT);
											}
											_ => {
												lxm.delivery_attempts += 1;
												if lxm.delivery_attempts <= Self::MAX_DELIVERY_ATTEMPTS {
													log(
														format!("[POB][{}] PROPAGATED opening persistent propagation app-link (attempt {}, status={})", message_label, lxm.delivery_attempts, status),
														LOG_NOTICE,
														false,
														false,
													);
													lxm.next_delivery_attempt = Some(now() + if Transport::has_path(&node_hash) {
														Self::DELIVERY_RETRY_WAIT
													} else {
														Self::PATH_REQUEST_WAIT
													});
													propagation_links_to_open.push((node_hash.clone(), message_label.clone()));
												} else {
													log(format!("[POB][{}] PROPAGATED max attempts reached", message_label), LOG_NOTICE, false, false);
													self.fail_message(&mut lxm);
													remove = true;
												}
											}
										}
									} else {
										log(
											format!("Persistent propagation app-link to {} not yet ready, waiting for retry", prettyhexrep(&node_hash)),
											LOG_DEBUG,
											false,
											false,
										);
									}
								}
							} else {
								self.fail_message(&mut lxm);
								remove = true;
							}
						}
						_ => {}
					}
				}
				if remove {
					// A proof can still land once the router lets go (a receipt
					// proved after its timeout counts as delivered): the
					// message then reports DELIVERED itself.
					let released = self.released_state_callback(&lxm);
					lxm.release_state_reporting(released);
					// §1 ("Panic at the end"): its outcome is decided and
					// handled (its state reported, its delivery or failed
					// callback run); the violations recorded on it, in this
					// pass or an earlier one (its transfers' silences, its
					// total time), are asserted at the end of this pass.
					let violations = std::mem::take(&mut lxm.send_violations);
					if !violations.is_empty() {
						concluded_violations.push(violations);
					}
					self.pending_outbound.remove(index);
				} else {
					index += 1;
				}
			} else {
				index += 1;
			}
		}

		// Drop the processing lock before calling delivery_link_established
		// (which needs &mut self)
		drop(_guard);

		for (node_hash, message_label) in propagation_links_to_open {
			self.watched_destinations.insert(node_hash.clone());
			AppLinks::open_persistent(&node_hash, APP_NAME, &["propagation"]);
			log(format!("[POB][{}] requested persistent propagation app-link", message_label), LOG_DEBUG, false, false);
		}

		// Set up backchannel delivery callbacks on any outbound links
		// that just had messages DELIVERED
		for (link, dest_hash) in backchannel_setup_links {
			self.delivery_link_established(link);
			log(format!(
				"Set up backchannel delivery callbacks on outbound link to {}",
				hexrep(&dest_hash, false)
			), LOG_NOTICE, false, false);
		}

		// NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §1
		// §1 ("Panic at the end", James, 2026-10-10): the
		// last thing this pass does. The sends it let go of are decided and
		// handled; in a debug build each one's recorded violations panic now,
		// on a thread of their own (`app_links::assert_after_the_outcome`).
		// No message lock is held here, `outbound_processing_lock` was
		// dropped above, and the router's lock, which the caller holds, is
		// not that thread's: it has taken no lock, so the panic poisons
		// nothing, and nothing runs after it there. In release: nothing more
		// (each was logged where it was found).
		concluded_violations
			.into_iter()
			.filter_map(app_links::assert_after_the_outcome)
			.collect()
	}

	pub fn handle_outbound(&mut self, message: Arc<Mutex<LXMessage>>) {
		let mut unknown_path_requested = false;
		let mut defer_stamp = false;
		let mut defer_propagation_stamp = false;
		if let Ok(mut lxm) = message.lock() {
			let destination_hash = lxm.destination_hash.clone();

			// (D) NO override of desired_method while APP_LINK establishes.
			//
			// History: this site previously contained a "defer-while-
			// establishing" block that, when an APP_LINK to the
			// destination was in PATH_REQUESTED (1) or ESTABLISHING (2),
			// overrode a caller-supplied PROPAGATED desired_method to
			// DIRECT so the message could "ride the link instead of
			// being committed to a propagation node."
			//
			// That override was a hard violation of DESIGN_PRINCIPLES.md
			// §1 (5 s send budget) and §3 (no timeouts as readiness
			// signals):
			//
			//   * The caller (e.g. the iOS app) ALREADY ran its own
			//     readiness budget — `awaitDeliveryMethod` waits up to
			//     5 s for the APP_LINK to reach ACTIVE, then commits to
			//     either DIRECT or PROPAGATED. By the time we see
			//     `desired_method == PROPAGATED`, the caller has
			//     already concluded the link will not be ready in
			//     time. Re-overriding to DIRECT here just re-runs the
			//     same wait the caller already gave up on, and burns
			//     the §1 budget on a second guess.
			//
			//   * The override clobbered BOTH `desired_method` AND
			//     `method`, erasing the caller's intent. If DIRECT
			//     then failed to establish before §1's 5 s deadline,
			//     the message was hard-failed with no record that
			//     PROPAGATED was the original ask, so no fall-back
			//     was possible. Observed in retichat.log on
			//     2026-04-30: user sent at 21:12:16, override fired,
			//     spun on `DIRECT link PENDING (status=0)` for 6.67 s,
			//     then SEND-ASSERT §1 VIOLATION → FAILED. The
			//     PROPAGATED path was never tried.
			//
			//   * The "orphaned link" pathology cited as motivation
			//     (a freshly-established link sitting unused) is not
			//     a §1 issue. KEEPALIVE expires the link in ~45 s
			//     with no traffic. That's the link layer's job.
			//
			// Resolution: honor `desired_method` as the caller's
			// committed decision. The link, if it eventually
			// establishes, will be available for the NEXT message.
			//
			// NEVER REMOVE EVER. Do not re-introduce the override
			// without first reading DESIGN_PRINCIPLES.md §1-§3 and
			// the regression log entry above.
			let _ = AppLinks::status; // keep symbol referenced for future use

			// RFed SPEC §17.10: a distro address says so in its announce
			// (SF_RFED_DISTRO). No device answers a direct link to it, so the
			// message goes to the propagation node at once, as Retichat-js does
			// for its isDistro contacts, instead of a direct attempt that can
			// only time out. This is the announce the sender already needs to
			// encrypt to the address; nothing is asked or waited for.
			if lxm.desired_method != Some(LXMessage::PROPAGATED)
				&& self.outbound_propagation_node.is_some()
				&& crate::lxmf::peer_is_distro(&destination_hash)
			{
				log(
					format!("Destination {} is a distro address (announce) — sending PROPAGATED", prettyhexrep(&destination_hash)),
					LOG_NOTICE, false, false,
				);
				lxm.desired_method = Some(LXMessage::PROPAGATED);
			}

			if lxm.stamp_cost.is_none() {
				if let Some((_, stamp_cost)) = self.outbound_stamp_costs.get(&destination_hash) {
					lxm.stamp_cost = Some(*stamp_cost);
					log(
						format!(
							"No stamp cost set on LXM to {}, autoconfigured to {}",
							prettyhexrep(&destination_hash),
							stamp_cost
						),
						LOG_DEBUG,
						false,
						false,
						);
				}
			}

			lxm.state = LXMessage::OUTBOUND;
			lxm.outbound_ticket = self.get_outbound_ticket(&destination_hash);
			if lxm.outbound_ticket.is_some() && lxm.defer_stamp {
				lxm.defer_stamp = false;
			}
			if lxm.include_ticket {
				if let Some(ticket) = self.generate_ticket(&destination_hash, LXMessage::TICKET_EXPIRY) {
					lxm.set_field(
						FIELD_TICKET,
						Value::Array(vec![
						Value::F64(ticket.expires),
						Value::Binary(ticket.ticket.clone()),
						]),
					);
				}
			}

			// DISPLAY_NAMES.md §4.1: the Message Display Name, decided once per
			// message against the name ledger and written into the fields
			// BEFORE the first pack, so resends and the propagated copy are
			// byte-identical. The only writer of the name entry (key 0 of
			// FIELD_RETICHAT, 0xD1) on messages the router sends; it merges
			// into the app's Retichat entries. A channel post's name entry is
			// written by channel::pack.
			self.prepare_display_name(&mut lxm);

			// Resolve the Destination object from the hash if needed.
			// PROPAGATED and OPPORTUNISTIC delivery require the destination
			// (with its public key) for encryption during pack().
			if lxm.destination().is_none() {
				match Destination::from_destination_hash(
					&destination_hash,
					"lxmf",
					&["delivery"],
				) {
					Ok(dest) => {
						let _ = lxm.set_destination(dest);
					}
					Err(e) => {
						log(
							format!(
								"Could not resolve destination for {}: {}",
								prettyhexrep(&destination_hash),
								e
							),
							LOG_NOTICE,
							false,
							false,
						);
					}
				}
			}

			if lxm.packed.is_none() {
				if let Err(e) = lxm.pack(false) {
					log(format!("Failed to pack message: {}", e), LOG_ERROR, false, false);
					lxm.state = LXMessage::FAILED;
				if let Some(hash) = lxm.hash.as_ref() {
					self.fire_message_state(hash, LXMessage::FAILED);
				}
				}
			}

			if lxm.method == LXMessage::OPPORTUNISTIC && !Transport::has_path(&destination_hash) {
				Transport::request_path(&destination_hash, None, None, None, None);
				lxm.next_delivery_attempt = Some(now() + Self::PATH_REQUEST_WAIT);
				unknown_path_requested = true;
			}

			lxm.determine_transport_encryption();

			if lxm.defer_stamp && lxm.stamp_cost.is_none() {
				lxm.defer_stamp = false;
			}

			// Capture defer flags while we hold the lock
			defer_stamp = lxm.defer_stamp;
			defer_propagation_stamp = if lxm.desired_method == Some(LXMessage::PROPAGATED) {
				lxm.defer_propagation_stamp
			} else {
				false
			};
		}

		if !defer_stamp && !defer_propagation_stamp {
			self.pending_outbound.push(message);
			if !unknown_path_requested {
				self.process_outbound();
			}
		} else {
			let message_id = message.lock().ok().and_then(|lxm| lxm.message_id.clone());
			if let Some(message_id) = message_id {
				self.pending_deferred_stamps.insert(message_id, message);
			}
		}
	}

	pub fn fail_message(&self, message: &mut LXMessage) {
		// Never overwrite a success state — if the message already succeeded via
		// one path (e.g. propagation SENT) a failure on the other path (e.g. direct
		// timeout) must not revert it back to FAILED.
		if LXMessage::is_success_state(message.state) {
			log(format!("{} fail_message skipped — already in success state {}", message, LXMessage::state_name(message.state)), LOG_DEBUG, false, false);
			return;
		}
		log(format!("{} failed to send", message), LOG_DEBUG, false, false);
		message.progress = 0.0;
		message.state = LXMessage::FAILED;
		if let Some(hash) = message.hash.as_ref() {
			self.fire_message_state(hash, LXMessage::FAILED);
		}
		if let Some(callback) = message.failed_callback() {
			callback(message);
		}
	}

	pub fn get_outbound_ticket(&self, destination_hash: &[u8]) -> Option<Vec<u8>> {
		self.available_tickets
			.outbound
			.get(destination_hash)
			.and_then(|entry| if entry.expires > now() { Some(entry.ticket.clone()) } else { None })
	}

	pub fn get_outbound_ticket_expiry(&self, destination_hash: &[u8]) -> Option<f64> {
		self.available_tickets
			.outbound
			.get(destination_hash)
			.and_then(|entry| if entry.expires > now() { Some(entry.expires) } else { None })
	}

	pub fn generate_ticket(&mut self, destination_hash: &[u8], expiry: u64) -> Option<TicketEntry> {
		let now = now();
		if let Some(last_delivery) = self.available_tickets.last_deliveries.get(destination_hash) {
			if now - *last_delivery < LXMessage::TICKET_INTERVAL as f64 {
				log(
					format!("A ticket for {} was delivered recently, skipping", prettyhexrep(destination_hash)),
					LOG_DEBUG,
					false,
					false,
				);
				return None;
			}
		}

		let inbound = self
			.available_tickets
			.inbound
			.entry(destination_hash.to_vec())
			.or_default();
		for ticket in inbound.values() {
			if ticket.expires - now > LXMessage::TICKET_RENEW as f64 {
				return Some(ticket.clone());
			}
		}

		let expires = now + expiry as f64;
		let ticket = Identity::get_random_hash();
		let entry = TicketEntry {
			expires,
			ticket: ticket.clone(),
		};
		inbound.insert(ticket.clone(), entry.clone());
		if let Ok(guard) = self.state_store.lock() {
			if let Some(store) = guard.as_ref() {
				store.store_inbound_ticket(destination_hash, &ticket, expires);
			}
		}
		Some(entry)
	}

	pub fn remember_ticket(&mut self, destination_hash: &[u8], ticket_entry: &TicketEntry) {
		let expires = ticket_entry.expires - now();
		log(
			format!(
				"Remembering ticket for {}, expires in {}",
				prettyhexrep(destination_hash),
				prettytime(expires, false, false)
			),
			LOG_DEBUG,
			false,
			false,
		);
		self.available_tickets
			.outbound
			.insert(destination_hash.to_vec(), ticket_entry.clone());
		if let Ok(guard) = self.state_store.lock() {
			if let Some(store) = guard.as_ref() {
				store.remember_outbound_ticket(destination_hash, ticket_entry.expires, &ticket_entry.ticket);
			}
		}
	}

	pub fn get_inbound_tickets(&self, destination_hash: &[u8]) -> Option<Vec<Vec<u8>>> {
		let now = now();
		if let Some(inbound) = self.available_tickets.inbound.get(destination_hash) {
			let available: Vec<Vec<u8>> = inbound
				.iter()
				.filter_map(|(ticket, entry)| if now < entry.expires { Some(ticket.clone()) } else { None })
				.collect();
			return if available.is_empty() { None } else { Some(available) };
		}
		None
	}

	pub fn peer(
		&mut self,
		destination_hash: Vec<u8>,
		timestamp: f64,
		propagation_transfer_limit: f64,
		propagation_sync_limit: Option<f64>,
		propagation_stamp_cost: f64,
		propagation_stamp_cost_flexibility: f64,
		peering_cost: f64,
		metadata: Vec<u8>,
	) {
		if peering_cost > self.max_peering_cost {
			if self.peers.contains_key(&destination_hash) {
				log(
					format!(
						"Peer {} increased peering cost beyond local maximum, breaking peering",
						prettyhexrep(&destination_hash)
					),
					LOG_NOTICE,
					false,
					false,
				);
				self.unpeer(destination_hash, Some(timestamp));
			} else {
				log(
					format!(
						"Not peering with {}, cost {} exceeds max {}",
						prettyhexrep(&destination_hash),
						peering_cost,
						self.max_peering_cost
					),
					LOG_NOTICE,
					false,
					false,
				);
			}
			return;
		}

		if let Some(peer) = self.peers.get(&destination_hash) {
			if let Ok(mut peer) = peer.lock() {
				if timestamp > peer.peering_timebase {
					peer.alive = true;
					peer.metadata = Some(metadata.clone());
					peer.sync_backoff = 0.0;
					peer.next_sync_attempt = 0.0;
					peer.peering_timebase = timestamp;
					peer.last_heard = now();
					peer.propagation_stamp_cost = Some(propagation_stamp_cost);
					peer.propagation_stamp_cost_flexibility = Some(propagation_stamp_cost_flexibility);
					peer.peering_cost = Some(peering_cost);
					peer.propagation_transfer_limit = Some(propagation_transfer_limit);
					peer.propagation_sync_limit = propagation_sync_limit.or(Some(propagation_transfer_limit));
					log(
						format!("Peering config updated for {}", prettyhexrep(&destination_hash)),
						LOG_VERBOSE,
						false,
						false,
						);
				}
			}
		} else if self.peers.len() < self.max_peers {
			let router_weak = self.self_handle.clone().unwrap_or_default();
			let mut peer = LXMPeer::new(router_weak, destination_hash.clone(), self.default_sync_strategy);
			peer.alive = true;
			peer.metadata = Some(metadata.clone());
			peer.last_heard = now();
			peer.propagation_stamp_cost = Some(propagation_stamp_cost);
			peer.propagation_stamp_cost_flexibility = Some(propagation_stamp_cost_flexibility);
			peer.peering_cost = Some(peering_cost);
			peer.propagation_transfer_limit = Some(propagation_transfer_limit);
			peer.propagation_sync_limit = propagation_sync_limit.or(Some(propagation_transfer_limit));

			let peer_arc = Arc::new(Mutex::new(peer));
			if let Ok(mut peer) = peer_arc.lock() {
				peer.self_handle = Some(Arc::downgrade(&peer_arc));
			}
			self.peers.insert(destination_hash.clone(), peer_arc);
			log(
				format!("Peered with {}", prettyhexrep(&destination_hash)),
				LOG_NOTICE,
				false,
				false,
			);
		}
	}

	pub fn unpeer(&mut self, destination_hash: Vec<u8>, timestamp: Option<f64>) {
		let timestamp = timestamp.unwrap_or_else(now);
		let peer_arc = self.peers.get(&destination_hash).cloned();
		if let Some(peer_arc) = peer_arc {
			let should_remove = if let Ok(peer) = peer_arc.lock() {
				if timestamp >= peer.peering_timebase {
					log(format!("Broke peering with {}", peer), LOG_NOTICE, false, false);
					true
				} else {
					false
				}
			} else {
				false
			};
			if should_remove {
				self.peers.remove(&destination_hash);
			}
		}
	}

	#[allow(clippy::modulo_one)]
	pub fn jobs(&mut self) {
		if self.exit_handler_running {
			return;
		}

		self.processing_count += 1;

		if self.processing_count.is_multiple_of(Self::JOB_OUTBOUND_INTERVAL) {
			self.process_outbound();
		}

		if self.processing_count.is_multiple_of(Self::JOB_STAMPS_INTERVAL) {
			if let Some(router_weak) = self.self_handle.clone() {
				thread::spawn(move || {
					if let Some(router_arc) = router_weak.upgrade() {
						if let Ok(mut router) = router_arc.lock() {
							router.process_deferred_stamps();
						}
					}
				});
			}
		}

		if self.processing_count.is_multiple_of(Self::JOB_LINKS_INTERVAL) {
			self.clean_links();
		}

		if self.processing_count.is_multiple_of(Self::JOB_TRANSIENT_INTERVAL) {
			self.clean_transient_id_caches();
		}

		if self.processing_count.is_multiple_of(Self::JOB_STORE_INTERVAL) && self.propagation_node {
			self.clean_message_store();
			self.save_peers();
		}

		if self.processing_count.is_multiple_of(Self::JOB_PEERINGEST_INTERVAL) && self.propagation_node {
			self.flush_queues();
		}

		if self.processing_count.is_multiple_of(Self::JOB_ROTATE_INTERVAL) && self.propagation_node {
			self.rotate_peers();
		}

		if self.processing_count.is_multiple_of(Self::JOB_PEERSYNC_INTERVAL) {
			if self.propagation_node {
				self.sync_peers();
			}
			self.clean_throttled_peers();
		}
	}

	fn load_cached_state(&mut self) {
		let storage_dir = PathBuf::from(&self.storagepath);
		let db_path = storage_dir.join(crate::state_store::DB_FILE);
		match crate::state_store::StateStore::open(db_path) {
			Ok(mut store) => {
				store.import_legacy_files(&storage_dir);
				self.locally_delivered_transient_ids = store.load_delivered_transient_ids();
				self.locally_processed_transient_ids = store.load_processed_transient_ids();
				self.outbound_stamp_costs = store.load_stamp_costs();
				self.available_tickets = store.load_available_tickets();
				if let Ok(mut guard) = self.state_store.lock() {
					*guard = Some(store);
				}
			}
			Err(e) => {
				log(format!("Could not open LXMF SQLite state.db ({}), falling back to memory", e), LOG_ERROR, false, false);
			}
		}
		self.clean_transient_id_caches();
		self.clean_outbound_stamp_costs();
		self.clean_available_tickets();
	}

	fn clean_links(&mut self) {
		let mut closed_links = Vec::new();
		for (link_hash, link_arc) in self.outbound_links.iter() {
			// Skip inactivity cleanup for app_links — their lifetime is
			// managed explicitly by app_link_open / app_link_close.
			if AppLinks::contains(link_hash.as_slice()) {
				continue;
			}
			// LXMF 1.3.2 (ff483c7): only tear down ACTIVE links on inactivity; never pending links.
			if link_arc.status() == reticulum_rust::link::STATE_ACTIVE
				&& link_arc.no_data_for().map(|n| n as f64 > Self::LINK_MAX_INACTIVITY).unwrap_or(false)
			{
				closed_links.push(link_hash.clone());
			}
		}

		for link_hash in closed_links.iter() {
			if let Some(link_arc) = self.outbound_links.get(link_hash) {
				self.validated_peer_links.remove(&link_arc.link_id());
				link_arc.teardown();
			}
			self.outbound_links.remove(link_hash);
			self.backchannel_identified_links.remove(link_hash);
			log("Cleaned inactive direct link", LOG_DEBUG, false, false);
		}

		let mut inactive_links = Vec::new();
		for link_arc in self.active_propagation_links.iter() {
			if link_arc.no_data_for().map(|n| n as f64 > Self::P_LINK_MAX_INACTIVITY).unwrap_or(false) {
				inactive_links.push(link_arc.clone());
			}
		}

		for link_arc in inactive_links {
			self.active_propagation_links.retain(|l| !l.same_link(&link_arc));
			link_arc.teardown();
		}

		let should_clear = if let Some(link_arc) = self.outbound_propagation_link.as_ref() {
			link_arc.status() == reticulum_rust::link::STATE_CLOSED
		} else {
			false
		};
		if should_clear {
			self.outbound_propagation_link = None;
			self.outbound_propagation_link_created_at = None;
			self.outbound_propagation_link_identified_id = None;
			if self.propagation_transfer_state == Self::PR_COMPLETE {
				self.acknowledge_sync_completion(None);
			} else if self.propagation_transfer_state < Self::PR_LINK_ESTABLISHED {
				self.acknowledge_sync_completion(Some(Self::PR_LINK_FAILED));
			} else if self.propagation_transfer_state < Self::PR_COMPLETE {
				self.acknowledge_sync_completion(Some(Self::PR_TRANSFER_FAILED));
			} else {
				self.acknowledge_sync_completion(None);
			}
			log("Cleaned outbound propagation link", LOG_DEBUG, false, false);
		}
	}

	fn clean_transient_id_caches(&mut self) {
		let now_ts = now();
		let mut removed = Vec::new();
		for (transient_id, timestamp) in self.locally_delivered_transient_ids.iter() {
			if now_ts > *timestamp + Self::MESSAGE_EXPIRY * 6.0 {
				removed.push(transient_id.clone());
			}
		}
		for transient_id in removed.drain(..) {
			self.locally_delivered_transient_ids.remove(&transient_id);
			log(
				format!("Cleaned {} from local delivery cache", prettyhexrep(&transient_id)),
				LOG_DEBUG,
				false,
				false,
			);
		}

		let mut removed = Vec::new();
		for (transient_id, timestamp) in self.locally_processed_transient_ids.iter() {
			if now_ts > *timestamp + Self::MESSAGE_EXPIRY * 6.0 {
				removed.push(transient_id.clone());
			}
		}
		for transient_id in removed {
			self.locally_processed_transient_ids.remove(&transient_id);
		if let Ok(guard) = self.state_store.lock() {
			if let Some(store) = guard.as_ref() {
				store.remove_locally_processed(&transient_id);
			}
		}
			log(
				format!("Cleaned {} from locally processed cache", prettyhexrep(&transient_id)),
				LOG_DEBUG,
				false,
				false,
			);
		}
		if let Ok(guard) = self.state_store.lock() {
			if let Some(store) = guard.as_ref() {
				let cutoff = now_ts - Self::MESSAGE_EXPIRY * 6.0;
				if store.cull_delivered(cutoff) > 0 || store.cull_processed(cutoff) > 0 {
					store.incremental_vacuum();
				}
			}
		}
	}

	fn clean_throttled_peers(&mut self) {
		let now_ts = now();
		let mut expired = Vec::new();
		for (peer_hash, until) in self.throttled_peers.iter() {
			if now_ts > *until {
				expired.push(peer_hash.clone());
			}
		}
		for peer_hash in expired {
			self.throttled_peers.remove(&peer_hash);
		}
	}

	fn message_storage_size(&self) -> Option<u64> {
		if !self.propagation_node {
			return None;
		}
		let mut total = 0u64;
		for entry in self.propagation_entries.values() {
			total += entry.size as u64;
		}
		Some(total)
	}

	fn clean_message_store(&mut self) {
		log("Cleaning message store", LOG_VERBOSE, false, false);
		let now_ts = now();
		let mut removed = HashMap::new();
		for (transient_id, entry) in self.propagation_entries.iter() {
			let filename = match entry.filepath.split('/').next_back() {
				Some(name) => name,
				None => {
					removed.insert(transient_id.clone(), entry.filepath.clone());
					continue;
				}
			};
			let parts: Vec<&str> = filename.split('_').collect();
			let parsed = if parts.len() == 3 {
				let ts = parts[1].parse::<f64>().ok();
				let stamp = parts[2].parse::<f64>().ok();
				let hash_len = parts[0].len() == (HASHLENGTH / 8) * 2;
				(ts, stamp, hash_len)
			} else {
				(None, None, false)
			};
			let purge = match parsed {
				(Some(ts), Some(stamp), true) => ts + Self::MESSAGE_EXPIRY < now_ts || (stamp - entry.stamp_value).abs() > 1e-6,
				_ => true,
			};
			if purge {
				removed.insert(transient_id.clone(), entry.filepath.clone());
			}
		}

		let mut removed_count = 0u64;
		for (transient_id, filepath) in removed {
			self.propagation_entries.remove(&transient_id);
			if let Ok(mut guard) = self.peer_store.lock() {
				if let Some(store) = guard.as_mut() {
					store.prune_transient_id(&transient_id);
				}
			}
			if fs::remove_file(&filepath).is_ok() {
				removed_count += 1;
			}
		}

		if removed_count > 0 {
			log(
				format!("Cleaned {} entries from the message store", removed_count),
				LOG_VERBOSE,
				false,
				false,
			);
		}

		if let (Some(limit), Some(size)) = (self.message_storage_limit, self.message_storage_size()) {
			if size > limit {
				let bytes_needed = size - limit;
				let mut bytes_cleaned = 0u64;
				let mut weighted = Vec::new();
				for (transient_id, entry) in self.propagation_entries.iter() {
					weighted.push((self.get_weight(transient_id), transient_id.clone(), entry.clone()));
				}
				weighted.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
				for (_, transient_id, entry) in weighted {
					if bytes_cleaned >= bytes_needed {
						break;
					}
					let _ = fs::remove_file(&entry.filepath);
					self.propagation_entries.remove(&transient_id);
			if let Ok(mut guard) = self.peer_store.lock() {
				if let Some(store) = guard.as_mut() {
					store.prune_transient_id(&transient_id);
				}
			}
					bytes_cleaned += entry.size as u64;
				}
			}
		}
	}

	fn clean_outbound_stamp_costs(&mut self) {
		let now_ts = now();
		let mut expired = Vec::new();
		for (destination_hash, entry) in self.outbound_stamp_costs.iter() {
			if now_ts > entry.0 + Self::STAMP_COST_EXPIRY {
				expired.push(destination_hash.clone());
			}
		}
		for destination_hash in expired {
			self.outbound_stamp_costs.remove(&destination_hash);
		}
		if let Ok(guard) = self.state_store.lock() {
			if let Some(store) = guard.as_ref() {
				if store.cull_stamp_costs(now_ts - Self::STAMP_COST_EXPIRY) > 0 {
					store.incremental_vacuum();
				}
			}
		}
	}

	fn clean_available_tickets(&mut self) {
		let now_ts = now();
		let mut expired_outbound = Vec::new();
		for (destination_hash, entry) in self.available_tickets.outbound.iter() {
			if now_ts > entry.expires {
				expired_outbound.push(destination_hash.clone());
			}
		}
		for destination_hash in expired_outbound {
			self.available_tickets.outbound.remove(&destination_hash);
		}

		let mut expired_inbound = Vec::new();
		for (destination_hash, tickets) in self.available_tickets.inbound.iter() {
			let mut expired_tickets = Vec::new();
			for (ticket, entry) in tickets.iter() {
				if now_ts > entry.expires + LXMessage::TICKET_GRACE as f64 {
					expired_tickets.push(ticket.clone());
				}
			}
			if !expired_tickets.is_empty() {
				expired_inbound.push((destination_hash.clone(), expired_tickets));
			}
		}
		for (destination_hash, tickets) in expired_inbound {
			if let Some(map) = self.available_tickets.inbound.get_mut(&destination_hash) {
				for ticket in tickets {
					map.remove(&ticket);
				}
			}
		}
		if let Ok(guard) = self.state_store.lock() {
			if let Some(store) = guard.as_ref() {
				if store.cull_tickets_outbound(now_ts) > 0 || store.cull_tickets_inbound(now_ts - LXMessage::TICKET_GRACE as f64) > 0 {
					store.incremental_vacuum();
				}
			}
		}
	}

	/// Written whole to a temporary file and moved into place, as
	/// LXMRouter.save_locally_delivered_transient_ids does: a process killed
	/// mid-write leaves the last copy, never a torn one, which
	/// `load_cached_state` would replace with an empty cache.
	pub(crate) fn save_locally_delivered_transient_ids(&self) {
		if let Ok(mut guard) = self.state_store.lock() {
			if let Some(store) = guard.as_mut() {
				let _ = store.sync_delivered_transient_ids(&self.locally_delivered_transient_ids);
			}
		}
	}

	#[allow(dead_code)]
	fn save_locally_processed_transient_ids(&self) {
		if let Ok(mut guard) = self.state_store.lock() {
			if let Some(store) = guard.as_mut() {
				let _ = store.sync_processed_transient_ids(&self.locally_processed_transient_ids);
			}
		}
	}

	pub fn save_peers(&self) {
		let Ok(mut guard) = self.peer_store.lock() else { return };
		let Some(store) = guard.as_mut() else { return };
		let ts = now();
		for (dest_hash, peer_arc) in &self.peers {
			if let Ok(mut peer) = peer_arc.lock() {
				if let Ok(record) = peer.to_record_bytes() {
					let handled = peer.handled_messages(self);
					let unhandled = peer.unhandled_messages(self);
					let _ = store.save_peer_snapshot_if_changed(dest_hash, &record, ts, &handled, &unhandled);
				}
			}
		}
	}

	#[allow(dead_code)]
	fn save_node_stats(&self) {
		let mut stats = HashMap::new();
		stats.insert("client_propagation_messages_received".to_string(), self.client_propagation_messages_received);
		stats.insert("client_propagation_messages_served".to_string(), self.client_propagation_messages_served);
		stats.insert("unpeered_propagation_incoming".to_string(), self.unpeered_propagation_incoming);
		stats.insert("unpeered_propagation_rx_bytes".to_string(), self.unpeered_propagation_rx_bytes);
		if let Ok(data) = rmp_serde::to_vec(&stats) {
			let _ = fs::create_dir_all(&self.storagepath);
			let stats_path = format!("{}/node_stats", self.storagepath);
			let tmp_path = format!("{}.tmp.{}", stats_path, std::process::id());
			if fs::write(&tmp_path, data).and_then(|_| fs::rename(&tmp_path, &stats_path)).is_err() {
				let _ = fs::remove_file(&tmp_path);
			}
		}
	}

	fn flush_queues(&mut self) {
		if self.peers.is_empty() {
			return;
		}
		self.flush_peer_distribution_queue();
		let peers: Vec<Arc<Mutex<LXMPeer>>> = self.peers.values().cloned().collect();
		for peer_arc in peers {
			if let Ok(mut peer) = peer_arc.lock() {
				if peer.queued_items() {
					peer.process_queues(self);
				}
			}
		}
	}

	fn rotate_peers(&mut self) {
		let rotation_headroom = ((self.max_peers as f64) * (Self::ROTATION_HEADROOM_PCT / 100.0)).floor() as usize;
		let rotation_headroom = rotation_headroom.max(1);
		let required_drops = self.peers.len().saturating_sub(self.max_peers.saturating_sub(rotation_headroom));
		if required_drops == 0 || self.peers.len().saturating_sub(required_drops) <= 1 {
			return;
		}

		let mut untested = Vec::new();
		for peer_arc in self.peers.values() {
			if let Ok(peer) = peer_arc.lock() {
				if peer.last_sync_attempt == 0.0 {
					untested.push(peer.destination_hash.clone());
				}
			}
		}
		if untested.len() >= rotation_headroom {
			log("Newly added peer threshold reached, postponing peer rotation", LOG_DEBUG, false, false);
			return;
		}

		let mut pool = Vec::new();
		for peer_arc in self.peers.values() {
			if let Ok(mut peer) = peer_arc.lock() {
				if peer.unhandled_message_count(self) == 0 {
					pool.push(peer.destination_hash.clone());
				}
			}
		}

		let candidate_ids = if pool.is_empty() {
			self.peers.keys().cloned().collect::<Vec<_>>()
		} else {
			pool
		};

		let mut drop_pool = Vec::new();
		let mut waiting = Vec::new();
		let mut unresponsive = Vec::new();
		for peer_id in candidate_ids {
			if let Some(peer_arc) = self.peers.get(&peer_id) {
				if let Ok(peer) = peer_arc.lock() {
					if !self.static_peers.contains(&peer_id) && peer.state == LXMPeer::IDLE {
						if peer.alive {
							if peer.offered > 0 {
								waiting.push(peer_id.clone());
							}
						} else {
							unresponsive.push(peer_id.clone());
						}
					}
				}
			}
		}

		if !unresponsive.is_empty() {
			drop_pool.extend(unresponsive);
			if !self.prioritise_rotating_unreachable_peers {
				drop_pool.extend(waiting);
			}
		} else {
			drop_pool.extend(waiting);
		}

		if drop_pool.is_empty() {
			return;
		}

		drop_pool.sort_by(|a, b| {
			let ar_a = self.peers.get(a).and_then(|p| p.lock().ok()).map(|p| p.acceptance_rate()).unwrap_or(0.0);
			let ar_b = self.peers.get(b).and_then(|p| p.lock().ok()).map(|p| p.acceptance_rate()).unwrap_or(0.0);
			ar_a.partial_cmp(&ar_b).unwrap_or(std::cmp::Ordering::Equal)
		});

		let mut dropped = 0usize;
		for peer_id in drop_pool.into_iter().take(required_drops) {
			let ar = self
				.peers
				.get(&peer_id)
				.and_then(|p| p.lock().ok())
				.map(|p| p.acceptance_rate() * 100.0)
				.unwrap_or(0.0);
			if ar < Self::ROTATION_AR_MAX * 100.0 {
				self.unpeer(peer_id, None);
				dropped += 1;
			}
		}

		if dropped > 0 {
			log(
				format!("Dropped {} low acceptance rate peer(s)", dropped),
				LOG_DEBUG,
				false,
				false,
			);
		}
	}

	fn sync_peers(&mut self) {
		let mut culled = Vec::new();
		let mut waiting = Vec::new();
		let mut unresponsive = Vec::new();
		for (peer_id, peer_arc) in self.peers.iter() {
			if let Ok(mut peer) = peer_arc.lock() {
				if now() > peer.last_heard + LXMPeer::MAX_UNREACHABLE {
					if !self.static_peers.contains(peer_id) {
						culled.push(peer_id.clone());
					}
				} else if peer.state == LXMPeer::IDLE && peer.unhandled_message_count(self) > 0 {
					if peer.alive {
						waiting.push(peer.destination_hash.clone());
					} else if now() > peer.next_sync_attempt {
						unresponsive.push(peer.destination_hash.clone());
					}
				}
			}
		}

		let mut pool = Vec::new();
		if !waiting.is_empty() {
			let mut waiting_peers = waiting.clone();
			waiting_peers.sort_by(|a, b| {
				let a_rate = self.peers.get(a).and_then(|p| p.lock().ok()).map(|p| p.sync_transfer_rate).unwrap_or(0.0);
				let b_rate = self.peers.get(b).and_then(|p| p.lock().ok()).map(|p| p.sync_transfer_rate).unwrap_or(0.0);
				b_rate.partial_cmp(&a_rate).unwrap_or(std::cmp::Ordering::Equal)
			});
			let fastest: Vec<Vec<u8>> = waiting_peers.into_iter().take(Self::FASTEST_N_RANDOM_POOL).collect();
			pool.extend(fastest.clone());

			let unknown_speed: Vec<Vec<u8>> = waiting
				.iter()
				.filter(|peer_id| {
					self.peers
						.get(*peer_id)
						.and_then(|p| p.lock().ok())
						.map(|p| p.sync_transfer_rate == 0.0)
						.unwrap_or(false)
				})
				.cloned()
				.collect();
			if !unknown_speed.is_empty() {
				let take = std::cmp::min(unknown_speed.len(), fastest.len());
				pool.extend(unknown_speed.into_iter().take(take));
			}

			log(
				format!("Selecting peer to sync from {} waiting peers", waiting.len()),
				LOG_DEBUG,
				false,
				false,
			);
		} else if !unresponsive.is_empty() {
			log(
				format!("No active peers available, selecting from {} unresponsive peers", unresponsive.len()),
				LOG_DEBUG,
				false,
				false,
			);
			pool = unresponsive;
		}

		if !pool.is_empty() {
			let mut rng = rand::thread_rng();
			let index = rng.gen_range(0..pool.len());
			if let Some(peer_arc) = self.peers.get(&pool[index]) {
				if let Ok(mut peer) = peer_arc.lock() {
					peer.sync();
				}
			}
		}

		for peer_id in culled {
			self.peers.remove(&peer_id);
			log(
				format!("Removing peer {} due to excessive unreachability", prettyhexrep(&peer_id)),
				LOG_WARNING,
				false,
				false,
			);
		}
	}

	fn process_deferred_stamps(&mut self) {
		if self.pending_deferred_stamps.is_empty() {
			return;
		}
		let lock = match self.stamp_gen_lock.try_lock() {
			Ok(guard) => guard,
			Err(_) => {
				return;
			}
		};

		let (message_id, message_arc) = match self.pending_deferred_stamps.iter().next() {
			Some((id, msg)) => (id.clone(), msg.clone()),
			None => return,
		};

		let mut enqueue = false;
		if let Ok(mut message) = message_arc.lock() {
			if message.state == LXMessage::CANCELLED {
				message.stamp_generation_failed = true;
				self.pending_deferred_stamps.remove(&message_id);
				if let Some(callback) = message.failed_callback() {
					callback(&message);
				}
				return;
			}

			let mut stamp_ok = !message.defer_stamp || message.stamp.is_some();
			let mut propagation_ok = if message.desired_method == Some(LXMessage::PROPAGATED) {
				!message.defer_propagation_stamp || message.propagation_stamp.is_some()
			} else {
				true
			};

			if !stamp_ok {
				let _stamp_start = std::time::Instant::now();
				let generated = message.get_stamp();
				if let Some(stamp) = generated {
					message.stamp = Some(stamp);
					message.defer_stamp = false;
					message.packed = None;
					let _ = message.pack(true);
					stamp_ok = true;
				} else {
					message.stamp_generation_failed = true;
					self.pending_deferred_stamps.remove(&message_id);
					self.fail_message(&mut message);
					return;
				}
			}

			if !propagation_ok {
				let target_cost = self.get_outbound_propagation_cost();
				if target_cost.is_none() {
					// Waiting for the propagation node's announce
					// (LXMF/LXMRouter.py PATH_REQUEST_WAIT): keep the message in
					// pending_deferred_stamps and come back on the next tick;
					// fail it once the wait is over, as upstream does.
					let started = *message.propagation_cost_wait_started.get_or_insert_with(now);
					if now() - started < Self::PATH_REQUEST_WAIT {
						return;
					}
					log("Failed to get propagation node stamp cost, cannot generate propagation stamp", LOG_ERROR, false, false);
				}
				if let Some(cost) = target_cost {
					message.propagation_cost_wait_started = None;
					let _prop_start = std::time::Instant::now();
					if let Ok(Some(stamp)) = message.get_propagation_stamp(cost) {
						message.propagation_stamp = Some(stamp);
						message.defer_propagation_stamp = false;
						message.packed = None;
						let _ = message.pack(false);
						propagation_ok = true;
					}
				}
				if !propagation_ok {
					message.stamp_generation_failed = true;
					self.pending_deferred_stamps.remove(&message_id);
					self.fail_message(&mut message);
					return;
				}
			}

			if stamp_ok && propagation_ok {
				self.pending_deferred_stamps.remove(&message_id);
				enqueue = true;
			}
		}
		if enqueue {
			self.pending_outbound.push(message_arc);
		}
		drop(lock);
		if enqueue {
			// A propagation fallback can reach this path while the original DIRECT
			// send is still failing in parallel. Re-run POB immediately instead of
			// waiting for the next 2-second jobs tick, or Timer P loses its parallel
			// send guarantee and trips DESIGN_PRINCIPLES.md §1.
			self.process_outbound();
		}
	}

	pub fn cancel_outbound(&mut self, message_id: &[u8], cancel_state: u8) {
		if let Some(message_arc) = self.pending_deferred_stamps.remove(message_id) {
			if let Ok(mut message) = message_arc.lock() {
				message.state = cancel_state;
				lx_stamper::cancel_work(message_id);
			}
		}

		let mut cancelled = None;
		for message in self.pending_outbound.iter() {
			if let Ok(lxm) = message.lock() {
				if lxm.message_id.as_deref() == Some(message_id) {
					cancelled = Some(message.clone());
					break;
				}
			}
		}

		if let Some(message_arc) = cancelled {
			if let Ok(mut message) = message_arc.lock() {
				message.state = cancel_state;
				if message.representation == LXMessage::RESOURCE {
					if let Some(resource) = message.resource_representation.clone() {
						if let Ok(mut resource) = resource.lock() {
							resource.cancel();
						}
					}
				}
			}
		}
	}

	pub fn get_outbound_progress(&self, lxm_hash: &[u8]) -> Option<f64> {
		for message in self.pending_outbound.iter() {
			if let Ok(lxm) = message.lock() {
				if lxm.hash.as_deref() == Some(lxm_hash) {
					return Some(lxm.progress);
				}
			}
		}
		for message in self.pending_deferred_stamps.values() {
			if let Ok(lxm) = message.lock() {
				if lxm.hash.as_deref() == Some(lxm_hash) {
					return Some(lxm.progress);
				}
			}
		}
		None
	}

	pub fn get_outbound_lxm_stamp_cost(&self, lxm_hash: &[u8]) -> Option<f64> {
		for message in self.pending_outbound.iter() {
			if let Ok(lxm) = message.lock() {
				if lxm.hash.as_deref() == Some(lxm_hash) {
					return if lxm.outbound_ticket.is_some() { None } else { lxm.stamp_cost };
				}
			}
		}
		for message in self.pending_deferred_stamps.values() {
			if let Ok(lxm) = message.lock() {
				if lxm.hash.as_deref() == Some(lxm_hash) {
					return if lxm.outbound_ticket.is_some() { None } else { lxm.stamp_cost };
				}
			}
		}
		None
	}

	pub fn get_outbound_lxm_propagation_stamp_cost(&self, lxm_hash: &[u8]) -> Option<f64> {
		for message in self.pending_outbound.iter() {
			if let Ok(lxm) = message.lock() {
				if lxm.hash.as_deref() == Some(lxm_hash) {
					return lxm.propagation_target_cost;
				}
			}
		}
		for message in self.pending_deferred_stamps.values() {
			if let Ok(lxm) = message.lock() {
				if lxm.hash.as_deref() == Some(lxm_hash) {
					return lxm.propagation_target_cost;
				}
			}
		}
		None
	}

	#[allow(dead_code)]
	fn establish_outbound_propagation_link(&mut self, node_hash: &[u8], reenter_sync: bool) -> Result<(), String> {
		if let Some(link) = self.outbound_propagation_link.as_ref() {
			let same_destination = link
				.destination_hash()
				.map(|hash| hash == node_hash)
				.unwrap_or(false);
			if same_destination && link.status() != reticulum_rust::link::STATE_CLOSED {
				return Ok(());
			}
		}

		let destination = Destination::from_destination_hash(node_hash, APP_NAME, &["propagation"])?;
		let link = Link::new_outbound(destination, reticulum_rust::link::MODE_AES256_CBC)?;
		let handle = LinkHandle::spawn(link);
		let link_id = handle.link_id();

		let packet_router_weak = self.self_handle.clone();
		handle.set_packet_callback(Some(Arc::new(move |data, packet| {
			if let Some(router_arc) = packet_router_weak.as_ref().and_then(|w| w.upgrade()) {
				if let Ok(mut router) = router_arc.lock() {
					router.propagation_transfer_signalling_packet(data, packet);
				}
			}
		})));

		let established_router_weak = self.self_handle.clone();
		let wake_tx = self.outbound_wake_tx.clone();
		handle.set_link_established_callback(Some(Arc::new(move |_| {
			log("[PSYNC] propagation link ESTABLISHED", LOG_NOTICE, false, false);
			let _ = wake_tx.send(());
			if reenter_sync {
				if let Some(router_arc) = established_router_weak.as_ref().and_then(|w| w.upgrade()) {
					if let Ok(mut router) = router_arc.lock() {
						let identity = router.identity.clone();
						let max_messages = router.propagation_transfer_max_messages;
						router.request_messages_from_propagation_node(identity, max_messages);
					}
				}
			}
		})));

		let closed_router_weak = self.self_handle.clone();
		handle.set_link_closed_callback(Some(Arc::new(move |_| {
			if let Some(router_arc) = closed_router_weak.as_ref().and_then(|w| w.upgrade()) {
				if let Ok(mut router) = router_arc.lock() {
					let same_link = router
						.outbound_propagation_link
						.as_ref()
						.map(|link| link.link_id() == link_id)
						.unwrap_or(false);
					if same_link {
						router.outbound_propagation_link = None;
						router.outbound_propagation_link_created_at = None;
						router.outbound_propagation_link_identified_id = None;
						router.propagation_transfer_state = Self::PR_LINK_FAILED;
					}
				}
			}
		})));

		self.outbound_propagation_link = Some(handle.clone());
		self.outbound_propagation_link_created_at = Some(now());
		self.outbound_propagation_link_identified_id = None;
		self.propagation_transfer_state = Self::PR_LINK_ESTABLISHING;

		let initiate_router_weak = self.self_handle.clone();
		std::thread::spawn(move || {
			// NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §1
			Transport::synthesize_tunnel_all_tcp();
			if let Err(e) = handle.initiate() {
				log(format!("[PSYNC] propagation link initiate failed: {}", e), LOG_ERROR, false, false);
				if let Some(router_arc) = initiate_router_weak.as_ref().and_then(|w| w.upgrade()) {
					if let Ok(mut router) = router_arc.lock() {
						router.outbound_propagation_link = None;
						router.outbound_propagation_link_created_at = None;
						router.outbound_propagation_link_identified_id = None;
						router.propagation_transfer_state = Self::PR_LINK_FAILED;
					}
				}
			}
		});

		Ok(())
	}

	pub fn set_outbound_propagation_node(&mut self, destination_hash: Vec<u8>) -> Result<(), String> {
		if destination_hash.len() != TRUNCATED_HASHLENGTH / 8 {
			return Err("Invalid destination hash for outbound propagation node".to_string());
		}
		if self.outbound_propagation_node.as_ref() != Some(&destination_hash) {
			let old_node = self.outbound_propagation_node.take();
			self.outbound_propagation_node = Some(destination_hash.clone());
			self.clear_outbound_propagation_link_ref();
			if let Some(prev) = old_node {
				if prev != destination_hash {
					AppLinks::close(&prev);
				}
			}
		}

		self.open_persistent_propagation_link();
		let _ = self.active_propagation_link_from_app_links();

		Ok(())
	}

	pub fn get_outbound_propagation_node(&self) -> Option<Vec<u8>> {
		self.outbound_propagation_node.clone()
	}

	/// Reach the outbound propagation node through `carrier` — its uploads
	/// and its message get carried on a way to the node the app holds — or,
	/// with `None`, by a link to its `lxmf.propagation` destination again.
	///
	/// While a carrier reaches the outbound propagation node the router holds
	/// no link to its `lxmf.propagation`: installing one closes a link to it
	/// the router held, and no other is opened while it is installed; and the
	/// router stamps its uploads at the carrier's cost. With no carrier the
	/// router does exactly what it does without this.
	pub fn set_propagation_carrier(&mut self, carrier: Option<PropagationCarrier>) {
		let was_carried = self.carrier().is_some();
		let node = carrier.as_ref().map(|carrier| carrier.node.clone());
		let changed = self.outbound_propagation_carrier.as_ref().map(|carrier| &carrier.node) != node.as_ref();
		self.outbound_propagation_carrier = carrier;
		if self.carrier().is_some() && !was_carried {
			if let Some(node) = self.outbound_propagation_node.clone() {
				AppLinks::close(&node);
			}
			self.clear_outbound_propagation_link_ref();
		}
		if changed {
			match node {
				Some(node) => log(format!("[PSYNC] propagation carrier installed for {}: no link to its lxmf.propagation", prettyhexrep(&node)), LOG_NOTICE, false, false),
				None => log("[PSYNC] propagation carrier removed", LOG_NOTICE, false, false),
			}
		}
	}

	/// The carrier, while the node it reaches is the outbound propagation
	/// node (`set_propagation_carrier`).
	fn carrier(&self) -> Option<PropagationCarrier> {
		self.outbound_propagation_carrier
			.clone()
			.filter(|carrier| self.outbound_propagation_node.as_ref() == Some(&carrier.node))
	}

	/// Upload a PROPAGATED message through the carrier: SENDING now, and when
	/// the carrier says how the upload ended, SENT when the node holds the
	/// message, REJECTED when it refused it — `ERROR_INVALID_STAMP` is what
	/// LXMRouter rejects a message for on `lxmf.propagation` too — and
	/// OUTBOUND for another attempt after DELIVERY_RETRY_WAIT when nothing
	/// proved it, as when a receipt times out on the link.
	fn upload_via_carrier(
		&self,
		carrier: &PropagationCarrier,
		message: &Arc<Mutex<LXMessage>>,
		lxm: &mut LXMessage,
		pdata: Vec<u8>,
		message_label: &str,
	) {
		let start_progress = held_link_send_progress(pdata.len());
		let msg = message.clone();
		let wake = self.outbound_wake_tx.clone();
		let label = message_label.to_string();
		lxm.state = LXMessage::SENDING;
		lxm.progress = start_progress;
		log(format!("[POB][{}] PROPAGATED uploading {} bytes on the carrier, awaiting its outcome", message_label, pdata.len()), LOG_NOTICE, false, false);
		(carrier.upload)(pdata, Box::new(move |outcome| {
			match outcome {
				CarriedUpload::Held => {
					mark_propagated_shared(&msg);
					log(format!("[POB][{}] PROPAGATED held by propagation node → SENT", label), LOG_NOTICE, false, false);
				}
				CarriedUpload::Refused(code) => {
					if let Ok(mut message) = msg.lock() {
						message.state = LXMessage::REJECTED;
					}
					log(format!("[POB][{}] Message rejected by propagation node (0x{:02x})", label, code), LOG_ERROR, false, false);
				}
				CarriedUpload::NotProved => {
					propagation_packet_timed_out_shared(&msg);
					if let Ok(mut message) = msg.lock() {
						message.next_delivery_attempt = Some(now() + Self::DELIVERY_RETRY_WAIT);
					}
					log(format!("[POB][{}] PROPAGATED upload not proved → OUTBOUND", label), LOG_NOTICE, false, false);
				}
			}
			let _ = wake.send(());
		}));
	}

	pub fn set_inbound_propagation_node(&mut self, _destination_hash: Vec<u8>) -> Result<(), String> {
		// Inbound/outbound propagation node differentiation is currently not implemented
		Err("Inbound/outbound propagation node differentiation is currently not implemented".to_string())
	}

	pub fn get_inbound_propagation_node(&self) -> Option<Vec<u8>> {
		self.get_outbound_propagation_node()
	}

	fn get_outbound_propagation_cost(&self) -> Option<f64> {
		// An upload by the carrier goes at the cost the carrier gives.
		if let Some(carrier) = self.carrier() {
			return Some(carrier.stamp_cost);
		}
		let pn_hash = self.outbound_propagation_node.clone()?;
		let target_cost = Identity::recall_app_data(&pn_hash)
			.and_then(|data| crate::lxmf::pn_stamp_cost_from_app_data(Some(&data)));

		if target_cost.is_none() {
			// LXMF/LXMRouter.py get_outbound_propagation_cost(): request the
			// path and wait for the announce that carries the cost. Until
			// 2026-09-22 this returned Some(0) instead ("ship immediately"),
			// so the first propagated message after a cold start went out
			// unstamped and any node with a real stamp cost rejected it. The
			// waiting is done by the caller across jobs ticks (no sleep under
			// the router lock), for PATH_REQUEST_WAIT, then the message fails
			// as upstream's does.
			Transport::request_path(&pn_hash, None, None, None, None);
			log("Propagation node stamp cost not cached, requesting path", LOG_NOTICE, false, false);
		}

		target_cost
	}

	fn clear_outbound_propagation_link_ref(&mut self) {
		self.outbound_propagation_link = None;
		self.outbound_propagation_link_created_at = None;
		self.outbound_propagation_link_identified_id = None;
	}

	fn install_propagation_link_packet_callback(&self, link: &LinkHandle) {
		link.set_packet_callback(Some(Arc::new({
			let router_weak = self.self_handle.clone();
			move |data, packet| {
				if let Some(router_arc) = router_weak.as_ref().and_then(|w| w.upgrade()) {
					if let Ok(mut router) = router_arc.lock() {
						router.propagation_transfer_signalling_packet(data, packet);
					}
				}
			}
		})));
	}

	fn active_propagation_link_from_app_links(&mut self) -> Option<LinkHandle> {
		let node_hash = self.outbound_propagation_node.clone()?;
		let handle = AppLinks::get_handle(&node_hash)?;
		if handle.status() != reticulum_rust::link::STATE_ACTIVE {
			return None;
		}
		let same_link = self
			.outbound_propagation_link
			.as_ref()
			.map(|existing| existing.same_link(&handle))
			.unwrap_or(false);
		if !same_link {
			self.install_propagation_link_packet_callback(&handle);
			self.outbound_propagation_link_identified_id = None;
			self.outbound_propagation_link = Some(handle.clone());
		}
		Some(handle)
	}

	fn open_persistent_propagation_link(&mut self) {
		// With a carrier the node is reached on the app's link to it, and
		// there is no link to `lxmf.propagation` (`set_propagation_carrier`).
		if self.carrier().is_some() {
			return;
		}
		if let Some(node_hash) = self.outbound_propagation_node.clone() {
			self.watched_destinations.insert(node_hash.clone());
			AppLinks::open_persistent(&node_hash, APP_NAME, &["propagation"]);
		}
	}

	fn propagation_app_link_status(&self) -> u8 {
		self.outbound_propagation_node
			.as_ref()
			.map(|hash| AppLinks::status(hash))
			.unwrap_or(rns_app_links::APP_LINK_NONE)
	}

	pub fn save_outbound_stamp_costs(&self) {
		let _guard = match self.cost_file_lock.lock() {
			Ok(guard) => guard,
			Err(_) => return,
		};
		if let Ok(mut guard) = self.state_store.lock() {
			if let Some(store) = guard.as_mut() {
				let _ = store.sync_stamp_costs(&self.outbound_stamp_costs);
			}
		}
	}

	pub fn save_available_tickets(&self) {
		let _guard = match self.ticket_file_lock.lock() {
			Ok(guard) => guard,
			Err(_) => return,
		};
		if let Ok(mut guard) = self.state_store.lock() {
			if let Some(store) = guard.as_mut() {
				let _ = store.sync_available_tickets(&self.available_tickets);
			}
		}
	}

	/// Register a delivery identity to receive messages
	pub fn register_delivery_identity(
		&mut self,
		identity: Identity,
		display_name: Option<String>,
		stamp_cost: Option<f64>,
	) -> Result<Destination, String> {
		self.register_delivery_identity_with_stamp_value(identity, display_name, stamp_cost, None)
	}

	/// Register a delivery identity with an optional RNS 1.6.2 destination stamp value (`442dda3`).
	pub fn register_delivery_identity_with_stamp_value(
		&mut self,
		identity: Identity,
		display_name: Option<String>,
		stamp_cost: Option<f64>,
		stamp_value: Option<f64>,
	) -> Result<Destination, String> {
		if !self.delivery_destinations.is_empty() {
			return Err("Currently only one delivery identity is supported per LXMF router instance".to_string());
		}

		// Create ratchet directory
		let _ = fs::create_dir_all(&self.ratchetpath);

		// Create delivery destination
		let mut delivery_destination = Destination::new_inbound(
			Some(identity),
			DestinationType::Single,
			APP_NAME.to_string(),
			vec!["delivery".to_string()],
		)?;

		// The ratchet mirror and freeze (A29) before enable_ratchets, which
		// writes the file when there is none, and before the registration with
		// Transport, from which on Transport's copy answers path requests by
		// announcing (and so rotating): both copies start with them.
		delivery_destination.set_ratchets_frozen(self.ratchets_frozen);
		delivery_destination.set_ratchets_mirror_path(self.ratchets_mirror_path_for(&delivery_destination.hash));

		// Enable ratchets
		let ratchet_file = format!("{}/{}.ratchets", self.ratchetpath, hexrep(&delivery_destination.hash, false));
		log(format!("[RATCHET] enable_ratchets: path={} exists={}", ratchet_file, std::path::Path::new(&ratchet_file).exists()), LOG_NOTICE, false, false);
		let ratchet_result = delivery_destination.enable_ratchets(ratchet_file);
		log(format!("[RATCHET] enable_ratchets result: {:?} loaded_count={}", ratchet_result,
			delivery_destination.ratchets.as_ref().map(|r| r.len()).unwrap_or(0)), LOG_NOTICE, false, false);

		if self.enforce_ratchets {
			let _ = delivery_destination.enforce_ratchets();
		}

		// LXMF delivery destinations should always prove packets so senders
		// receive delivery confirmations. In Python this is set by the caller
		// on a shared reference, but in Rust we clone, so set it before cloning.
		if let Some(val) = stamp_value {
			delivery_destination.set_value(val);
		}
		delivery_destination.set_link_cost(Self::DELIVERY_LINK_COST);
		let _ = delivery_destination.set_proof_strategy(PROVE_ALL);

		// Note: display_name is not a field on Destination in Rust implementation
		//delivery_destination.display_name = display_name;

		// Set packet callback
		let router_weak = self.self_handle.clone();
		delivery_destination.set_packet_callback(Some(Arc::new(move |data, packet| {
			if let Some(router_arc) = router_weak.as_ref().and_then(|w| w.upgrade()) {
				if let Ok(mut router) = router_arc.lock() {
					router.delivery_packet(data, packet);
				}
			}
		}))); 

		// Set link established callback
		let router_weak2 = self.self_handle.clone();
		delivery_destination.set_link_established_callback(Some(Arc::new(move |link| {
			if let Some(router_arc) = router_weak2.as_ref().and_then(|w| w.upgrade()) {
				if let Ok(mut router) = router_arc.lock() {
					router.delivery_link_established(link);
				}
			}
		}))); 

		let dest_hash = delivery_destination.hash.clone();
		// DISPLAY_NAMES.md §4.1: the initial Message Display Name. It is never
		// announced (see get_announce_app_data).
		if let Some(name) = display_name.as_deref() {
			self.set_message_display_name(Some(name));
		}
		self.delivery_destinations.insert(dest_hash.clone(), delivery_destination.clone());
		self.set_inbound_stamp_cost(&dest_hash, stamp_cost);
		Transport::register_destination(delivery_destination.clone());
		// After the registration, so Transport's copy gets the app_data too:
		// it answers path requests before any publish.
		self.update_delivery_announce_app_data(&dest_hash);

		Ok(delivery_destination)
	}

	/// Where the ratchet file of delivery destination `dest_hash` is mirrored:
	/// the same file name in `ratchets_mirror_dir`.
	fn ratchets_mirror_path_for(&self, dest_hash: &[u8]) -> Option<String> {
		self.ratchets_mirror_dir.as_deref().map(|dir| ratchets_mirror_file(dir, dest_hash))
	}

	/// Retichat iOS only (Reticulum-rust PARITY-AUDIT-1.5.2.md A29, a named
	/// departure from the reference, off by default): mirror every delivery
	/// destination's ratchet file into `dir` (the same file name), so the
	/// app's Notification Service Extension, which loads its ratchets from
	/// there, holds every ratchet the app rotates. `None` stops mirroring.
	///
	/// Applied to the router's copy of each delivery destination and to
	/// Transport's registered copy (both announce, so both rotate and
	/// persist); a delivery destination registered later starts with it.
	/// Set it before the first announce: set before `register_delivery_identity`
	/// (LxmfClient's `ClientConfig::ratchets_mirror_dir`) it is in place before
	/// the destination can announce at all.
	pub fn set_ratchets_mirror_dir(&mut self, dir: Option<String>) {
		self.ratchets_mirror_dir = dir;
		let hashes: Vec<Vec<u8>> = self.delivery_destinations.keys().cloned().collect();
		for hash in hashes {
			let mirror = self.ratchets_mirror_path_for(&hash);
			if let Some(destination) = self.delivery_destinations.get_mut(&hash) {
				destination.set_ratchets_mirror_path(mirror.clone());
			}
			if !Transport::set_registered_ratchets_mirror_path(&hash, mirror) {
				log(format!("[RATCHET] mirror: delivery destination {} is not registered with Transport", hexrep(&hash, false)), LOG_ERROR, false, false);
			}
		}
	}

	/// Retichat iOS Notification Service Extension only (A29, off by
	/// default): make the delivery destinations' ratchets read-only. A frozen
	/// destination never rotates a ratchet or writes its ratchet file; its
	/// announces carry the newest ratchet it holds and decryption still
	/// reloads the file (the app's mirror) after a miss.
	///
	/// Applied to the router's copy and Transport's registered copy; a
	/// delivery destination registered later starts frozen. Set before
	/// `register_delivery_identity` (`ClientConfig::ratchets_frozen`) it is in
	/// place before `enable_ratchets` and before anything can announce.
	pub fn set_ratchets_frozen(&mut self, frozen: bool) {
		self.ratchets_frozen = frozen;
		let hashes: Vec<Vec<u8>> = self.delivery_destinations.keys().cloned().collect();
		for hash in hashes {
			if let Some(destination) = self.delivery_destinations.get_mut(&hash) {
				destination.set_ratchets_frozen(frozen);
			}
			if !Transport::set_registered_ratchets_frozen(&hash, frozen) {
				log(format!("[RATCHET] freeze: delivery destination {} is not registered with Transport", hexrep(&hash, false)), LOG_ERROR, false, false);
			}
		}
	}

	/// Register a callback to be called when messages are delivered
	pub fn register_delivery_callback(&mut self, callback: Arc<dyn Fn(&LXMessage) + Send + Sync>) {
		self.delivery_callback = Some(callback);
	}

	/// Register a callback that fires when propagation sync completes.
	/// The callback receives the number of messages that were synced.
	pub fn register_sync_complete_callback(&mut self, callback: Arc<dyn Fn(u32) + Send + Sync>) {
		self.sync_complete_callback = Some(callback);
	}

	/// Register a callback that fires when a delivery announce is received.
	/// The callback receives (destination_hash, Option<display_name>).
	pub fn register_announce_callback(&mut self, callback: Arc<dyn Fn(&[u8], Option<String>) + Send + Sync>) {
		self.announce_callback = Some(callback);
	}

	/// Add a destination hash to the watch list.
	/// Only announces from watched destinations (or pending outbound targets)
	/// will be fully processed.
	pub fn watch_destination(&mut self, dest_hash: &[u8]) {
		self.watched_destinations.insert(dest_hash.to_vec());
	}

	/// Remove a destination hash from the watch list.
	pub fn unwatch_destination(&mut self, dest_hash: &[u8]) {
		self.watched_destinations.remove(dest_hash);
	}

	pub fn set_delivery_filter_strangers(&mut self, enabled: bool) {
		self.delivery_filter_strangers = enabled;
	}

	pub fn clear_delivery_allowlist(&mut self) {
		self.delivery_allowed_list.clear();
	}

	pub fn allow_delivery_identity(&mut self, identity_hash: Vec<u8>) {
		self.delivery_allowed_list.insert(identity_hash);
	}

	pub fn disallow_delivery_identity(&mut self, identity_hash: &[u8]) {
		self.delivery_allowed_list.remove(identity_hash);
	}

	/// Return the current state of a direct link to a peer.
	/// 0 = no link / closed, 1 = pending (establishing), 2 = active.
	pub fn peer_link_status(&self, dest_hash: &[u8]) -> u8 {
		let inbound = AppLinks::get_inbound_handle(dest_hash);
		let link_arc = self.outbound_links.get(dest_hash)
			.or(inbound.as_ref());
		match link_arc {
			None => 0,
			Some(arc) => {
				let status = arc.status();
				if status == reticulum_rust::link::STATE_ACTIVE {
					2
				} else if status == reticulum_rust::link::STATE_PENDING {
					1
				} else {
					0
				}
			}
		}
	}

	// -------------------------------------------------------------------
	// App links — proactive link establishment for open chat screens
	// -------------------------------------------------------------------

	/// Status constants for [`app_link_status`].
	pub const APP_LINK_NONE: u8 = 0x00;
	pub const APP_LINK_PATH_REQUESTED: u8 = 0x01;
	pub const APP_LINK_ESTABLISHING: u8 = 0x02;
	pub const APP_LINK_ACTIVE: u8 = 0x03;
	pub const APP_LINK_DISCONNECTED: u8 = 0x04;

	/// Open an app link for a destination.
	///
	/// Forwards to `app_links::AppLinks::open` (the registry
	/// owns spec + lifecycle; LXMF mirrors the resulting outbound LinkHandle
	/// into `outbound_links` via the status callback installed in `new`).
	/// Watches the destination at the LXMF level so announces drive the
	/// existing fast-path delivery code.
	pub fn app_link_open(&mut self, dest_hash: &[u8], app_name: &str, aspects: &[&str]) {
		self.watched_destinations.insert(dest_hash.to_vec());
		AppLinks::open(dest_hash, app_name, aspects);
	}

	/// Open a persistent app link for a destination.
	///
	/// This uses the same AppLinks registry and status plumbing as
	/// `app_link_open`, but holds an outbound link open in the registry once
	/// established so callers can reuse it for non-LXMF request traffic.
	pub fn app_link_open_persistent(&mut self, dest_hash: &[u8], app_name: &str, aspects: &[&str]) {
		self.watched_destinations.insert(dest_hash.to_vec());
		AppLinks::open_persistent(dest_hash, app_name, aspects);
	}

	/// Close an app link.  Forwards to the registry; the status callback
	/// drops the mirror entry from `outbound_links`.
	pub fn app_link_close(&mut self, dest_hash: &[u8]) {
		AppLinks::close(dest_hash);
		// Defensive: also clear LXMF-side bookkeeping in case the status
		// callback hasn't run yet.
		if let Some(link_arc) = self.outbound_links.remove(dest_hash) {
			self.validated_peer_links.remove(&link_arc.link_id());
		}
		self.backchannel_identified_links.remove(dest_hash);
	}

	/// Snapshot status for the destination.  Returns one of `APP_LINK_*`.
	pub fn app_link_status(&self, dest_hash: &[u8]) -> u8 {
		AppLinks::status(dest_hash)
	}

	/// Get a clone of the LinkHandle for an app-link destination, if any.
	/// Prefers the registry's outbound link, falls back to the inbound link
	/// registered via `AppLinks::register_inbound`.
	pub fn app_link_get_handle(&self, dest_hash: &[u8]) -> Option<LinkHandle> {
		AppLinks::get_preferred_handle(dest_hash)
	}

	/// Explicit deterministic re-open trigger for an app link.
	///
	/// Routes through the shared AppLinks lifecycle so host callbacks can
	/// request a fresh path-race/link-establish cycle without duplicating the
	/// registry logic above this layer.
	pub fn app_link_reopen(&mut self, dest_hash: &[u8]) {
		AppLinks::request_reopen(dest_hash);
	}

	/// Trigger one fresh app-link attempt for `dest_hash`.  Forwards to the
	/// registry; preserved for the `app_link_reconnect_handler` call site
	/// and any external callers that drive announces in.
	pub fn app_link_announce_received(&mut self, dest_hash: &[u8]) {
		AppLinks::announce_received(dest_hash);
	}

	/// Trigger one fresh attempt for every app-link not currently
	/// active/establishing.  Forwards to the registry.
	pub fn app_link_network_changed(&mut self) {
		AppLinks::network_changed();
	}

	/// Set the host lifecycle policy.  See
	/// [`app_links::LinkPolicy`] for the trigger gate matrix.
	/// Forwards to the registry.
	pub fn app_link_set_policy(&mut self, policy: rns_app_links::LinkPolicy) {
		AppLinks::set_policy(policy);
	}

	/// Read the current host lifecycle policy.
	pub fn app_link_policy(&self) -> rns_app_links::LinkPolicy {
		AppLinks::policy()
	}

	/// Register a status callback on the global app-link registry.  Forwards
	/// to [`app_links::AppLinks::register_status_callback`].
	///
	/// The callback fires whenever an APP_LINK transitions state.  Used by
	/// the host (Swift) to react to ACTIVE without polling — e.g. to drive
	/// re-subscribe-after-reconnect once the rfed.channel.subscribe link is
	/// up (legacy: rfed.channel).
	pub fn register_app_link_status_callback(
		&self,
		callback: rns_app_links::AppLinkStatusCallback,
	) {
		AppLinks::register_status_callback(callback);
	}

	fn install_registered_app_link_packet_callback(&self, dest_hash: &[u8], handle: &LinkHandle) {
		let packet_cb = match self.app_link_packet_callbacks.get(dest_hash) {
			Some(callback) => callback.clone(),
			None => return,
		};
		handle.set_packet_callback(Some(Arc::new(move |data: &[u8], _pkt: &Packet| {
			packet_cb(data);
		})));
	}

	/// Register a packet callback for an APP_LINK destination.
	///
	/// The callback fires for DATA packets received on the live persistent
	/// link for `dest_hash`. If the link is already ACTIVE when the callback
	/// is registered, it is attached immediately; otherwise it is attached on
	/// the next APP_LINK_ACTIVE transition for that destination.
	pub fn register_app_link_packet_callback(
		&mut self,
		dest_hash: &[u8],
		callback: Arc<dyn Fn(&[u8]) + Send + Sync>,
	) {
		self.app_link_packet_callbacks
			.insert(dest_hash.to_vec(), callback);
		if let Some(handle) = AppLinks::get_handle(dest_hash) {
			self.install_registered_app_link_packet_callback(dest_hash, &handle);
		}
	}

	/// Register a callback that fires whenever an outbound message changes
	/// delivery state.  The callback receives the message hash bytes and the
	/// new state value (one of `LXMessage::SENT`, `DELIVERED`, `FAILED`, etc.).
	pub fn register_message_state_callback(&mut self, callback: Arc<dyn Fn(&[u8], u8) + Send + Sync>) {
		self.message_state_callback = Some(callback);
	}

	/// The state callback a message keeps once the router lets go of it: the
	/// app's callback, and — for a message carrying `0xD1` — the name-ledger
	/// record a late DELIVERED owes (DISPLAY_NAMES.md §4.1: every place that
	/// sets DELIVERED records it).
	fn released_state_callback(&self, lxm: &LXMessage) -> Option<Arc<dyn Fn(&[u8], u8) + Send + Sync>> {
		let app_callback = self.message_state_callback.clone();
		let Some(record) = name_ledger::delivery_record(lxm) else { return app_callback };
		if lxm.state == LXMessage::DELIVERED {
			// Already recorded by the DELIVERED branch; a second proof changes nothing.
			return app_callback;
		}
		let ledger = self.name_ledger.clone();
		Some(Arc::new(move |hash: &[u8], state: u8| {
			if state == LXMessage::DELIVERED {
				ledger.record_delivery(&record, name_ledger::unix_now());
			}
			if let Some(callback) = &app_callback {
				callback(hash, state);
			}
		}))
	}

	/// Fire the message-state callback, if one is registered.
	fn fire_message_state(&self, hash: &[u8], state: u8) {
		if let Some(cb) = &self.message_state_callback {
			cb(hash, state);
		}
	}


	pub fn set_inbound_stamp_cost(&mut self, destination_hash: &[u8], stamp_cost: Option<f64>) -> bool {
		if self.delivery_destinations.contains_key(destination_hash) {
			if let Some(cost) = stamp_cost {
				if cost.is_finite() && cost > 0.0 && cost < reticulum_rust::transport::STAMP_COST_CAP {
					self.delivery_stamp_costs.insert(
						destination_hash.to_vec(),
						crate::lx_stamper::quantize_cost(cost),
					);
				} else if cost <= 0.0 {
					self.delivery_stamp_costs.remove(destination_hash);
				} else {
					return false;
				}
			} else {
				self.delivery_stamp_costs.remove(destination_hash);
			}
			self.update_delivery_announce_app_data(destination_hash);
			true
		} else {
			false
		}
	}

	/// Check if a message with the given transient ID has been received
	pub fn has_message(&self, transient_id: &[u8]) -> bool {
		self.locally_delivered_transient_ids.contains_key(transient_id)
	}

	/// Core message delivery handler
	pub fn lxmf_delivery(
		&mut self,
		lxmf_data: &[u8],
		destination_type: Option<DestinationType>,
		phy_stats: Option<(Option<f64>, Option<f64>, Option<f64>)>,
		ratchet_id: Option<Vec<u8>>,
		method: Option<u8>,
		no_stamp_enforcement: bool,
		allow_duplicate: bool,
		propagated_transient_id: Option<Vec<u8>>,
	) -> bool {
		log(format!("[LXMF-DELIVERY] enter data_len={} method={:?} dest_type={:?}", lxmf_data.len(), method, destination_type), LOG_NOTICE, false, false);
		let mut message = match LXMessage::unpack_from_bytes(lxmf_data, method) {
			Ok(msg) => {
				log(format!("[LXMF-DELIVERY] unpacked OK source={} dest={}", hexrep(&msg.source_hash, false), hexrep(&msg.destination_hash, false)), LOG_NOTICE, false, false);
				msg
			}
			Err(e) => {
				// A refusal as Python LXMF refuses it (RFed SPEC §17.14) has
				// logged its one line already.
				if !crate::msgpack_keys::is_refusal(&e) {
					log(
						format!("[LXMF-DELIVERY] unpack FAILED: {}", e),
						LOG_NOTICE,
						false,
						false,
					);
				}
				return false;
			}
		};

		// LXMF 1.3.2: drop messages from blackholed source identities.
		if let Some(source_id) = Identity::recall(&message.source_hash) {
			if let Some(ref id_hash) = source_id.hash {
				if Transport::is_blackholed(id_hash) {
					log(
						format!(
							"Dropping LXM from blackholed identity {}",
							hexrep(id_hash, false)
						),
						LOG_DEBUG,
						false,
						false,
					);
					return false;
				}
			}
		}

		if ratchet_id.is_some() && message.ratchet_id.is_none() {
			message.ratchet_id = ratchet_id;
		}

		// A propagated message's transient id is the hash of the encrypted
		// lxmf_data the node held, which unpacking the decrypted message
		// cannot recompute. An rfed wake names the message by it (RFed-spec
		// Notify.md), so the app can match the two. Python LXMF leaves it
		// unset on a received message.
		if propagated_transient_id.is_some() {
			message.transient_id = propagated_transient_id;
		}

		// Extract and remember ticket if present and signature is valid
		if message.signature_validated {
			if let Value::Map(ref fields) = message.fields {
				for (key, value) in fields {
					if let Value::Integer(int) = key {
						if int.as_u64() == Some(crate::lxmf::FIELD_TICKET as u64) {
							if let Value::Array(ref ticket_entry) = value {
								if ticket_entry.len() > 1 {
									if let (Value::F64(expires), Value::Binary(ticket)) =
										(&ticket_entry[0], &ticket_entry[1])
									{
										if now() < *expires && ticket.len() == LXMessage::TICKET_LENGTH {
											let ticket_entry = TicketEntry {
												expires: *expires,
												ticket: ticket.clone(),
											};
											self.remember_ticket(&message.source_hash, &ticket_entry);
										}
									}
								}
							}
						}
					}
				}
			}
		}

		// Validate stamp if required
		if self.delivery_destinations.contains_key(&message.destination_hash) {
			if let Some(&required_stamp_cost) = self.delivery_stamp_costs.get(&message.destination_hash) {
				let destination_tickets = self.get_inbound_tickets(&message.source_hash);
				let tickets_vec: Option<Vec<Vec<u8>>> = destination_tickets;

				message.stamp_checked = true;
				message.stamp_valid = message.validate_stamp(required_stamp_cost, tickets_vec.as_deref());

				if !message.stamp_valid {
					if no_stamp_enforcement {
						log(
							"Received message with invalid stamp, but allowing anyway (enforcement disabled temporarily)",
							LOG_NOTICE,
							false,
							false,
						);
					} else if self.enforce_stamps {
						log("Dropping message with invalid stamp", LOG_NOTICE, false, false);
						return false;
					} else {
						log(
							"Received message with invalid stamp, but allowing anyway (enforcement disabled)",
							LOG_NOTICE,
							false,
							false,
						);
					}
				} else {
					log("Received message with valid stamp", LOG_DEBUG, false, false);
				}
			}
		}

		// Set physical stats
		if let Some((rssi, snr, q)) = phy_stats {
			message.rssi = rssi;
			message.snr = snr;
			message.q = q;
		}

		// Set transport encryption info
		message.transport_encrypted = match destination_type {
			Some(DestinationType::Single) => {
				message.transport_encryption = Some(LXMessage::ENCRYPTION_DESCRIPTION_EC.to_string());
				true
			}
			Some(DestinationType::Group) => {
				message.transport_encryption = Some(LXMessage::ENCRYPTION_DESCRIPTION_AES.to_string());
				true
			}
			Some(DestinationType::Link) => {
				message.transport_encryption = Some(LXMessage::ENCRYPTION_DESCRIPTION_EC.to_string());
				true
			}
			_ => {
				message.transport_encryption = None;
				false
			}
		};

		// Check if sender is ignored
		if self.ignored_list.contains(&message.source_hash) {
			log(
				format!("Ignored message from {}", hexrep(&message.source_hash, false)),
				LOG_DEBUG,
				false,
				false,
			);
			return false;
		}

		// Check for duplicates
		if !allow_duplicate {
			if let Some(hash) = &message.hash {
				if self.has_message(hash) {
					log("Ignored duplicate message", LOG_DEBUG, false, false);
					return false;
				} else {
					let ts = now();
					self.locally_delivered_transient_ids.insert(hash.clone(), ts);
					if let Ok(guard) = self.state_store.lock() {
						if let Some(store) = guard.as_ref() {
							store.mark_locally_delivered(hash, ts);
						}
					}
				}
			}
		}

		if self.delivery_filter_strangers
			&& !self.delivery_allowed_list.contains(&message.source_hash)
		{
			log(
				format!("Dropped message from non-allowlisted source {}", hexrep(&message.source_hash, false)),
				LOG_DEBUG,
				false,
				false,
			);
			return false;
		}

		// Call delivery callback
		if let Some(callback) = &self.delivery_callback {
			if let Err(e) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
				callback(&message);
			})) {
				log(
					format!("Error in delivery callback: {:?}", e),
					LOG_ERROR,
					false,
					false,
				);
			}
		}

		true
	}

	/// Handle delivery packet
	pub fn delivery_packet(&mut self, data: &[u8], packet: &Packet) {
		log(format!("delivery_packet received: data_len={} dest_type={:?} dest_hash={}",
			data.len(),
			packet.destination_type,
			packet.destination_hash.as_ref().map(|h| hexrep(h, false)).unwrap_or_default()
		), LOG_NOTICE, false, false);
		// ── FIX: NO EXPLICIT PROVE CALL IN delivery_packet ─────────────────────────
		// DO NOT ADD packet.prove(None) or packet.prove(Some(link)) HERE.
		//
		// Bug (pre-fix): a call to packet.prove(None) was present here.  On an
		// inbound delivery packet the Packet object represents data *received from*
		// the sender, so calling prove() on it attempts to sign and retransmit it
		// outbound — which silently fails because the packet has no send interface
		// set.  More importantly it masked the real prove path and prevented
		// delivery receipts from firing correctly.
		//
		// Proving is handled elsewhere:
		//   • OPPORTUNISTIC destinations: Transport uses PROVE_ALL strategy and
		//     sends a proof automatically when the packet is processed.
		//   • DIRECT destinations (link-based): link.prove_packet() is called by
		//     the link layer after it validates the packet, routing the proof via
		//     the correct attached interface (see prove_packet fix in link.rs).
		// ────────────────────────────────────────────────────────────────────────

		let mut rssi = packet.rssi;
		let mut snr = packet.snr;
		let mut q = packet.q;
		if rssi.is_none() || snr.is_none() || q.is_none() {
			if let Some(packet_hash) = packet.packet_hash.as_ref() {
				if let Some(reticulum) = Reticulum::get_instance() {
					if let Ok(reticulum) = reticulum.lock() {
						rssi = rssi.or(reticulum.get_packet_rssi(packet_hash));
						snr = snr.or(reticulum.get_packet_snr(packet_hash));
						q = q.or(reticulum.get_packet_q(packet_hash));
					}
				}
			}
		}

		let (lxmf_data, method) = if packet.destination_type != Some(DestinationType::Link) {
			let mut lxmf_data = Vec::new();
			if let Some(dest_hash) = packet.destination_hash.as_ref() {
				lxmf_data.extend_from_slice(dest_hash);
			}
			lxmf_data.extend_from_slice(data);
			(lxmf_data, Some(LXMessage::OPPORTUNISTIC))
		} else {
			(data.to_vec(), Some(LXMessage::DIRECT))
		};

		let phy_stats = (rssi, snr, q);

		self.lxmf_delivery(
			&lxmf_data,
			packet.destination_type,
			Some(phy_stats),
			packet.ratchet_id.clone(),
			method,
			false,
			false,
			None,
		);
	}

	/// Callback when delivery link is established
	pub fn delivery_link_established(&mut self, link: LinkHandle) {
		let link_id_hex = hexrep(&link.link_id(), false);
		let is_initiator = link.initiator;
		log(format!("delivery_link_established: link={} initiator={}", link_id_hex, is_initiator), LOG_NOTICE, false, false);
		link.set_track_phy_stats(true);

		// Set packet callback (via set_packet_callback so any early-arrival
		// packets queued before this point are drained and proved).
		let router_weak = self.self_handle.clone();
		link.set_packet_callback(Some(Arc::new(move |data, packet| {
			if let Some(router_arc) = router_weak.as_ref().and_then(|w| w.upgrade()) {
				if let Ok(mut router) = router_arc.lock() {
					router.delivery_packet(data, packet);
				}
			}
		})));

		// Set resource strategy
		link.set_resource_strategy(reticulum_rust::link::ACCEPT_APP);

		// Set resource callbacks
		// LXMF/LXMRouter.py delivery_link_established(): the advertisement
		// callback's return value decides acceptance (RNS/Link.py:1108).
		let resource_cb: reticulum_rust::link::ResourceAcceptCallback = Arc::new({
			let router_weak = self.self_handle.clone();
			move |advertisement: &ResourceAdvertisement| -> bool {
				match router_weak.as_ref().and_then(|w| w.upgrade()) {
					Some(router_arc) => match router_arc.lock() {
						Ok(router) => router.delivery_resource_advertised(advertisement),
						Err(_) => false,
					},
					None => false,
				}
			}
		});

		let resource_started_cb = Arc::new(move |_resource: Arc<Mutex<Resource>>| {
			log(
				"Transfer began for LXMF delivery resource",
				LOG_DEBUG,
				false,
				false,
			);
		});

		let router_weak3 = self.self_handle.clone();
		let resource_concluded_cb = Arc::new(move |resource: Arc<Mutex<Resource>>| {
			log("LXMF delivery resource concluded", LOG_DEBUG, false, false);
			if let Some(router_arc) = router_weak3.as_ref().and_then(|w| w.upgrade()) {
				if let Ok(mut router) = router_arc.lock() {
					router.delivery_resource_concluded(resource);
				} else {
					log("[LXMF] resource_concluded: FAILED to lock router", LOG_ERROR, false, false);
				}
			} else {
				log("[LXMF] resource_concluded: router Weak ref expired", LOG_ERROR, false, false);
			}
		});

		link.set_resource_callbacks(
			Some(resource_cb),
			Some(resource_started_cb),
			Some(resource_concluded_cb),
		);

		let router_weak4 = self.self_handle.clone();
		link.set_remote_identified_callback(Some(Arc::new(move |link, identity| {
			if let Some(router_arc) = router_weak4.as_ref().and_then(|w| w.upgrade()) {
				if let Ok(mut router) = router_arc.lock() {
					router.delivery_remote_identified(link, identity);
				}
			}
		})));
	}

	/// Check if an advertised resource should be accepted
	/// Hardened advertised-size check (covering both single-segment and split
	/// multi-segment Resources) so a crafted split Resource cannot bypass
	/// per-transfer limits on memory-constrained devices (Pi / Nebra / iOS NSE).
	pub fn resource_advertised_size_within_limit(
		advertisement: &ResourceAdvertisement,
		limit_bytes: f64,
	) -> bool {
		let segments = advertisement.get_segments() as u64;
		if segments == 0 {
			return false;
		}
		if segments > 1 && (advertisement.i == 0 || advertisement.i > segments) {
			return false;
		}
		let data_size = advertisement.get_data_size() as u64;
		let transfer_size = advertisement.get_transfer_size() as u64;
		let seg_bytes = data_size.max(transfer_size);
		if (seg_bytes as f64) > limit_bytes {
			return false;
		}
		if segments > 1 {
			let full_seg = Resource::MAX_EFFICIENT_SIZE as u64;
			let min_total = if advertisement.i == segments {
				(segments - 1).saturating_mul(full_seg).saturating_add(data_size)
			} else {
				(segments - 1)
					.saturating_mul(full_seg.min(seg_bytes.max(1)))
					.saturating_add(1)
			};
			if (min_total as f64) > limit_bytes {
				return false;
			}
		}
		true
	}

	/// LXMF/LXMRouter.py delivery_resource_advertised(resource_advertisement).
	pub fn delivery_resource_advertised(&self, advertisement: &ResourceAdvertisement) -> bool {
		let limit = self.delivery_per_transfer_limit * 1000.0;

		if !Self::resource_advertised_size_within_limit(advertisement, limit) {
			log(
				format!(
					"Rejecting incoming LXMF delivery resource of {} bytes ({} segments, exceeds limit of {} bytes)",
					advertisement.get_data_size(),
					advertisement.get_segments(),
					limit
				),
				LOG_DEBUG,
				false,
				false,
			);
			false
		} else {
			true
		}
	}

	/// Handle delivery resource conclusion
	pub fn delivery_resource_concluded(&mut self, resource: Arc<Mutex<Resource>>) {
		if let Ok(res) = resource.lock() {
			log(format!("LXMF delivery resource concluded status={:?} data_len={} split={} seg={}/{}",
				res.status, res.data.as_ref().map(|d| d.len()).unwrap_or(0),
				res.split, res.segment_index, res.total_segments), LOG_DEBUG, false, false);
			if res.status == ResourceStatus::Complete {
				let data = match &res.data {
					Some(bytes) if !bytes.is_empty() => bytes.clone(),
					_ => {
						// Non-final segment of a split resource — data is on disk,
						// not available yet. Skip until the final segment delivers
						// the combined data.
						return;
					}
				};

				let link_arc = res.link.clone();
			let ratchet_id = Some(link_arc.link_id());

			let phy_stats = link_arc.snapshot().ok().map(|s| (s.rssi.map(|r| r as f64), s.snr, s.q));
				self.lxmf_delivery(
					&data,
					Some(DestinationType::Link),
					phy_stats,
					ratchet_id,
					Some(LXMessage::DIRECT),
					false,
					false,
					None,
				);
			}
		}
	}

	/// Handle remote identity identified on delivery link
	pub fn delivery_remote_identified(&mut self, link: LinkHandle, identity: Identity) {
		let destination_hash = Destination::hash_from_name_and_identity(
			&format!("{}.delivery", APP_NAME),
			Some(&identity),
		);

		// If we have an existing outbound direct link to this peer, tear it down.
		// The peer has established its own link, indicating it prefers this channel.
		// Keeping the old link causes delivery failures: we'd send on a link the
		// peer no longer services, the proof never arrives, and we time out.
		//
		// EXCEPTION: app_links own their outbound_links entry explicitly via
		// app_link_open/close.  Tearing one down here would (a) break the user's
		// app-link control plane and (b) risk firing expire_path on a healthy
		// path if the link had not yet reached ACTIVE.  Leave it alone — the
		// backchannel will still be recorded below for use as an alternate path.
		if !AppLinks::contains(destination_hash.as_slice()) {
			if let Some(old_link) = self.outbound_links.remove(&destination_hash) {
				log(
					format!(
						"Peer {} established backchannel; tearing down old direct link",
						hexrep(&destination_hash, false)
					),
					LOG_NOTICE,
					false,
					false,
				);
				old_link.teardown();
				self.backchannel_identified_links.remove(&destination_hash);
			}
		}

		AppLinks::register_inbound(&destination_hash, link.clone());

		log(
			format!(
				"Backchannel became available for {} on delivery link",
				hexrep(&destination_hash, false)
			),
			LOG_NOTICE,
			false,
			false,
		);
	}

	/// Set authentication requirement for propagation node
	pub fn set_authentication(&mut self, required: bool) {
		self.auth_required = required;
	}

	pub fn enforce_stamps(&mut self) {
		self.enforce_stamps = true;
	}

	pub fn ignore_stamps(&mut self) {
		self.enforce_stamps = false;
	}

	/// Check if authentication is required
	pub fn requires_authentication(&self) -> bool {
		self.auth_required
	}

	/// Allow an identity hash for propagation
	pub fn allow(&mut self, identity_hash: Vec<u8>) {
		if !self.allowed_list.contains(&identity_hash) {
			self.allowed_list.push(identity_hash);
		}
	}

	/// Disallow an identity hash for propagation
	pub fn disallow(&mut self, identity_hash: &[u8]) {
		self.allowed_list.retain(|h| h != identity_hash);
	}

	/// Allow an identity hash for control functions
	pub fn allow_control(&mut self, identity_hash: Vec<u8>) {
		if !self.control_allowed_list.contains(&identity_hash) {
			self.control_allowed_list.push(identity_hash);
		}
	}

	/// Disallow an identity hash for control functions
	pub fn disallow_control(&mut self, identity_hash: &[u8]) {
		self.control_allowed_list.retain(|h| h != identity_hash);
	}

	/// Add a destination hash to the ignored list
	pub fn ignore_destination(&mut self, destination_hash: Vec<u8>) {
		if !self.ignored_list.contains(&destination_hash) {
			self.ignored_list.push(destination_hash);
		}
	}

	/// Remove a destination hash from the ignored list
	pub fn unignore_destination(&mut self, destination_hash: &[u8]) {
		self.ignored_list.retain(|h| h != destination_hash);
	}

	pub fn prioritise(&mut self, destination_hash: Vec<u8>) {
		if !self.prioritised_list.contains(&destination_hash) {
			self.prioritised_list.push(destination_hash);
		}
	}

	pub fn unprioritise(&mut self, destination_hash: &[u8]) {
		self.prioritised_list.retain(|h| h != destination_hash);
	}

	/// Callback when propagation link is established
	pub fn propagation_link_established(&mut self, link: LinkHandle) {
		self.active_propagation_links.push(link.clone());
		if let Some(link) = self.active_propagation_links.last() {
			link.set_packet_callback(Some(Arc::new({
				let router_weak = self.self_handle.clone();
				move |data, packet| {
					if let Some(router_arc) = router_weak.as_ref().and_then(|w| w.upgrade()) {
						if let Ok(mut router) = router_arc.lock() {
							router.propagation_packet(data, packet);
						}
					}
				}
			})));

			link.set_resource_strategy(reticulum_rust::link::ACCEPT_APP);

			// LXMF/LXMRouter.py propagation_link_established(): the
			// advertisement callback's return value decides acceptance.
			let resource_cb: reticulum_rust::link::ResourceAcceptCallback = Arc::new({
				let router_weak = self.self_handle.clone();
				move |advertisement: &ResourceAdvertisement| -> bool {
					match router_weak.as_ref().and_then(|w| w.upgrade()) {
						Some(router_arc) => match router_arc.lock() {
							Ok(router) => router.propagation_resource_advertised(advertisement),
							Err(_) => false,
						},
						None => false,
					}
				}
			});

			let resource_started_cb = Arc::new(|_resource: Arc<Mutex<Resource>>| {
				log("Propagation resource transfer started", LOG_DEBUG, false, false);
			});

			let resource_concluded_cb = Arc::new({
				let router_weak = self.self_handle.clone();
				move |resource: Arc<Mutex<Resource>>| {
					if let Some(router_arc) = router_weak.as_ref().and_then(|w| w.upgrade()) {
						if let Ok(mut router) = router_arc.lock() {
							router.propagation_resource_concluded(resource);
						}
					}
				}
			});

			link.set_resource_callbacks(
				Some(resource_cb),
				Some(resource_started_cb),
				Some(resource_concluded_cb),
			);
		}

		log("Propagation link established", LOG_DEBUG, false, false);
	}

	/// Callback for propagation packets
	pub fn propagation_packet(&mut self, data: &[u8], packet: &Packet) {
		if packet.destination_type != Some(DestinationType::Link) {
			return;
		}

		let unpacked = match read_value(&mut std::io::Cursor::new(data)) {
			Ok(Value::Array(items)) => items,
			_ => return,
		};

		if unpacked.len() < 2 {
			return;
		}

		let messages = match &unpacked[1] {
			Value::Array(values) => values
				.iter()
				.filter_map(|v| match v {
					Value::Binary(bytes) => Some(bytes.clone()),
					_ => None,
				})
				.collect::<Vec<Vec<u8>>>(),
			_ => Vec::new(),
		};

		let min_accepted_cost = (self.propagation_stamp_cost
			- self.propagation_stamp_cost_flexibility)
			.max(0.0);
		let validated = lx_stamper::validate_pn_stamps(&messages, min_accepted_cost);

		for validated_entry in validated.iter() {
			let lxmf_data = &validated_entry.1;
			let stamp_value = validated_entry.2;
			let stamp_data = validated_entry.3.clone();
			self.lxmf_propagation(
				lxmf_data,
				None,
				None,
				false,
				false,
				None,
				Some(stamp_value),
				Some(stamp_data),
			);
			self.client_propagation_messages_received += 1;
		}

		if validated.len() == messages.len() {
			// NOTE: No explicit prove() call here.
			// This handler is invoked only for LINK-type packets (see early return above).
			// For link packets, link.rs automatically calls prove_packet() BEFORE firing
			// this callback, so the proof is already on its way to the sending peer.
			// Calling packet.prove(None) here would silently fail: received packets
			// have destination=None, so prove(None) cannot resolve an identity to sign with.
		} else {
			log(
				"Propagation transfer contained messages with invalid stamps",
				LOG_NOTICE,
				false,
				false,
			);
		}
	}

	/// Decide whether an incoming propagation resource should be accepted
	/// LXMF/LXMRouter.py propagation_resource_advertised(resource): the
	/// advertisement carries the link it arrived on.
	pub fn propagation_resource_advertised(&self, advertisement: &ResourceAdvertisement) -> bool {
		// LXMF 1.3.2 (6e898e6): client propagated uploads set app_flag=true and
		// are allowed even when from_static_only is enabled.
		if self.from_static_only && !advertisement.app_flag_set() {
			let remote_identity = advertisement.get_link().and_then(|link| link.remote_identity().ok().flatten());
			let remote_identity = match remote_identity {
				Some(identity) => identity,
				None => return false,
			};
			let remote_hash = Destination::hash_from_name_and_identity(
				&format!("{}.propagation", APP_NAME),
				Some(&remote_identity),
			);
			if !self.static_peers.contains(&remote_hash) {
				return false;
			}
		}

		let limit = self.propagation_per_sync_limit * 1000.0;
		if !Self::resource_advertised_size_within_limit(advertisement, limit) {
			log(
				format!(
					"Rejecting incoming propagation resource of {} bytes ({} segments, limit {})",
					advertisement.get_data_size(),
					advertisement.get_segments(),
					limit
				),
				LOG_DEBUG,
				false,
				false,
			);
			false
		} else {
			true
		}
	}

	/// Handle propagation transfer signalling packets
	pub fn propagation_transfer_signalling_packet(&mut self, data: &[u8], _packet: &Packet) {
		if let Some(Value::Array(values)) = Self::decode_value(data) {
			if let Some(Value::Integer(code)) = values.first() {
				if code.as_i64().unwrap_or(0) as u8 == LXMPeer::ERROR_INVALID_STAMP {
					self.propagation_transfer_state = Self::PR_FAILED;
				}
			}
		}
	}

	#[allow(dead_code)]
	fn handle_propagation_transfer_signal(&mut self, message_id: &[u8], data: &[u8]) {
		if let Some(Value::Array(values)) = Self::decode_value(data) {
			if let Some(Value::Integer(code)) = values.first() {
				if code.as_i64().unwrap_or(0) as u8 == LXMPeer::ERROR_INVALID_STAMP {
					log("Message rejected by propagation node", LOG_ERROR, false, false);
					self.cancel_outbound(message_id, LXMessage::REJECTED);
				}
			}
		}
	}

	pub fn request_messages_path_job(&self) {
		let router_weak = self.self_handle.clone();
		thread::spawn(move || {
			loop {
				let (destination_hash, identity, timeout) = if let Some(router_arc) = router_weak.as_ref().and_then(|w| w.upgrade()) {
					if let Ok(router) = router_arc.lock() {
						(
							router.wants_download_on_path_available_from.clone(),
							router.wants_download_on_path_available_to.clone(),
							router.wants_download_on_path_available_timeout,
						)
					} else {
						return;
					}
				} else {
					return;
				};

				let destination_hash = match destination_hash {
					Some(hash) => hash,
					None => return,
				};

				if now() > timeout {
					if let Some(router_arc) = router_weak.as_ref().and_then(|w| w.upgrade()) {
						if let Ok(mut router) = router_arc.lock() {
							log("[PSYNC] path job: path request TIMED OUT", LOG_WARNING, false, false);
							router.acknowledge_sync_completion(Some(Self::PR_NO_PATH));
						}
					}
					return;
				}

				if Transport::has_path(&destination_hash) {
					log("[PSYNC] path job: path now available, retrying sync", LOG_NOTICE, false, false);
					if let (Some(router_arc), Some(identity)) = (router_weak.as_ref().and_then(|w| w.upgrade()), identity) {
						if let Ok(mut router) = router_arc.lock() {
								let max_messages = router.propagation_transfer_max_messages;
								router.request_messages_from_propagation_node(identity, max_messages);
						}
					}
					return;
				}

				thread::sleep(Duration::from_millis(100));
			}
		});
	}

	pub fn request_messages_from_propagation_node(&mut self, identity: Identity, max_messages: Option<usize>) {
		let max_messages = max_messages.unwrap_or(Self::PR_ALL_MESSAGES);
		self.propagation_transfer_progress = 0.0;
		self.propagation_transfer_max_messages = Some(max_messages);

		let outbound_node = match self.outbound_propagation_node.clone() {
			Some(node) => node,
			None => {
				log("[PSYNC] Cannot request sync, no outbound propagation node configured", LOG_WARNING, false, false);
				return;
			}
		};
		let active_link = self.active_propagation_link_from_app_links();
		let app_link_status = self.propagation_app_link_status();

		log(format!("[PSYNC] request_messages_from_propagation_node: node={} has_link={} app_link_status={} has_path={} state=0x{:02x}",
			reticulum_rust::hexrep(&outbound_node, false),
			active_link.is_some(),
			app_link_status,
			Transport::has_path(&outbound_node),
			self.propagation_transfer_state,
		), LOG_NOTICE, false, false);

		// If a sync is already in flight on the existing link, don't issue
		// another `message_list` request — wait for the in-flight one to
		// complete (or its callbacks to time out) before re-entering.
		if matches!(
			self.propagation_transfer_state,
			Self::PR_REQUEST_SENT | Self::PR_RECEIVING
		) {
			log(format!("[PSYNC] sync already in flight (state=0x{:02x}), skipping",
				self.propagation_transfer_state), LOG_NOTICE, false, false);
			return;
		}

		if self.carrier().is_some() {
			// The app's link to the node, which it identified when it set it
			// up, carries the get (`set_propagation_carrier`).
			self.send_sync_request(SyncStep::List, Value::Array(vec![Value::Nil, Value::Nil]));
			log("[PSYNC] message_list request sent on the propagation carrier", LOG_NOTICE, false, false);
			self.propagation_transfer_state = Self::PR_REQUEST_SENT;
			return;
		}

		if let Some(link_arc) = active_link {
			self.propagation_transfer_state = Self::PR_LINK_ESTABLISHED;

			let current_link_id = link_arc.link_id();
			let already_identified = self
				.outbound_propagation_link_identified_id
				.as_ref()
				.map(|id| id == &current_link_id)
				.unwrap_or(false);
			if !already_identified {
				log(format!("[PSYNC] identify: link_id={}",
					reticulum_rust::hexrep(&current_link_id, false)), LOG_NOTICE, false, false);
				match link_arc.identify(&identity) {
					Ok(_) => {
						log("[PSYNC] identify sent OK", LOG_NOTICE, false, false);
						self.outbound_propagation_link_identified_id = Some(current_link_id);
					}
					Err(e) => log(format!("[PSYNC] identify FAILED: {}", e), LOG_ERROR, false, false),
				}
			}

			self.install_propagation_link_packet_callback(&link_arc);

			self.send_sync_request(SyncStep::List, Value::Array(vec![Value::Nil, Value::Nil]));
			log("[PSYNC] message_list request sent", LOG_NOTICE, false, false);
			self.propagation_transfer_state = Self::PR_REQUEST_SENT;
			return;
		}

		self.open_persistent_propagation_link();
		self.propagation_transfer_state = match self.propagation_app_link_status() {
			rns_app_links::APP_LINK_PATH_REQUESTED => Self::PR_PATH_REQUESTED,
			rns_app_links::APP_LINK_ESTABLISHING | rns_app_links::APP_LINK_ACTIVE => Self::PR_LINK_ESTABLISHING,
			_ => Self::PR_LINK_ESTABLISHING,
		};
		log(format!("[PSYNC] waiting for persistent propagation app-link status={}", self.propagation_app_link_status()), LOG_NOTICE, false, false);
	}

	/// Send one request of the message get to the outbound propagation node:
	/// on its link's `/get`, or by the carrier (`set_propagation_carrier`).
	/// The answer goes to the step's handler, and a failed request to
	/// `sync_request_failed`.
	fn send_sync_request(&mut self, step: SyncStep, payload: Value) {
		let data = Self::encode_value(payload);
		let router_weak = self.self_handle.clone();
		if let Some(carrier) = self.carrier() {
			(carrier.get)(data, Box::new(move |response| {
				if let Some(router_arc) = router_weak.as_ref().and_then(|w| w.upgrade()) {
					if let Ok(mut router) = router_arc.lock() {
						match (step, response) {
							(_, None) => router.sync_request_failed(),
							(SyncStep::List, Some(response)) => router.message_list_answered(&response),
							(SyncStep::Get, Some(response)) => router.message_get_answered(&response),
							(SyncStep::Ack, Some(_)) => {}
						}
					}
				}
			}));
			return;
		}

		let Some(link) = self.active_propagation_link_from_app_links() else { return };
		type ReceiptCallback = Option<Arc<dyn Fn(reticulum_rust::link::RequestReceipt) + Send + Sync>>;
		let on_router = |handler: fn(&mut LXMRouter, reticulum_rust::link::RequestReceipt)| -> ReceiptCallback {
			let router_weak = router_weak.clone();
			Some(Arc::new(move |receipt: reticulum_rust::link::RequestReceipt| {
				if let Some(router_arc) = router_weak.as_ref().and_then(|w| w.upgrade()) {
					if let Ok(mut router) = router_arc.lock() {
						handler(&mut router, receipt);
					}
				}
			}))
		};
		let (response_cb, progress_cb) = match step {
			SyncStep::List => (on_router(LXMRouter::message_list_response), None),
			SyncStep::Get => (on_router(LXMRouter::message_get_response), on_router(LXMRouter::message_get_progress)),
			SyncStep::Ack => (None, None),
		};
		let _ = link.request(
			LXMPeer::MESSAGE_GET_PATH.to_string(),
			data,
			response_cb,
			on_router(LXMRouter::message_get_failed),
			progress_cb,
		);
	}

	pub fn message_list_response(&mut self, receipt: reticulum_rust::link::RequestReceipt) {
		if let Some(response) = receipt.response {
			self.message_list_answered(&response);
		}
	}

	/// The node's answer to the message list request (`message_list_response`).
	fn message_list_answered(&mut self, response: &[u8]) {
		{
			log(format!("[MLS] message_list_response: response {} bytes, decoded={:?}",
				response.len(),
				match Self::decode_value(response) {
					Some(Value::Array(ref v)) => format!("Array({} items)", v.len()),
					Some(Value::Integer(ref i)) => format!("Integer({})", i),
					Some(ref v) => format!("Other({:?})", v),
					None => "None (decode failed)".to_string(),
				}
			), LOG_NOTICE, false, false);
			if let Some(Value::Integer(code)) = Self::decode_value(response) {
				let code = code.as_i64().unwrap_or(0) as u8;
				if code == LXMPeer::ERROR_NO_IDENTITY {
					self.propagation_transfer_state = Self::PR_NO_IDENTITY_RCVD;
					return;
				}
				if code == LXMPeer::ERROR_NO_ACCESS {
					self.propagation_transfer_state = Self::PR_NO_ACCESS;
					return;
				}
			}

			if let Some(Value::Array(list)) = Self::decode_value(response) {
				let mut wants = Vec::new();
				let mut haves = Vec::new();
				for value in list {
					if let Value::Binary(transient_id) = value {
						if self.has_message(&transient_id) {
							if !self.retain_synced_on_node {
								haves.push(Value::Binary(transient_id));
							}
						} else if self.propagation_transfer_max_messages == Some(Self::PR_ALL_MESSAGES)
							|| wants.len() < self.propagation_transfer_max_messages.unwrap_or(0)
						{
							wants.push(Value::Binary(transient_id));
						}
					}
				}

				if wants.is_empty() {
					log(format!("[MLS] wants=0 haves={}, nothing to request → PR_COMPLETE", haves.len()), LOG_NOTICE, false, false);
					self.propagation_transfer_state = Self::PR_COMPLETE;
					self.propagation_transfer_progress = 1.0;
					self.propagation_transfer_last_result = Some(0);
					if let Some(cb) = &self.sync_complete_callback {
						let cb = cb.clone();
						std::thread::spawn(move || cb(0));
					}
					return;
				}

				log(format!("[MLS] wants={} haves={}, sending second request", wants.len(), haves.len()), LOG_NOTICE, false, false);

				let payload = Value::Array(vec![
					Value::Array(wants),
					Value::Array(haves),
					Value::F64(self.delivery_per_transfer_limit),
				]);
				self.send_sync_request(SyncStep::Get, payload);
			} else {
				log("Invalid message list data received from propagation node", LOG_DEBUG, false, false);
				self.propagation_transfer_state = Self::PR_TRANSFER_FAILED;
			}
		}
	}

	pub fn message_get_response(&mut self, receipt: reticulum_rust::link::RequestReceipt) {
		if let Some(response) = receipt.response {
			self.message_get_answered(&response);
		}
	}

	/// The node's answer to the message get request (`message_get_response`).
	fn message_get_answered(&mut self, response: &[u8]) {
		{
			if let Some(Value::Integer(code)) = Self::decode_value(response) {
				let code = code.as_i64().unwrap_or(0) as u8;
				if code == LXMPeer::ERROR_NO_IDENTITY {
					self.propagation_transfer_state = Self::PR_NO_IDENTITY_RCVD;
					return;
				}
				if code == LXMPeer::ERROR_NO_ACCESS {
					self.propagation_transfer_state = Self::PR_NO_ACCESS;
					return;
				}
			}

			let mut duplicates = 0usize;
			log(format!("[MGR] message_get_response: response {} bytes, decoded={:?}",
				response.len(),
				match Self::decode_value(response) {
					Some(Value::Array(ref v)) => format!("Array({} items)", v.len()),
					Some(Value::Integer(ref i)) => format!("Integer({})", i),
					Some(ref v) => format!("Other({:?})", v),
					None => "None (decode failed)".to_string(),
				}
			), LOG_NOTICE, false, false);
			if let Some(Value::Array(messages)) = Self::decode_value(response) {
				log(format!("[MGR] message_get_response: {} messages in response", messages.len()), LOG_NOTICE, false, false);
				let mut haves = Vec::new();
				for value in messages.iter() {
					if let Value::Binary(lxmf_data) = value {
						log(format!("[MGR] message_get_response: calling lxmf_propagation for {} bytes", lxmf_data.len()), LOG_NOTICE, false, false);
						let result = self.lxmf_propagation(
							lxmf_data,
							None,
							Some(Self::DUPLICATE_SIGNAL),
							false,
							false,
							None,
							None,
							None,
						);
						log(format!("[MGR] lxmf_propagation returned {}", result), LOG_NOTICE, false, false);
						if !result {
							duplicates += 1;
						}
						// Match Python: acknowledge every fetched propagation blob so
						// stale undecryptable entries are deleted from the node after
						// one fetch instead of being replayed forever.
						haves.push(Value::Binary(reticulum_rust::identity::full_hash(lxmf_data)));
					}
				}

				self.send_sync_request(SyncStep::Ack, Value::Array(vec![Value::Nil, Value::Array(haves)]));
				self.propagation_transfer_state = Self::PR_COMPLETE;
				self.propagation_transfer_progress = 1.0;
				self.propagation_transfer_last_duplicates = Some(duplicates);
				self.propagation_transfer_last_result = Some(messages.len());
				if let Some(cb) = &self.sync_complete_callback {
					let cb = cb.clone();
					let count = messages.len() as u32;
					std::thread::spawn(move || cb(count));
				}
			}
		}
	}

	pub fn message_get_progress(&mut self, receipt: reticulum_rust::link::RequestReceipt) {
		self.propagation_transfer_state = Self::PR_RECEIVING;
		self.propagation_transfer_progress = receipt.get_progress();
	}

	pub fn message_get_failed(&mut self, _receipt: reticulum_rust::link::RequestReceipt) {
		self.sync_request_failed();
	}

	fn sync_request_failed(&mut self) {
		log("[PSYNC] message list/get request FAILED", LOG_WARNING, false, false);
		self.propagation_transfer_state = Self::PR_TRANSFER_FAILED;
	}

	pub fn acknowledge_sync_completion(&mut self, failure_state: Option<u8>) {
		self.propagation_transfer_last_result = None;
		self.propagation_transfer_progress = 0.0;
		self.wants_download_on_path_available_from = None;
		self.wants_download_on_path_available_to = None;
		self.propagation_transfer_state = failure_state.unwrap_or(Self::PR_IDLE);
	}

	fn encode_value(value: Value) -> Vec<u8> {
		let mut buf = Vec::new();
		let _ = write_value(&mut buf, &value);
		buf
	}

	/// Iterative (non-recursive) MsgPack container nesting check so untrusted
	/// wire control/signalling/sync frames cannot trigger stack overflow on
	/// small-stack targets (iOS NSE / Raspberry Pi / Nebra Gen 1).
	/// Note: `LXMessage` payloads continue using `msgpack_keys::NESTING_MAX_DEPTH`
	/// (493) for exact RFed §17.14 & Python umsgpack parity.
	pub fn wire_msgpack_within_depth(data: &[u8], max_depth: usize) -> bool {
		let mut i = 0usize;
		let mut stack: Vec<usize> = Vec::with_capacity(16);
		while i < data.len() {
			let b = data[i];
			i += 1;
			let mut push_container: Option<usize> = None;
			match b {
				// positive fixint, nil, false, true, negative fixint
				0x00..=0x7f | 0xc0 | 0xc2 | 0xc3 | 0xe0..=0xff => {}
				// fixmap
				0x80..=0x8f => push_container = Some(((b & 0x0f) as usize) * 2),
				// fixarray
				0x90..=0x9f => push_container = Some((b & 0x0f) as usize),
				// fixstr
				0xa0..=0xbf => {
					let len = (b & 0x1f) as usize;
					i = i.saturating_add(len);
				}
				// bin8 / str8
				0xc4 | 0xd9 => {
					if i >= data.len() { return false; }
					let len = data[i] as usize;
					i = i.saturating_add(1).saturating_add(len);
				}
				// bin16 / str16
				0xc5 | 0xda => {
					if i + 2 > data.len() { return false; }
					let len = u16::from_be_bytes([data[i], data[i + 1]]) as usize;
					i = i.saturating_add(2).saturating_add(len);
				}
				// bin32 / str32
				0xc6 | 0xdb => {
					if i + 4 > data.len() { return false; }
					let len = u32::from_be_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]) as usize;
					i = i.saturating_add(4).saturating_add(len);
				}
				// ext8
				0xc7 => {
					if i >= data.len() { return false; }
					let len = data[i] as usize;
					i = i.saturating_add(2).saturating_add(len);
				}
				// ext16
				0xc8 => {
					if i + 2 > data.len() { return false; }
					let len = u16::from_be_bytes([data[i], data[i + 1]]) as usize;
					i = i.saturating_add(3).saturating_add(len);
				}
				// ext32
				0xc9 => {
					if i + 4 > data.len() { return false; }
					let len = u32::from_be_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]) as usize;
					i = i.saturating_add(5).saturating_add(len);
				}
				// float32 / uint32 / int32
				0xca | 0xce | 0xd2 => i = i.saturating_add(4),
				// float64 / uint64 / int64
				0xcb | 0xcf | 0xd3 => i = i.saturating_add(8),
				// uint8 / int8
				0xcc | 0xd0 => i = i.saturating_add(1),
				// uint16 / int16
				0xcd | 0xd1 => i = i.saturating_add(2),
				// fixext 1/2/4/8/16 (1 type byte + N data bytes)
				0xd4 => i = i.saturating_add(2),
				0xd5 => i = i.saturating_add(3),
				0xd6 => i = i.saturating_add(5),
				0xd7 => i = i.saturating_add(9),
				0xd8 => i = i.saturating_add(17),
				// array16
				0xdc => {
					if i + 2 > data.len() { return false; }
					let len = u16::from_be_bytes([data[i], data[i + 1]]) as usize;
					i += 2;
					push_container = Some(len);
				}
				// array32
				0xdd => {
					if i + 4 > data.len() { return false; }
					let len = u32::from_be_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]) as usize;
					i += 4;
					push_container = Some(len);
				}
				// map16
				0xde => {
					if i + 2 > data.len() { return false; }
					let len = u16::from_be_bytes([data[i], data[i + 1]]) as usize;
					i += 2;
					push_container = Some(len.saturating_mul(2));
				}
				// map32
				0xdf => {
					if i + 4 > data.len() { return false; }
					let len = u32::from_be_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]) as usize;
					i += 4;
					push_container = Some(len.saturating_mul(2));
				}
				// 0xc1 unused marker
				0xc1 => return false,
			}
			if i > data.len() {
				return false;
			}
			if let Some(count) = push_container {
				if stack.len() + 1 > max_depth {
					return false;
				}
				if count > 0 {
					stack.push(count);
					continue;
				}
			}
			while let Some(rem) = stack.last_mut() {
				*rem -= 1;
				if *rem == 0 {
					stack.pop();
				} else {
					break;
				}
			}
			if stack.is_empty() {
				break;
			}
		}
		stack.is_empty()
	}

	fn decode_value(data: &[u8]) -> Option<Value> {
		if !Self::wire_msgpack_within_depth(data, 64) {
			return None;
		}
		read_value(&mut std::io::Cursor::new(data)).ok()
	}

	pub fn compile_stats(&self) -> Option<Value> {
		if !self.propagation_node {
			return None;
		}

		let mut peer_stats = Vec::new();
		for (peer_id, peer_arc) in self.peers.iter() {
			if let Ok(mut peer) = peer_arc.lock() {
				let mut peer_map = Vec::new();
				peer_map.push((Value::String("type".into()), Value::String(if self.static_peers.contains(peer_id) { "static".into() } else { "discovered".into() })));
				peer_map.push((Value::String("state".into()), Value::Integer((peer.state as i64).into())));
				peer_map.push((Value::String("alive".into()), Value::Boolean(peer.alive)));
				peer_map.push((Value::String("name".into()), peer.name().map(|n| Value::String(n.into())).unwrap_or(Value::Nil)));
				peer_map.push((Value::String("last_heard".into()), Value::Integer((peer.last_heard as i64).into())));
				peer_map.push((Value::String("next_sync_attempt".into()), Value::F64(peer.next_sync_attempt)));
				peer_map.push((Value::String("last_sync_attempt".into()), Value::F64(peer.last_sync_attempt)));
				peer_map.push((Value::String("sync_backoff".into()), Value::F64(peer.sync_backoff)));
				peer_map.push((Value::String("peering_timebase".into()), Value::F64(peer.peering_timebase)));
				peer_map.push((Value::String("ler".into()), Value::Integer((peer.link_establishment_rate as i64).into())));
				peer_map.push((Value::String("str".into()), Value::Integer((peer.sync_transfer_rate as i64).into())));
				peer_map.push((Value::String("transfer_limit".into()), peer.propagation_transfer_limit.map(Value::F64).unwrap_or(Value::Nil)));
				peer_map.push((Value::String("sync_limit".into()), peer.propagation_sync_limit.map(Value::F64).unwrap_or(Value::Nil)));
				peer_map.push((Value::String("target_stamp_cost".into()), peer.propagation_stamp_cost.map(Value::F64).unwrap_or(Value::Nil)));
				peer_map.push((Value::String("stamp_cost_flexibility".into()), peer.propagation_stamp_cost_flexibility.map(Value::F64).unwrap_or(Value::Nil)));
				peer_map.push((Value::String("peering_cost".into()), peer.peering_cost.map(Value::F64).unwrap_or(Value::Nil)));
				peer_map.push((Value::String("peering_key".into()), peer.peering_key_value().map(Value::F64).unwrap_or(Value::Nil)));
				peer_map.push((Value::String("impl".into()), peer.peer_impl_name().map(Value::from).unwrap_or(Value::Nil)));
				peer_map.push((Value::String("version".into()), peer.peer_version().map(Value::from).unwrap_or(Value::Nil)));
				peer_map.push((Value::String("network_distance".into()), Value::Integer((Transport::hops_to(peer_id) as i64).into())));
				peer_map.push((Value::String("rx_bytes".into()), Value::Integer((peer.rx_bytes as i64).into())));
				peer_map.push((Value::String("tx_bytes".into()), Value::Integer((peer.tx_bytes as i64).into())));
				peer_map.push((Value::String("acceptance_rate".into()), Value::F64(peer.acceptance_rate())));
				let messages_map = vec![
					(Value::String("offered".into()), Value::Integer((peer.offered as i64).into())),
					(Value::String("outgoing".into()), Value::Integer((peer.outgoing as i64).into())),
					(Value::String("incoming".into()), Value::Integer((peer.incoming as i64).into())),
					(Value::String("unhandled".into()), Value::Integer((peer.unhandled_message_count(self) as i64).into())),
				];
				peer_map.push((Value::String("messages".into()), Value::Map(messages_map)));
				peer_stats.push((Value::Binary(peer_id.clone()), Value::Map(peer_map)));
			}
		}

		let uptime = self.propagation_node_start_time.map(|t| now() - t).unwrap_or(0.0);
		let message_bytes: u64 = self.propagation_entries.values().map(|e| e.size as u64).sum();
		let store_map = vec![
			(Value::String("count".into()), Value::Integer((self.propagation_entries.len() as i64).into())),
			(Value::String("bytes".into()), Value::Integer((message_bytes as i64).into())),
			(Value::String("limit".into()), self.message_storage_limit.map(|v| Value::Integer((v as i64).into())).unwrap_or(Value::Nil)),
		];
		let client_map = vec![
			(Value::String("client_propagation_messages_received".into()), Value::Integer((self.client_propagation_messages_received as i64).into())),
			(Value::String("client_propagation_messages_served".into()), Value::Integer((self.client_propagation_messages_served as i64).into())),
		];
		let mut node_map = vec![
			(Value::String("identity_hash".into()), Value::Binary(self.identity.hash.clone().expect("Router identity hash missing"))),
			(Value::String("destination_hash".into()), Value::Binary(self.propagation_destination.hash.clone())),
			(Value::String("uptime".into()), Value::F64(uptime)),
			(Value::String("delivery_limit".into()), Value::F64(self.delivery_per_transfer_limit)),
			(Value::String("propagation_limit".into()), Value::F64(self.propagation_per_transfer_limit)),
			(Value::String("sync_limit".into()), Value::F64(self.propagation_per_sync_limit)),
			(Value::String("target_stamp_cost".into()), Value::F64(self.propagation_stamp_cost)),
			(Value::String("stamp_cost_flexibility".into()), Value::F64(self.propagation_stamp_cost_flexibility)),
			(Value::String("peering_cost".into()), Value::F64(self.peering_cost)),
			(Value::String("max_peering_cost".into()), Value::F64(self.max_peering_cost)),
			(Value::String("autopeer_maxdepth".into()), Value::Integer((self.autopeer_maxdepth as i64).into())),
			(Value::String("from_static_only".into()), Value::Boolean(self.from_static_only)),
			(Value::String("messagestore".into()), Value::Map(store_map)),
		];
		node_map.push((Value::String("clients".into()), Value::Map(client_map)));
		node_map.push((Value::String("unpeered_propagation_incoming".into()), Value::Integer((self.unpeered_propagation_incoming as i64).into())));
		node_map.push((Value::String("unpeered_propagation_rx_bytes".into()), Value::Integer((self.unpeered_propagation_rx_bytes as i64).into())));
		node_map.push((Value::String("static_peers".into()), Value::Integer((self.static_peers.len() as i64).into())));
		node_map.push((Value::String("discovered_peers".into()), Value::Integer(((self.peers.len() - self.static_peers.len()) as i64).into())));
		node_map.push((Value::String("total_peers".into()), Value::Integer((self.peers.len() as i64).into())));
		node_map.push((Value::String("max_peers".into()), Value::Integer((self.max_peers as i64).into())));
		node_map.push((Value::String("peers".into()), Value::Map(peer_stats)));

		Some(Value::Map(node_map))
	}

	fn lxmf_propagation(
		&mut self,
		lxmf_data: &[u8],
		signal_local_delivery: Option<&str>,
		signal_duplicate: Option<&str>,
		allow_duplicate: bool,
		is_paper_message: bool,
		from_peer: Option<Vec<u8>>,
		stamp_value: Option<f64>,
		stamp_data: Option<Vec<u8>>,
	) -> bool {
		log(format!("[PROP] lxmf_propagation: data_len={} delivery_destinations_count={}", lxmf_data.len(), self.delivery_destinations.len()), LOG_NOTICE, false, false);
		if lxmf_data.len() < LXMessage::LXMF_OVERHEAD {
			log(format!("[PROP] too short (< LXMF_OVERHEAD {}), returning false", LXMessage::LXMF_OVERHEAD), LOG_NOTICE, false, false);
			return false;
		}

		let transient_id = reticulum_rust::identity::full_hash(lxmf_data);
		if !allow_duplicate
			&& (self.propagation_entries.contains_key(&transient_id)
				|| self.locally_processed_transient_ids.contains_key(&transient_id))
		{
			log("[PROP] duplicate transient_id, skipping", LOG_NOTICE, false, false);
			let _ = signal_duplicate;
			return false;
		}

		let received = now();
		let destination_hash = lxmf_data[..LXMessage::DESTINATION_LENGTH].to_vec();
		log(format!("[PROP] dest_hash={} delivery_destinations keys: {}",
			hexrep(&destination_hash, false),
			self.delivery_destinations.keys().map(|k| hexrep(k, false)).collect::<Vec<_>>().join(", ")
		), LOG_NOTICE, false, false);
		self.locally_processed_transient_ids.insert(transient_id.clone(), received);
		if let Ok(guard) = self.state_store.lock() {
			if let Some(store) = guard.as_ref() {
				store.mark_locally_processed(&transient_id, received);
			}
		}

		let (decrypted, ratchet_id, destination_type, had_local_destination) = if let Some(delivery_destination) = self.delivery_destinations.get_mut(&destination_hash) {
			let encrypted = &lxmf_data[LXMessage::DESTINATION_LENGTH..];
			log(format!("[PROP] LXMF raw hex ({} bytes): {}", lxmf_data.len(), hexrep(lxmf_data, false)), LOG_NOTICE, false, false);
			log(format!("[PROP] encrypted ({} bytes): ephemeral={} token_data_len={}",
				encrypted.len(),
				if encrypted.len() >= 32 { hexrep(&encrypted[..32], false) } else { "TOO_SHORT".to_string() },
				if encrypted.len() > 32 { encrypted.len() - 32 } else { 0 },
			), LOG_NOTICE, false, false);
			let result = delivery_destination.decrypt(encrypted);
			log(format!("[PROP] decrypt result: {}", match &result {
				Ok(_) => "Ok".to_string(),
				Err(e) => format!("Err({})", e),
			}), LOG_NOTICE, false, false);
			(
				result.ok(),
				delivery_destination.latest_ratchet_id.clone(),
				Some(delivery_destination.dest_type),
				true,
			)
		} else {
			log("[PROP] destination_hash NOT FOUND in delivery_destinations — message cannot be decrypted", LOG_NOTICE, false, false);
			(None, None, None, false)
		};

		if let Some(decrypted) = decrypted {
			log(format!("[PROP] decrypted {} bytes, calling lxmf_delivery", decrypted.len()), LOG_NOTICE, false, false);
			let mut delivery_data = destination_hash.clone();
			delivery_data.extend_from_slice(&decrypted);
			self.lxmf_delivery(
				&delivery_data,
				destination_type,
				None,
				ratchet_id,
				Some(LXMessage::PROPAGATED),
				is_paper_message,
				allow_duplicate,
				Some(transient_id.clone()),
			);
			let ts = now();
			self.locally_delivered_transient_ids.insert(transient_id.clone(), ts);
			if let Ok(guard) = self.state_store.lock() {
				if let Some(store) = guard.as_ref() {
					store.mark_locally_delivered(&transient_id, ts);
				}
			}
			let _ = signal_local_delivery;
			return true;
		}

		// A failed decrypt for a local destination is final here, as in
		// LXMF/LXMRouter.py. Until 2026-09-22 it sent a "repair announce"
		// (latched per destination) - a self-initiated announce the
		// reference does not have (Reticulum-rust PARITY-AUDIT-1.5.2.md B22).
		let _ = had_local_destination;

		if self.propagation_node {
			if let Some(messagepath) = &self.messagepath {
				let mut stamped_data = lxmf_data.to_vec();
				if let Some(stamp) = stamp_data.clone() {
					stamped_data.extend_from_slice(&stamp);
				}
				let stamp_suffix = stamp_value.map(|v| format!("_{}", v)).unwrap_or_default();
				let filepath = format!(
					"{}/{}_{}{}",
					messagepath,
					hexrep(&transient_id, false),
					received,
					stamp_suffix
				);
				let tmp_path = format!("{}.tmp.{}", filepath, std::process::id());
				let write_ok = fs::write(&tmp_path, &stamped_data)
					.and_then(|_| fs::rename(&tmp_path, &filepath))
					.is_ok();
				if !write_ok {
					let _ = fs::remove_file(&tmp_path);
				} else {
					self.propagation_entries.insert(
						transient_id.clone(),
						PropagationEntry {
							destination_hash,
							filepath,
							received,
							size: stamped_data.len(),
							handled_peers: Vec::new(),
							unhandled_peers: Vec::new(),
							stamp_value: stamp_value.unwrap_or(0.0),
						},
					);
					self.enqueue_peer_distribution(transient_id, from_peer);
				}
			}
			return true;
		}

		self.locally_processed_transient_ids.remove(&transient_id);
		if let Ok(guard) = self.state_store.lock() {
			if let Some(store) = guard.as_ref() {
				store.remove_locally_processed(&transient_id);
			}
		}
		log("[PROP] client could not decrypt propagated message; leaving it on node for retry", LOG_NOTICE, false, false);
		false
	}

	/// Ingest raw propagated `lxmf_data` delivered by an external live stream.
	///
	/// This reuses the normal propagation-delivery path so delivery callbacks,
	/// duplicate suppression, and ratchet handling stay identical to `/get`
	/// responses from `lxmf.propagation`.
	///
	/// The node keeps a pushed message until this device's next sync lists
	/// it as had, and that sync downloads whatever this device does not know
	/// it has (`has_message`): so a transient id a push adds is saved at once,
	/// as a sync saves its own. Until 2026-10-18 only a sync saved them, and
	/// an app killed between a push and its next sync downloaded every pushed
	/// message again (L80).
	pub fn ingest_propagated_lxmf(&mut self, lxmf_data: &[u8]) -> bool {
		let transient_id = reticulum_rust::identity::full_hash(lxmf_data);
		let had = self.locally_delivered_transient_ids.contains_key(&transient_id);
		let delivered = self.lxmf_propagation(
			lxmf_data,
			None,
			None,
			false,
			false,
			None,
			None,
			None,
		);
		let _ = had;
		delivered
	}

	fn enqueue_peer_distribution(&mut self, transient_id: Vec<u8>, from_peer: Option<Vec<u8>>) {
		self.peer_distribution_queue.push_back((transient_id, from_peer));
	}

	pub fn ingest_lxm_uri(
		&mut self,
		uri: &str,
		signal_local_delivery: Option<bool>,
		signal_duplicate: Option<bool>,
		allow_duplicate: bool,
	) -> bool {
		if !uri.to_lowercase().starts_with(&format!("{}://", LXMessage::URI_SCHEMA)) {
			log("Cannot ingest LXM, invalid URI provided", LOG_ERROR, false, false);
			return false;
		}

		let payload = uri
			.replace(&format!("{}://", LXMessage::URI_SCHEMA), "")
			.replace('/', "");
		let padded = format!("{}==", payload);
		let decoded = match URL_SAFE_NO_PAD.decode(padded.as_bytes()) {
			Ok(bytes) => bytes,
			Err(_) => {
				log("No valid LXM could be ingested from the provided URI", LOG_DEBUG, false, false);
				return false;
			}
		};

		let transient_id = reticulum_rust::identity::full_hash(&decoded);
		let _ = signal_local_delivery;
		let _ = signal_duplicate;
		let result = self.lxmf_propagation(
			&decoded,
			None,
			None,
			allow_duplicate,
			true,
			None,
			None,
			None,
		);
		if result {
			log(
				format!("LXM with transient ID {} was ingested", prettyhexrep(&transient_id)),
				LOG_DEBUG,
				false,
				false,
			);
			true
		} else {
			log("No valid LXM could be ingested from the provided URI", LOG_DEBUG, false, false);
			false
		}
	}

	fn flush_peer_distribution_queue(&mut self) {
		while let Some((transient_id, from_peer)) = self.peer_distribution_queue.pop_front() {
			for (peer_id, peer_arc) in self.peers.iter() {
				if Some(peer_id.clone()) == from_peer {
					continue;
				}
				if let Ok(mut peer) = peer_arc.lock() {
					peer.queue_unhandled_message(transient_id.clone());
				}
			}
		}
	}

	fn propagation_resource_concluded(&mut self, resource: Arc<Mutex<Resource>>) {
		let (data, link_arc) = match resource.lock() {
			Ok(res) => {
				if res.status != ResourceStatus::Complete {
					return;
				}
				let data = match &res.data {
					Some(bytes) => bytes.clone(),
					None => return,
				};
				(data, res.link.clone())
			}
			Err(_) => return,
		};

		let unpacked = match read_value(&mut std::io::Cursor::new(&data)) {
			Ok(Value::Array(items)) => items,
			_ => return,
		};

		if unpacked.len() < 2 {
			return;
		}

		let messages = match &unpacked[1] {
			Value::Array(values) => values
				.iter()
				.filter_map(|v| match v {
					Value::Binary(bytes) => Some(bytes.clone()),
					_ => None,
				})
				.collect::<Vec<Vec<u8>>>(),
			_ => Vec::new(),
		};

		let remote_identity = link_arc.remote_identity().ok().flatten();
		let remote_hash = remote_identity.as_ref().map(|identity| {
			Destination::hash_from_name_and_identity(&format!("{}.propagation", APP_NAME), Some(identity))
		});

		if let (Some(remote_hash), Some(_remote_identity)) = (remote_hash.clone(), remote_identity.as_ref()) {
			if !self.peers.contains_key(&remote_hash) {
				if let Some(app_data) = Identity::recall_app_data(&remote_hash) {
					if pn_announce_data_is_valid(&app_data) {
						if let Some(Value::Array(config)) = Self::decode_value(&app_data) {
							if config.len() >= 7 {
								let propagation_enabled = config[2].as_bool().unwrap_or(false);
								let hops = Transport::hops_to(&remote_hash);
								if propagation_enabled && self.autopeer && hops <= self.autopeer_maxdepth {
									let timebase = config[1].as_i64().unwrap_or(0) as f64;
									let transfer_limit = config[3].as_f64().unwrap_or(0.0);
									let sync_limit = config[4].as_f64().unwrap_or(0.0);
									let costs_arr = match config.get(7) {
										Some(Value::Array(frac)) if frac.len() >= 3 => Some(frac),
										_ => match &config[5] {
											Value::Array(costs) if costs.len() >= 3 => Some(costs),
											_ => None,
										},
									};
									let (stamp_cost, stamp_flex, peering_cost) = match costs_arr {
										Some(costs) => (
											crate::lxmf::float_from_value(&costs[0]).unwrap_or(0.0).max(0.0),
											crate::lxmf::float_from_value(&costs[1]).unwrap_or(0.0).max(0.0),
											crate::lxmf::float_from_value(&costs[2]).unwrap_or(0.0).max(0.0),
										),
										None => (0.0, 0.0, 0.0),
									};
									let mut metadata = Vec::new();
									let _ = write_value(&mut metadata, &config[6]);
									log(
										format!("Auto-peering with {} discovered via incoming sync", prettyhexrep(&remote_hash)),
										LOG_DEBUG,
										false,
										false,
									);
									self.peer(
										remote_hash.clone(),
										timebase,
										transfer_limit,
										if sync_limit > 0.0 { Some(sync_limit) } else { None },
										stamp_cost,
										stamp_flex,
										peering_cost,
										metadata,
									);
								}
							}
						}
					}
				}
			}
		}

		let peering_key_valid = remote_hash
			.as_ref()
			.and_then(|hash| self.validated_peer_links.get(hash))
			.copied()
			.unwrap_or(false);

		if !peering_key_valid && messages.len() > 1 {
			link_arc.teardown();
			log(
				"Received multiple propagation messages without a validated peering key",
				LOG_WARNING,
				false,
				false,
			);
			return;
		}

		let min_accepted_cost = (self.propagation_stamp_cost
			- self.propagation_stamp_cost_flexibility)
			.max(0.0);
		let validated = lx_stamper::validate_pn_stamps(&messages, min_accepted_cost);

		for validated_entry in validated.iter() {
			let transient_id = validated_entry.0.clone();
			let lxmf_data = &validated_entry.1;
			let stamp_value = validated_entry.2;
			let stamp_data = validated_entry.3.clone();

			if let Some(hash) = remote_hash.as_ref() {
				if let Some(peer_arc) = self.peers.get(hash) {
					if let Ok(mut peer) = peer_arc.lock() {
						peer.incoming += 1;
						peer.rx_bytes += lxmf_data.len() as u64;
						peer.queue_handled_message(transient_id.clone());
					}
				} else {
					self.unpeered_propagation_incoming += 1;
					self.unpeered_propagation_rx_bytes += lxmf_data.len() as u64;
				}
			} else {
				self.client_propagation_messages_received += 1;
			}

			self.lxmf_propagation(
				lxmf_data,
				None,
				None,
				false,
				false,
				remote_hash.clone(),
				Some(stamp_value),
				Some(stamp_data),
			);
		}

		let invalid_count = messages.len().saturating_sub(validated.len());
		if invalid_count > 0 {
			link_arc.teardown();
			if let Some(hash) = remote_hash.as_ref() {
				let throttle_until = now() + Self::PN_STAMP_THROTTLE;
				self.throttled_peers.insert(hash.clone(), throttle_until);
				log(
					format!(
						"Propagation transfer contained {} invalid stamp(s), throttling peer",
						invalid_count
					),
					LOG_NOTICE,
					false,
					false,
				);
			}
		}
	}

	/// Handle propagation offer requests
	pub fn offer_request(
		&mut self,
		_path: &str,
		data: &[u8],
		_request_id: &[u8],
		remote_identity: Option<&Identity>,
		_requested_at: f64,
	) -> Vec<u8> {
		let remote_identity = match remote_identity {
			Some(identity) => identity,
			None => return Self::encode_value(Value::Integer((LXMPeer::ERROR_NO_IDENTITY as i64).into())),
		};

		let remote_destination = match Destination::new_outbound(
			Some(remote_identity.clone()),
			DestinationType::Single,
			APP_NAME.to_string(),
			vec!["propagation".to_string()],
		) {
			Ok(dest) => dest,
			Err(_) => return Self::encode_value(Value::Integer((LXMPeer::ERROR_INVALID_DATA as i64).into())),
		};
		let remote_hash = remote_destination.hash;

		if let Some(throttle_until) = self.throttled_peers.get(&remote_hash).copied() {
			let remaining = throttle_until - now();
			if remaining > 0.0 {
				return Self::encode_value(Value::Integer((LXMPeer::ERROR_THROTTLED as i64).into()));
			} else {
				self.throttled_peers.remove(&remote_hash);
			}
		}

		if self.from_static_only && !self.static_peers.contains(&remote_hash) {
			return Self::encode_value(Value::Integer((LXMPeer::ERROR_NO_ACCESS as i64).into()));
		}

		let request_value = match read_value(&mut std::io::Cursor::new(data)) {
			Ok(Value::Array(items)) => items,
			_ => return Self::encode_value(Value::Integer((LXMPeer::ERROR_INVALID_DATA as i64).into())),
		};

		if request_value.len() < 2 {
			return Self::encode_value(Value::Integer((LXMPeer::ERROR_INVALID_DATA as i64).into()));
		}

		let peering_key = match &request_value[0] {
			Value::Binary(bytes) => bytes.clone(),
			_ => return Self::encode_value(Value::Integer((LXMPeer::ERROR_INVALID_DATA as i64).into())),
		};
		let transient_ids = match &request_value[1] {
			Value::Array(list) => list
				.iter()
				.filter_map(|v| match v {
					Value::Binary(bytes) => Some(bytes.clone()),
					_ => None,
				})
				.collect::<Vec<Vec<u8>>>(),
			_ => Vec::new(),
		};

		let mut peering_id = self.identity.hash.clone().expect("Router identity hash missing");
		peering_id.extend_from_slice(&remote_identity.hash.clone().expect("Remote identity hash missing"));
		if !lx_stamper::validate_peering_key(&peering_id, &peering_key, self.peering_cost) {
			return Self::encode_value(Value::Integer((LXMPeer::ERROR_INVALID_KEY as i64).into()));
		}

		self.validated_peer_links.insert(remote_hash.clone(), true);

		let mut wanted_ids = Vec::new();
		for transient_id in transient_ids.iter() {
			if !self.propagation_entries.contains_key(transient_id) {
				wanted_ids.push(Value::Binary(transient_id.clone()));
			}
		}

		if wanted_ids.is_empty() {
			Self::encode_value(Value::Boolean(false))
		} else if wanted_ids.len() == transient_ids.len() {
			Self::encode_value(Value::Boolean(true))
		} else {
			Self::encode_value(Value::Array(wanted_ids))
		}
	}

	/// Handle message get requests
	pub fn message_get_request(
		&mut self,
		_path: &str,
		data: &[u8],
		_request_id: &[u8],
		remote_identity: Option<&Identity>,
		_requested_at: f64,
	) -> Vec<u8> {
		let remote_identity = match remote_identity {
			Some(identity) => identity,
			None => return Self::encode_value(Value::Integer((LXMPeer::ERROR_NO_IDENTITY as i64).into())),
		};

		if !self.identity_allowed(remote_identity) {
			return Self::encode_value(Value::Integer((LXMPeer::ERROR_NO_ACCESS as i64).into()));
		}

		let remote_destination = match Destination::new_outbound(
			Some(remote_identity.clone()),
			DestinationType::Single,
			APP_NAME.to_string(),
			vec!["delivery".to_string()],
		) {
			Ok(dest) => dest,
			Err(_) => return Self::encode_value(Value::Integer((LXMPeer::ERROR_INVALID_DATA as i64).into())),
		};

		let request_value = match read_value(&mut std::io::Cursor::new(data)) {
			Ok(Value::Array(items)) => items,
			_ => return Self::encode_value(Value::Integer((LXMPeer::ERROR_INVALID_DATA as i64).into())),
		};

		let wants = request_value.first().cloned().unwrap_or(Value::Nil);
		let haves = request_value.get(1).cloned().unwrap_or(Value::Nil);
		let client_limit = request_value.get(2).and_then(|v| v.as_f64()).map(|v| v * 1000.0);

		if wants == Value::Nil && haves == Value::Nil {
			let mut available = Vec::new();
			for (transient_id, entry) in self.propagation_entries.iter() {
				if entry.destination_hash == remote_destination.hash {
					available.push((transient_id.clone(), entry.size));
				}
			}
			available.sort_by_key(|(_, size)| *size);
			let ids = available.into_iter().map(|(id, _)| Value::Binary(id)).collect();
			return Self::encode_value(Value::Array(ids));
		}

		// Process messages client already has
		if let Value::Array(haves_list) = haves {
			for value in haves_list {
				if let Value::Binary(transient_id) = value {
					if let Some(entry) = self.propagation_entries.get(&transient_id) {
						if entry.destination_hash == remote_destination.hash {
							let filepath = entry.filepath.clone();
							self.propagation_entries.remove(&transient_id);
			if let Ok(mut guard) = self.peer_store.lock() {
				if let Some(store) = guard.as_mut() {
					store.prune_transient_id(&transient_id);
				}
			}
							let _ = fs::remove_file(filepath);
						}
					}
				}
			}
		}

		// Process wanted messages
		let mut response_messages = Vec::new();
		if let Value::Array(want_list) = wants {
			let per_message_overhead = 16.0;
			let mut cumulative_size = 24.0;
			for value in want_list {
				if let Value::Binary(transient_id) = value {
					if let Some(entry) = self.propagation_entries.get(&transient_id) {
						if entry.destination_hash == remote_destination.hash {
							if let Ok(lxmf_data) = fs::read(&entry.filepath) {
								let lxm_size = lxmf_data.len() as f64;
								let next_size = cumulative_size + lxm_size + per_message_overhead;
								if client_limit.map(|limit| next_size <= limit).unwrap_or(true) {
									let trim_size = lxmf_data.len().saturating_sub(lx_stamper::STAMP_SIZE);
									response_messages.push(Value::Binary(lxmf_data[..trim_size].to_vec()));
									cumulative_size = next_size;
								}
							}
						}
					}
				}
			}
		}

		self.client_propagation_messages_served += response_messages.len() as u64;
		Self::encode_value(Value::Array(response_messages))
	}

	/// Handle stats get requests
	pub fn stats_get_request(
		&mut self,
		_path: &str,
		_data: &[u8],
		_request_id: &[u8],
		remote_identity: Option<&Identity>,
		_requested_at: f64,
	) -> Vec<u8> {
		let remote_identity = match remote_identity {
			Some(identity) => identity,
			None => return Self::encode_value(Value::Integer((LXMPeer::ERROR_NO_IDENTITY as i64).into())),
		};

		if !self.control_allowed_list.contains(&remote_identity.hash.clone().expect("Remote identity hash missing")) {
			return Self::encode_value(Value::Integer((LXMPeer::ERROR_NO_ACCESS as i64).into()));
		}

		if let Some(stats) = self.compile_stats() {
			Self::encode_value(stats)
		} else {
			Self::encode_value(Value::Nil)
		}
	}

	/// Handle peer sync requests
	pub fn peer_sync_request(
		&mut self,
		_path: &str,
		data: &[u8],
		_request_id: &[u8],
		remote_identity: Option<&Identity>,
		_requested_at: f64,
	) -> Vec<u8> {
		let remote_identity = match remote_identity {
			Some(identity) => identity,
			None => return Self::encode_value(Value::Integer((LXMPeer::ERROR_NO_IDENTITY as i64).into())),
		};

		if !self.control_allowed_list.contains(&remote_identity.hash.clone().expect("Remote identity hash missing")) {
			return Self::encode_value(Value::Integer((LXMPeer::ERROR_NO_ACCESS as i64).into()));
		}

		if data.len() != TRUNCATED_HASHLENGTH / 8 {
			return Self::encode_value(Value::Integer((LXMPeer::ERROR_INVALID_DATA as i64).into()));
		}

		if let Some(peer_arc) = self.peers.get(data) {
			if let Ok(mut peer) = peer_arc.lock() {
				peer.sync();
				return Self::encode_value(Value::Boolean(true));
			}
			return Self::encode_value(Value::Integer((LXMPeer::ERROR_NOT_FOUND as i64).into()));
		}

		Self::encode_value(Value::Integer((LXMPeer::ERROR_NOT_FOUND as i64).into()))
	}

	/// Handle peer unpeer requests
	pub fn peer_unpeer_request(
		&mut self,
		_path: &str,
		data: &[u8],
		_request_id: &[u8],
		remote_identity: Option<&Identity>,
		_requested_at: f64,
	) -> Vec<u8> {
		let remote_identity = match remote_identity {
			Some(identity) => identity,
			None => return Self::encode_value(Value::Integer((LXMPeer::ERROR_NO_IDENTITY as i64).into())),
		};

		if !self.control_allowed_list.contains(&remote_identity.hash.clone().expect("Remote identity hash missing")) {
			return Self::encode_value(Value::Integer((LXMPeer::ERROR_NO_ACCESS as i64).into()));
		}

		if data.len() != TRUNCATED_HASHLENGTH / 8 {
			return Self::encode_value(Value::Integer((LXMPeer::ERROR_INVALID_DATA as i64).into()));
		}

		if self.peers.contains_key(data) {
			self.unpeer(data.to_vec(), None);
			return Self::encode_value(Value::Boolean(true));
		}

		Self::encode_value(Value::Integer((LXMPeer::ERROR_NOT_FOUND as i64).into()))
	}

	/// Check if an identity is allowed
	pub fn identity_allowed(&self, identity: &Identity) -> bool {
		if !self.auth_required {
			return true;
		}

		self.allowed_list.contains(&identity.hash.clone().expect("Identity hash missing"))
	}
}

// ─── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
	use std::sync::{Arc, Mutex};

	/// REGRESSION GUARD: `Arc::ptr_eq` dedup logic prevents the same link from
	/// being pushed to `backchannel_setup_links` more than once per
	/// `process_outbound` cycle.
	///
	/// Context: `process_outbound` now pushes to `backchannel_setup_links` in two
	/// places — (1) immediately after `send_with_handle` succeeds ("DIRECT send OK"
	/// branch, our fix) and (2) in the `lxm.state == DELIVERED` safety-net path.
	/// When both paths fire in the same cycle (possible if the receipt proof arrives
	/// before the next job tick) the same link would be pushed twice → `delivery_link_established`
	/// would overwrite `callbacks.packet` twice, which is harmless but wasteful.
	/// The dedup guard ensures only one call occurs.
	#[test]
	fn backchannel_setup_dedup_prevents_double_install() {
		// Use i32 as a stand-in for Link — we're testing pointer-equality dedup only.
		type FakeLink = Arc<Mutex<i32>>;

		let link_a: FakeLink = Arc::new(Mutex::new(1));
		let link_b = link_a.clone(); // same heap allocation as link_a
		let link_c: FakeLink = Arc::new(Mutex::new(1)); // different allocation

		let dest = vec![0u8; 16];
		let mut slots: Vec<(FakeLink, Vec<u8>)> = Vec::new();

		// Simulate SEND OK push (our fix).
		if !slots.iter().any(|(l, _)| Arc::ptr_eq(l, &link_a)) {
			slots.push((link_a.clone(), dest.clone()));
		}
		assert_eq!(slots.len(), 1, "first push adds the link");

		// Simulate DELIVERED path push with the same Arc clone → must be deduped.
		if !slots.iter().any(|(l, _)| Arc::ptr_eq(l, &link_b)) {
			slots.push((link_b.clone(), dest.clone()));
		}
		assert_eq!(
			slots.len(), 1,
			"same Arc (via clone) must not be pushed twice — \
			 prevents double installation of callbacks.packet"
		);

		// A distinct Arc (different link) must still be admitted.
		if !slots.iter().any(|(l, _)| Arc::ptr_eq(l, &link_c)) {
			slots.push((link_c.clone(), dest.clone()));
		}
		assert_eq!(slots.len(), 2, "distinct Arc must still be queued");
	}

	/// REGRESSION GUARD: `backchannel_setup_links.push` must appear in the
	/// "DIRECT send OK" branch of `process_outbound` — i.e., immediately after
	/// `send_with_handle` returns `Ok`.
	///
	/// Before this fix, the push only happened in the `lxm.state == DELIVERED`
	/// block (after the receipt proof arrived).  Meshchat may reply on the same
	/// back-channel link in the round-trip time before that proof returns, so
	/// `callbacks.packet` was `None` when the DATA packet arrived → silent drop.
	///
	/// Python reference (LXMRouter.py:2539): `delivery_link_established(direct_link)`
	/// is called immediately after `lxm.send()`, before the DELIVERED receipt.
	/// This test verifies the Rust implementation matches that ordering.
	#[test]
	fn direct_send_ok_pushes_backchannel_before_delivered_receipt() {
		let src = include_str!("lxm_router.rs");

		// The "DIRECT send OK" log marker must be present.
		assert!(
			src.contains("DIRECT send OK"),
			"'DIRECT send OK' marker must exist in process_outbound — \
			 remove this test only if the log line is intentionally renamed"
		);

		// A `backchannel_setup_links.push` must appear AFTER "DIRECT send OK"
		// in the source — this is the fix that closes the race window.
		let send_ok_pos = src.find("DIRECT send OK").unwrap();
		let push_after_send = src[send_ok_pos..].contains("backchannel_setup_links.push");
		assert!(
			push_after_send,
			"backchannel_setup_links.push must appear after 'DIRECT send OK' \
			 — removing it re-introduces the reply-before-receipt race condition \
			 where callbacks.packet is None when Meshchat's reply DATA arrives"
		);

		// Both the SEND OK push (our fix) and the DELIVERED safety-net push must be present.
		let push_count = src.matches("backchannel_setup_links.push").count();
		assert!(
			push_count >= 2,
			"backchannel_setup_links.push must appear in at least 2 places: \
			 (1) after 'DIRECT send OK' (race-condition fix) and \
			 (2) in the DELIVERED safety-net path — found {}",
			push_count
		);
	}

	/// REGRESSION GUARD: the `Arc::ptr_eq` dedup guard must accompany the
	/// "DIRECT send OK" push.
	///
	/// Without it, if `process_outbound` runs a second cycle while the message
	/// is still in `SENDING` state (receipt not yet back), the same link would be
	/// pushed again → `delivery_link_established` called twice on the same link
	/// → last-write wins for `callbacks.packet`, which is benign TODAY but could
	/// become harmful if the callback closure captures mutable state in future.
	#[test]
	fn send_ok_backchannel_push_has_dedup_guard() {
		let src = include_str!("lxm_router.rs");

		let send_ok_pos = src.find("DIRECT send OK")
			.expect("'DIRECT send OK' must be present — see direct_send_ok_pushes_backchannel_before_delivered_receipt");

		let dedup_present = src[send_ok_pos..].contains("Arc::ptr_eq");
		assert!(
			dedup_present,
			"Arc::ptr_eq dedup guard must appear after 'DIRECT send OK' — \
			 it prevents the same link being queued for delivery_link_established \
			 more than once per process_outbound cycle"
		);
	}

	/// REGRESSION GUARD: Timer P fallback must be handled while a DIRECT
	/// AppLinks send is still in `SENDING` state.
	///
	/// If `needs_prop_fallback` is gated behind `lxm.state != SENDING`, the
	/// propagation signal is delayed until the direct send has already failed,
	/// which defeats the parallel-send rule in DESIGN_PRINCIPLES.md §1.
	#[test]
	fn prop_fallback_signal_is_not_gated_on_non_sending_state() {
		let src = include_str!("lxm_router.rs");

		let prop_pos = src.find("if !remove && lxm.needs_prop_fallback")
			.expect("needs_prop_fallback guard must exist in process_outbound");
		let sending_guard_pos = src.find("if !remove && lxm.state != LXMessage::SENDING")
			.expect("non-SENDING guard must exist in process_outbound");

		assert!(
			prop_pos < sending_guard_pos,
			"needs_prop_fallback must be handled before the non-SENDING guard so Timer P can start propagation while the direct send is still SENDING"
		);
	}

	/// REGRESSION GUARD: the Timer P callback must set the flag through
	/// `request_prop_fallback_shared`, which waits for the message lock. An
	/// inline `try_lock` dropped the request whenever this pass (or an FFI
	/// getter) held the lock, and PROP_FALLBACK_REQUESTED never reached the
	/// app. The wait itself is tested in lx_message.rs.
	#[test]
	fn timer_p_callback_requests_the_fallback_through_the_waiting_helper() {
		let src = include_str!("lxm_router.rs");
		let production = src
			.split("#[cfg(test)]")
			.next()
			.expect("production source prefix must exist");
		assert!(
			production.contains("request_prop_fallback_shared(&msg_prop, &wake_tx_prop)"),
			"the AppLinks Timer P callback must go through request_prop_fallback_shared"
		);
		assert!(
			!production.contains("needs_prop_fallback = true"),
			"only request_prop_fallback_shared may set needs_prop_fallback"
		);
	}

	/// REGRESSION GUARD: once deferred stamp generation finishes, the message
	/// must be handed straight back to POB instead of waiting for another jobs
	/// interval.
	///
	/// Timer P fallback on iOS creates a PROPAGATED message immediately when the
	/// 5-second direct budget expires. If `process_deferred_stamps` only pushes
	/// that message onto `pending_outbound` and waits for the next 2-second jobs
	/// tick, the propagated copy starts 2-4 seconds late and the send is no
	/// longer parallel.
	#[test]
	fn deferred_stamp_enqueue_reprocesses_outbound_immediately() {
		let src = include_str!("lxm_router.rs");

		let push_pos = src.find("self.pending_outbound.push(message_arc);")
			.expect("process_deferred_stamps must enqueue completed deferred messages");
		let tail = &src[push_pos..];

		assert!(
			tail.contains("self.process_outbound();"),
			"process_deferred_stamps must rerun process_outbound immediately after enqueueing a deferred message"
		);
	}

	/// REGRESSION GUARD: the DIRECT-delivery `CLOSED` branch must increment
	/// `delivery_attempts` so that repeated link-establishment failures
	/// (LINKREQUEST sent, no LRPROOF back → link times out → CLOSED) count
	/// toward `MAX_DELIVERY_ATTEMPTS` and the message is eventually failed.
	///
	/// Before this fix the CLOSED branch never incremented the counter.  The
	/// POB would latch onto the next message's link (inserted by another POB
	/// thread) and spin indefinitely, firing §1 VIOLATIONS every 2 s forever.
	///
	/// Correct flow (MAX_DELIVERY_ATTEMPTS=2):
	///   1. "no link" branch:  delivery_attempts → 1  → create link
	///   2. CLOSED branch:     delivery_attempts → 2  → 2 >= 2 → fail_message
	///
	/// This test verifies the fix is present in the source so it is never
	/// silently reverted.  NEVER REMOVE — see DESIGN_PRINCIPLES.md §1.
	#[test]
	fn direct_closed_branch_increments_delivery_attempts() {
		let src = include_str!("lxm_router.rs");

		// The CLOSED sentinel log line must still exist.
		assert!(
			src.contains("DIRECT link CLOSED → requesting new path"),
			"DIRECT link CLOSED log marker must exist — \
			 rename this test if the log line changes"
		);

		// After "DIRECT link CLOSED", delivery_attempts must be incremented.
		let closed_pos = src.find("DIRECT link CLOSED → requesting new path").unwrap();
		let fragment = &src[closed_pos..];

		// Verify the increment appears before the next major branch keyword.
		let next_branch = fragment.find("LXMessage::PROPAGATED")
			.unwrap_or(fragment.len());
		let increment_present = fragment[..next_branch].contains("delivery_attempts += 1");
		assert!(
			increment_present,
			"delivery_attempts += 1 must appear in the DIRECT CLOSED branch — \
			 without it, POB spins forever on repeated link-establishment failures \
			 and §1 violations fire indefinitely. NEVER REMOVE — DESIGN_PRINCIPLES §1"
		);

		// The MAX_DELIVERY_ATTEMPTS guard must also appear in the same region.
		let max_guard_present = fragment[..next_branch].contains("MAX_DELIVERY_ATTEMPTS");
		assert!(
			max_guard_present,
			"MAX_DELIVERY_ATTEMPTS guard must appear after delivery_attempts += 1 \
			 in the DIRECT CLOSED branch — prevents infinite POB loop"
		);
	}

	/// REGRESSION GUARD: PROPAGATED send must use the shared persistent AppLinks link.
	///
	/// Python LXMF still treats outbound propagation traffic as link-backed,
	/// but this workspace now centralizes that link lifecycle in AppLinks so
	/// sync and send share one held-open `lxmf.propagation` handle.
	/// NEVER REMOVE — see DESIGN_PRINCIPLES.md §1, §3.
	#[test]
	fn propagated_branch_uses_persistent_app_links() {
		let src = include_str!("lxm_router.rs");
		let production = src
			.split("#[cfg(test)]")
			.next()
			.expect("production source prefix must exist");
		let prop_pos = production
			.find("LXMessage::PROPAGATED")
			.expect("PROPAGATED branch must exist");
		let prop_fragment = &production[prop_pos..];
		assert!(
			prop_fragment.contains("active_propagation_link_from_app_links()"),
			"PROPAGATED branch must send over the shared AppLinks-owned propagation handle"
		);
		assert!(
			prop_fragment.contains("AppLinks::open_persistent(&node_hash, APP_NAME, &[\"propagation\"])"),
			"PROPAGATED branch must reopen the shared persistent propagation app-link when no active handle exists"
		);
			assert!(
			prop_fragment.contains("AppLinks::send_on_held_link("),
			"PROPAGATED branch must send through the receipt-bearing held-link send"
		);
		assert!(
			prop_fragment.contains("mark_propagated_shared(") && prop_fragment.contains("propagation_packet_timed_out_shared("),
			"SENT must come from the node's proof and a timeout must return the message to OUTBOUND (LXMF/LXMessage.py PROPAGATED)"
		);
		assert!(
			!prop_fragment.contains("PROPAGATED sent via persistent app-link → SENT"),
			"a queued packet is not a sent message"
		);
	}

	/// A PROPAGATED payload handed to the held link starts where the
	/// reference starts it: 0.50 for one packet, 0.10 for a Resource
	/// (LXMF/LXMessage.py `send`, PROPAGATED).
	#[test]
	fn a_propagated_resource_starts_at_ten_percent_and_a_packet_at_fifty() {
		let mdu = reticulum_rust::link::MDU;
		assert_eq!(super::held_link_send_progress(1), 0.50);
		assert_eq!(super::held_link_send_progress(mdu), 0.50, "exactly the MDU is one packet");
		assert_eq!(super::held_link_send_progress(mdu + 1), 0.10, "over the MDU is a Resource");
	}

	/// REGRESSION GUARD: both AppLinks sends hand over the message's
	/// progress reporter, so a Resource's fraction reaches the message
	/// (0.10 + 0.90 × fraction while SENDING, tested in lx_message.rs).
	/// Until 2026-09-29 neither did: a photo sent DIRECT sat at 5 % for its
	/// whole transfer.
	#[test]
	fn app_links_sends_report_transfer_progress_to_the_message() {
		let src = include_str!("lxm_router.rs");
		let production = src
			.split("#[cfg(test)]")
			.next()
			.expect("production source prefix must exist");
		let call = |name: &str| -> String {
			let start = production.find(name).unwrap_or_else(|| panic!("{} must be called", name));
			// The call runs to its closing `);`, indented as the line it starts on.
			let line_start = production[..start].rfind('\n').map(|i| i + 1).unwrap_or(0);
			let indent: String = production[line_start..].chars().take_while(|c| c.is_whitespace()).collect();
			let tail = &production[start..];
			let end = tail.find(&format!("\n{});", indent)).expect("the call must close");
			tail[..end].to_string()
		};
		let direct = call("AppLinks::send_with_compression(");
		assert!(
			direct.contains("Some(transfer_progress_reporter(&message)),"),
			"the DIRECT send must hand AppLinks the message's progress reporter"
		);
		let held = call("AppLinks::send_on_held_link(");
		assert!(
			held.contains("Some(transfer_progress_reporter(&message)),"),
			"the PROPAGATED held-link send must hand AppLinks the message's progress reporter"
		);
		assert!(
			production.contains("let start_progress = held_link_send_progress(pdata.len());")
				&& production.contains("lxm.progress = start_progress;"),
			"the PROPAGATED start progress follows the representation"
		);
		// DESIGN_PRINCIPLES §1, bulk transfers: each attempt's transfer is
		// watched afresh, from its own Resource's advertisement.
		let before = |call: &str| -> String {
			let at = production.find(call).unwrap_or_else(|| panic!("{} must be called", call));
			// The few lines leading up to the call.
			let from = production[..at].rmatch_indices('\n').nth(16).map(|(i, _)| i).unwrap_or(0);
			production[from..at].to_string()
		};
		assert!(
			before("AppLinks::send_with_compression(").contains("lxm.begin_transfer_watch();"),
			"the DIRECT AppLinks attempt starts a fresh transfer watch"
		);
		assert!(
			before("AppLinks::send_on_held_link(").contains("lxm.begin_transfer_watch();"),
			"the PROPAGATED held-link attempt starts a fresh transfer watch"
		);
		// …and a DIRECT payload handed to AppLinks as a Resource is measured
		// by its progress from there, not by its total time.
		let direct = before("AppLinks::send_with_compression(");
		assert!(
			direct.find("lxm.begin_transfer_watch();").unwrap() < direct.find("lxm.note_handed_to_app_links();").expect("the hand-over to AppLinks is noted"),
			"the hand-over is noted after the fresh watch begins"
		);
	}

	/// REGRESSION GUARD: message_get_response must acknowledge every fetched
	/// propagation blob, even when local decrypt fails.
	///
	/// Python always appends `full_hash(lxmf_data)` to `haves`, which deletes the
	/// blob from the propagation node after one fetch. Restricting acknowledgments
	/// to successful local decrypt traps stale undecryptable blobs on the node and
	/// replays the same `Token HMAC was invalid` messages on every sync.
	#[test]
	fn message_get_response_acks_all_fetched_blobs() {
		let src = include_str!("lxm_router.rs");
		let mgr_pos = src.find("[MGR] lxmf_propagation returned")
			.expect("message_get_response propagation handling must exist");
		let fragment = &src[mgr_pos..src.len().min(mgr_pos + 900)];

		assert!(
			fragment.contains("if !result") && fragment.contains("duplicates += 1"),
			"message_get_response must still track unsuccessful local processing"
		);
		assert!(
			fragment.contains("haves.push(Value::Binary(reticulum_rust::identity::full_hash(lxmf_data)))"),
			"message_get_response must acknowledge every fetched blob so undecryptable entries are deleted from the node"
		);
		assert!(
			!fragment.contains("} else {\n\t\t\t\t\t\t\t// Only acknowledge messages that were successfully processed"),
			"success-only acknowledgment branch must not be reintroduced"
		);
	}
}

#[cfg(test)]
mod display_name_router_tests {
	use super::*;
	use crate::display_name::{decode_field, NameField};

	fn temp_storage(label: &str) -> String {
		let mut bytes = [0u8; 8];
		rand::thread_rng().fill(&mut bytes);
		std::env::temp_dir()
			.join(format!("lxmf-router-names-{label}-{}", hexrep(&bytes, false)))
			.to_string_lossy()
			.into_owned()
	}

	fn router(label: &str, message_name: Option<&str>) -> (Arc<Mutex<LXMRouter>>, Destination) {
		let router = LXMRouter::new(
			Some(Identity::new(true)), temp_storage(label), None, None, None, None, None,
			false, false, Vec::new(), None, false, 0, 0.0, 0.0, 0.0, 0.0, None,
		)
		.expect("router");
		let destination = router
			.lock()
			.unwrap()
			.register_delivery_identity(Identity::new(true), message_name.map(str::to_string), None)
			.expect("register");
		(router, destination)
	}

	fn app_data(items: Vec<Value>) -> Vec<u8> {
		let mut buf = Vec::new();
		write_value(&mut buf, &Value::Array(items)).unwrap();
		buf
	}

	/// DISPLAY_NAMES.md §2.2 / DESIGN_PRINCIPLES.md §9: the announce carries
	/// only the Announce Display Name, nil by default — never the Message
	/// Display Name — and a change reaches the destination's app_data at once.
	#[test]
	fn the_announce_carries_only_the_announce_display_name() {
		let (router, destination) = router("announce", Some("Private Name"));
		let mut r = router.lock().unwrap();
		let hash = destination.hash.clone();
		assert_eq!(r.message_display_name.as_deref(), Some("Private Name"), "register sets the initial message name");
		assert_eq!(r.get_announce_app_data(&hash), Some(app_data(vec![Value::Nil, Value::Nil, Value::Array(vec![Value::Integer(crate::lxmf::SF_COMPRESSION.into())]), Value::Nil])), "nil by default");

		assert_eq!(r.set_announce_display_name(Some("  Alice\u{202e} ")).as_deref(), Some("Alice"));
		let named = app_data(vec![Value::Binary(b"Alice".to_vec()), Value::Nil, Value::Array(vec![Value::Integer(crate::lxmf::SF_COMPRESSION.into())]), Value::Nil]);
		assert_eq!(r.get_announce_app_data(&hash), Some(named.clone()));
		assert_eq!(r.delivery_destinations[&hash].default_app_data, Some(named), "app_data refreshed at once");

		assert_eq!(r.set_announce_display_name(Some("anonymous PEER")), None);
		assert_eq!(r.delivery_destinations[&hash].default_app_data, Some(app_data(vec![Value::Nil, Value::Nil, Value::Array(vec![Value::Integer(crate::lxmf::SF_COMPRESSION.into())]), Value::Nil])));

		r.set_inbound_stamp_cost(&hash, Some(8.0));
		r.set_announce_display_name(Some("Bob"));
		assert_eq!(
			r.get_announce_app_data(&hash),
			Some(app_data(vec![
				Value::Binary(b"Bob".to_vec()),
				Value::Integer(8.into()),
				Value::Array(vec![Value::Integer(crate::lxmf::SF_COMPRESSION.into())]),
				Value::F64(8.0),
			]))
		);
		assert_eq!(r.message_display_name.as_deref(), Some("Private Name"), "the two names are independent");
	}

	/// The auto-announce daemon announces the published entry's app_data:
	/// a name change must reach it, not only the router's own copy.
	#[test]
	fn a_name_change_reaches_the_published_announce() {
		let (router, destination) = router("published", None);
		let hash = destination.hash.clone();
		let published = |hash: &[u8]| {
			Transport::published_destinations().into_iter().find(|(h, _)| h.as_slice() == hash).map(|(_, p)| p)
		};
		let mut r = router.lock().unwrap();
		r.set_announce_display_name(Some("Alice"));
		assert!(published(&hash).is_none(), "an unpublished destination is not published by a name change");

		Transport::publish_destination(hash.clone(), Some(Duration::from_secs(1800)), r.get_announce_app_data(&hash));
		r.set_announce_display_name(Some("Bob"));
		let entry = published(&hash).expect("still published");
		assert_eq!(entry.app_data, Some(app_data(vec![Value::Binary(b"Bob".to_vec()), Value::Nil, Value::Array(vec![Value::Integer(crate::lxmf::SF_COMPRESSION.into())]), Value::Nil])));
		assert_eq!(entry.refresh_interval, Some(1800.0), "the refresh interval is kept");
		r.set_announce_display_name(None);
		assert_eq!(published(&hash).unwrap().app_data, Some(app_data(vec![Value::Nil, Value::Nil, Value::Array(vec![Value::Integer(crate::lxmf::SF_COMPRESSION.into())]), Value::Nil])));
		Transport::unpublish_destination(&hash);
		r.set_announce_display_name(Some("Carol"));
		assert!(published(&hash).is_none(), "a name change after an unpublish does not republish");
	}

	/// A path request for a delivery destination that is not published is
	/// answered with Transport's copy's default app_data. The iOS
	/// notification extension runs a copy of the device's delivery
	/// destination and never publishes it: before 2026-09-27 that copy had
	/// no app_data at all, so its path responses told peers the user had no
	/// name (§2.2, §5.1). The copy carries the router's app_data from
	/// registration on, and follows a name change.
	#[test]
	fn a_name_change_reaches_path_responses_while_unpublished() {
		let (router, destination) = router("unpublished", None);
		let hash = destination.hash.clone();
		let mut r = router.lock().unwrap();
		assert_eq!(Transport::registered_default_app_data(&hash), Some(r.get_announce_app_data(&hash)),
			"registered with the router's app_data");
		r.set_announce_display_name(Some("Alice"));
		assert_eq!(Transport::registered_default_app_data(&hash),
			Some(Some(app_data(vec![Value::Binary(b"Alice".to_vec()), Value::Nil, Value::Array(vec![Value::Integer(crate::lxmf::SF_COMPRESSION.into())]), Value::Nil]))));
		assert!(!Transport::is_published(&hash), "a name change does not publish");
		r.set_announce_display_name(None);
		assert_eq!(Transport::registered_default_app_data(&hash),
			Some(Some(app_data(vec![Value::Nil, Value::Nil, Value::Array(vec![Value::Integer(crate::lxmf::SF_COMPRESSION.into())]), Value::Nil]))));
		Transport::deregister_destination(&hash);
	}

	/// LxmfClient::publish (iOS) and ffi::publish_destination (Android) put
	/// the router's app_data in the published entry, so the daemon's
	/// announces carry the Announce Display Name (§2.2).
	#[test]
	fn publishing_through_the_bindings_carries_the_announce_name() {
		let (router, destination) = router("bindings", None);
		let hash = destination.hash.clone();
		router.lock().unwrap().set_announce_display_name(Some("Alice"));
		let named = Some(app_data(vec![Value::Binary(b"Alice".to_vec()), Value::Nil, Value::Array(vec![Value::Integer(crate::lxmf::SF_COMPRESSION.into())]), Value::Nil]));
		let published = |hash: &[u8]| {
			Transport::published_destinations().into_iter().find(|(h, _)| h.as_slice() == hash).map(|(_, p)| p)
		};

		let handle = reticulum_rust::ffi::store_handle(router.clone());
		crate::ffi::router_publish_destination(handle, &hash, 1800.0).unwrap();
		let entry = published(&hash).expect("published");
		assert_eq!(entry.app_data, named, "LxmfClient::publish");
		assert_eq!(entry.refresh_interval, Some(1800.0));
		Transport::unpublish_destination(&hash);
		reticulum_rust::ffi::destroy_handle(handle);

		crate::ffi::publish_with_router_app_data(Some(&*router), &hash, 0.0).unwrap();
		assert_eq!(published(&hash).expect("published").app_data, named, "publish_destination");
		Transport::unpublish_destination(&hash);

		// Not one of the router's delivery destinations: published as before.
		let other = Identity::get_random_hash();
		crate::ffi::publish_with_router_app_data(Some(&*router), &other, 0.0).unwrap();
		assert_eq!(published(&other).expect("published").app_data, None);
		Transport::unpublish_destination(&other);
	}

	#[test]
	fn the_message_display_name_setter_cleans_and_clears() {
		let (router, _) = router("setter", None);
		let mut r = router.lock().unwrap();
		assert_eq!(r.message_display_name, None, "none by default");
		assert_eq!(r.set_message_display_name(Some(" Bob\t\u{200B} ")).as_deref(), Some("Bob"));
		assert_eq!(r.set_message_display_name(Some("\u{200B}")), None);
		assert_eq!(r.set_message_display_name(Some("Anonymous Peer")).as_deref(), Some("Anonymous Peer"),
			"the placeholder rule is for announces only");
		assert_eq!(r.set_message_display_name(None), None);
	}

	fn outbound(source: &Destination, recipient: &Identity) -> Arc<Mutex<LXMessage>> {
		let destination = Destination::new_outbound(
			Some(recipient.clone()), DestinationType::Single, "lxmf".into(), vec!["delivery".into()],
		)
		.unwrap();
		// PROPAGATED keeps the message in pending_deferred_stamps: handle_outbound
		// decides and packs it, and nothing is sent.
		Arc::new(Mutex::new(
			LXMessage::new(Some(destination), Some(source.clone()), Some(b"hi".to_vec()), None, None,
				Some(LXMessage::PROPAGATED), None, None, None, false).unwrap(),
		))
	}

	/// §4.1: handle_outbound writes the decision before the first pack, so the
	/// packed payload carries it; the propagated clone has the same hash.
	#[test]
	fn handle_outbound_decides_before_packing() {
		let (router, source) = router("outbound", Some("Alice"));
		let recipient = Identity::new(true);
		let message = outbound(&source, &recipient);
		router.lock().unwrap().handle_outbound(message.clone());
		let lxm = message.lock().unwrap();
		assert!(lxm.packed.is_some());
		assert_eq!(decode_field(&lxm.fields), NameField::Name("Alice".into()));
		assert_eq!(decode_field(&lxm.payload.as_ref().unwrap()[3]), NameField::Name("Alice".into()), "inside the signed payload");

		// Confirm it, change the name: a fresh decision now differs, the clone must not.
		router.lock().unwrap().name_ledger.record_delivered(&lxm, name_ledger::unix_now());
		router.lock().unwrap().set_message_display_name(Some("Alicia"));
		let clone = Arc::new(Mutex::new(lxm.propagated_copy().unwrap()));
		drop(lxm);
		router.lock().unwrap().handle_outbound(clone.clone());
		let (clone, original) = (clone.lock().unwrap(), message.lock().unwrap());
		assert_eq!(clone.fields, original.fields);
		assert_eq!(clone.hash, original.hash);

		// A new message to the same recipient carries the new name.
		let next = outbound(&source, &recipient);
		router.lock().unwrap().handle_outbound(next.clone());
		assert_eq!(decode_field(&next.lock().unwrap().fields), NameField::Name("Alicia".into()));
	}

	/// §4.1: DELIVERED is recorded where process_outbound sees it…
	#[test]
	fn process_outbound_records_a_delivered_name() {
		let (router, source) = router("delivered", Some("Alice"));
		let recipient = Identity::new(true);
		let message = outbound(&source, &recipient);
		let mut r = router.lock().unwrap();
		{
			let mut lxm = message.lock().unwrap();
			r.prepare_display_name(&mut lxm);
			lxm.state = LXMessage::DELIVERED;
		}
		r.pending_outbound.push(message.clone());
		r.process_outbound();
		assert!(r.pending_outbound.is_empty());
		let lxm = message.lock().unwrap();
		let row = r.name_ledger.lookup(&lxm.source_hash, &lxm.destination_hash).unwrap().expect("recorded");
		assert_eq!(row.name_digest, crate::display_name::digest(Some("Alice")).to_vec());
	}

	/// …and where a proof lands after the router let go of the message.
	#[test]
	fn a_late_delivery_records_the_name_and_still_reports_to_the_app() {
		let (router, source) = router("late", Some("Alice"));
		let recipient = Identity::new(true);
		let reports: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
		let seen = reports.clone();
		let message = outbound(&source, &recipient);
		let callback = {
			let mut r = router.lock().unwrap();
			r.register_message_state_callback(Arc::new(move |_, state| seen.lock().unwrap().push(state)));
			let mut lxm = message.lock().unwrap();
			r.prepare_display_name(&mut lxm);
			lxm.state = LXMessage::FAILED;
			r.released_state_callback(&lxm).expect("a callback that records")
		};
		let lxm = message.lock().unwrap();
		let r = router.lock().unwrap();
		assert_eq!(r.name_ledger.lookup(&lxm.source_hash, &lxm.destination_hash).unwrap(), None);
		callback(&[0u8; 32], LXMessage::DELIVERED);
		assert!(r.name_ledger.lookup(&lxm.source_hash, &lxm.destination_hash).unwrap().is_some());
		assert_eq!(*reports.lock().unwrap(), vec![LXMessage::DELIVERED]);

		// A message without 0xD1 keeps the app's callback as it was.
		let mut plain = outbound(&source, &recipient).lock().unwrap().propagated_copy().unwrap();
		plain.state = LXMessage::FAILED;
		assert!(r.released_state_callback(&plain).is_some(), "the app callback");
	}

	/// The wiring, not only the callback: a DIRECT message process_outbound
	/// concludes as SENT and removes, whose proof lands afterwards, is
	/// recorded in the ledger (§4.1) and reported DELIVERED to the app.
	#[test]
	fn a_proof_after_process_outbound_let_go_records_the_name() {
		let (router, source) = router("released", Some("Alice"));
		let recipient = Identity::new(true);
		let reports: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
		let seen = reports.clone();
		let destination = Destination::new_outbound(
			Some(recipient.clone()), DestinationType::Single, "lxmf".into(), vec!["delivery".into()],
		)
		.unwrap();
		let message = Arc::new(Mutex::new(
			LXMessage::new(Some(destination), Some(source.clone()), Some(b"hi".to_vec()), None, None,
				Some(LXMessage::DIRECT), None, None, None, false).unwrap(),
		));
		{
			let mut r = router.lock().unwrap();
			r.register_message_state_callback(Arc::new(move |_, state| seen.lock().unwrap().push(state)));
			let mut lxm = message.lock().unwrap();
			r.prepare_display_name(&mut lxm);
			lxm.pack(false).unwrap();
			lxm.state = LXMessage::SENT;
			drop(lxm);
			r.pending_outbound.push(message.clone());
			r.process_outbound();
			assert!(r.pending_outbound.is_empty(), "DIRECT SENT is concluded and removed");
		}
		let (src, dst) = {
			let lxm = message.lock().unwrap();
			(lxm.source_hash.clone(), lxm.destination_hash.clone())
		};
		assert_eq!(router.lock().unwrap().name_ledger.lookup(&src, &dst).unwrap(), None);

		crate::lx_message::mark_delivered_shared(&message);

		let row = router.lock().unwrap().name_ledger.lookup(&src, &dst).unwrap().expect("the late proof is recorded");
		assert_eq!(row.name_digest, crate::display_name::digest(Some("Alice")).to_vec());
		assert_eq!(*reports.lock().unwrap(), vec![LXMessage::SENT, LXMessage::DELIVERED]);
	}

	/// §5.2: the delivery callback's snapshot tells "source unknown" from
	/// "invalid" on the router's own delivery path (direct, opportunistic,
	/// propagated, ingest), not only for distro and channel posts.
	#[test]
	fn delivery_reports_why_a_signature_is_not_validated() {
		let (router, own) = router("reason", None);
		let seen: Arc<Mutex<Vec<(bool, u8)>>> = Arc::new(Mutex::new(Vec::new()));
		let sink = seen.clone();
		router.lock().unwrap().register_delivery_callback(Arc::new(move |m: &LXMessage| {
			let snapshot = crate::ffi::ReceivedMessage::from_lxmessage(m);
			sink.lock().unwrap().push((snapshot.signature_validated, snapshot.unverified_reason));
		}));
		let packed = |sender: &Identity| -> (Vec<u8>, Vec<u8>) {
			let from = Destination::new_outbound(
				Some(sender.clone()), DestinationType::Single, "lxmf".into(), vec!["delivery".into()],
			)
			.unwrap();
			let to = Destination::new_outbound(
				own.identity.clone(), DestinationType::Single, "lxmf".into(), vec!["delivery".into()],
			)
			.unwrap();
			let mut m = LXMessage::new(Some(to), Some(from.clone()), Some(b"hi".to_vec()), None, None,
				Some(LXMessage::OPPORTUNISTIC), None, None, None, false).unwrap();
			m.pack(false).unwrap();
			(m.packed.clone().unwrap(), from.hash.clone())
		};
		let deliver = |bytes: &[u8]| {
			assert!(router.lock().unwrap().lxmf_delivery(
				bytes, Some(DestinationType::Single), None, None, Some(LXMessage::OPPORTUNISTIC), true, true, None,
			));
			seen.lock().unwrap().pop().expect("delivered to the callback")
		};

		let known = Identity::new(true);
		let (genuine, known_hash) = packed(&known);
		Identity::remember_destination(&known_hash, &known.get_public_key().unwrap(), None).unwrap();
		assert_eq!(deliver(&genuine), (true, 0), "validated");

		let mut forged = genuine.clone();
		forged[40] ^= 0x01; // inside the signature (bytes 32..96)
		assert_eq!(deliver(&forged), (false, LXMessage::SIGNATURE_INVALID), "invalid");

		let (stranger, _) = packed(&Identity::new(true));
		assert_eq!(deliver(&stranger), (false, LXMessage::SOURCE_UNKNOWN), "source unknown");
	}
}

/// Reticulum-rust PARITY-AUDIT-1.5.2.md A29: the ratchet mirror and freeze
/// reach every copy of the delivery destination that can rotate or persist:
/// the router's and Transport's registered copy.
#[cfg(test)]
mod ratchet_mirror_router_tests {
	use super::*;

	static RATCHET_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

	struct TempDir {
		path: std::path::PathBuf,
		prev_stamp_dests: bool,
		_lock: std::sync::MutexGuard<'static, ()>,
	}
	impl TempDir {
		fn new(label: &str) -> Self {
			let lock = RATCHET_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
			let prev_stamp_dests = Transport::stamp_destinations();
			// Disable slow cost-25 background destination stamp mining so ratchet
			// mirror tests observe immediate announce/path-response rotation.
			Transport::set_stamp_destinations(false);
			let mut bytes = [0u8; 8];
			rand::thread_rng().fill(&mut bytes);
			let dir = std::env::temp_dir().join(format!("lxmf-router-ratchets-{label}-{}", hexrep(&bytes, false)));
			std::fs::create_dir_all(&dir).expect("temp dir");
			TempDir { path: dir, prev_stamp_dests, _lock: lock }
		}
		fn path(&self, name: &str) -> String {
			self.path.join(name).to_string_lossy().into_owned()
		}
	}
	impl Drop for TempDir {
		fn drop(&mut self) {
			Transport::set_stamp_destinations(self.prev_stamp_dests);
			let _ = std::fs::remove_dir_all(&self.path);
		}
	}

	fn router(storage: &str) -> Arc<Mutex<LXMRouter>> {
		LXMRouter::new(
			Some(Identity::new(true)), storage.to_string(), None, None, None, None, None,
			false, false, Vec::new(), None, false, 0, 0.0, 0.0, 0.0, 0.0, None,
		)
		.expect("router")
	}

	fn primary_file(r: &LXMRouter, hash: &[u8]) -> String {
		format!("{}/{}.ratchets", r.ratchetpath, hexrep(hash, false))
	}

	#[test]
	fn a_mirror_dir_set_before_registration_is_on_every_copy_from_the_start() {
		let tmp = TempDir::new("mirror");
		let mirror_dir = tmp.path("nse_ratchets");
		std::fs::create_dir_all(&mirror_dir).unwrap();
		let router = router(&tmp.path("storage"));
		let mut r = router.lock().unwrap();
		r.set_ratchets_mirror_dir(Some(mirror_dir.clone()));
		let destination = r.register_delivery_identity(Identity::new(true), None, None).expect("register");
		let hash = destination.hash.clone();
		let primary = primary_file(&r, &hash);
		let mirror = ratchets_mirror_file(&mirror_dir, &hash);

		assert_eq!(destination.ratchets_mirror_path.as_deref(), Some(mirror.as_str()), "the returned copy (the client's handle) carries it");
		assert_eq!(r.delivery_destinations[&hash].ratchets_mirror_path.as_deref(), Some(mirror.as_str()), "the router's copy carries it");
		assert_eq!(Transport::registered_ratchet_settings(&hash), Some((Some(mirror.clone()), false)), "Transport's copy carries it");
		assert_eq!(
			std::fs::read(&mirror).expect("the file enable_ratchets created was mirrored: set before enable_ratchets"),
			std::fs::read(&primary).expect("primary"),
		);

		// The first announce rotates; the rotation reaches the mirror.
		let _ = r.announce(&hash, None);
		assert_eq!(r.delivery_destinations[&hash].ratchets.as_ref().map(|x| x.len()), Some(1), "the announce rotated");
		assert_eq!(std::fs::read(&mirror).unwrap(), std::fs::read(&primary).unwrap(), "the rotation was mirrored byte for byte");
		assert_eq!(
			Transport::registered_ratchet_settings(&hash),
			Some((Some(mirror.clone()), false)),
			"the router's update of Transport's copy after the announce keeps it"
		);
		Transport::deregister_destination(&hash);
	}

	#[test]
	fn a_router_frozen_before_registration_never_creates_or_rotates_the_ratchet_file() {
		let tmp = TempDir::new("frozen");
		let router = router(&tmp.path("storage"));
		let mut r = router.lock().unwrap();
		r.set_ratchets_frozen(true);
		let destination = r.register_delivery_identity(Identity::new(true), None, None).expect("register");
		let hash = destination.hash.clone();
		let primary = primary_file(&r, &hash);

		assert!(destination.ratchets_frozen, "the returned copy (the client's handle) is frozen");
		assert!(r.delivery_destinations[&hash].ratchets_frozen, "the router's copy is frozen");
		assert_eq!(Transport::registered_ratchet_settings(&hash), Some((None, true)), "Transport's copy is frozen");
		assert!(!std::path::Path::new(&primary).exists(), "frozen before enable_ratchets: no ratchet file is created");

		let _ = r.announce(&hash, None);
		assert_eq!(r.delivery_destinations[&hash].ratchets.as_ref().map(|x| x.len()), Some(0), "no ratchet was rotated");
		assert!(!std::path::Path::new(&primary).exists(), "nor written");
		Transport::deregister_destination(&hash);
	}

	#[test]
	fn runtime_mirror_and_freeze_reach_the_router_and_transport_copies() {
		let tmp = TempDir::new("runtime");
		let mirror_dir = tmp.path("nse_ratchets");
		std::fs::create_dir_all(&mirror_dir).unwrap();
		let router = router(&tmp.path("storage"));
		let mut r = router.lock().unwrap();
		let destination = r.register_delivery_identity(Identity::new(true), None, None).expect("register");
		let hash = destination.hash.clone();
		assert_eq!(Transport::registered_ratchet_settings(&hash), Some((None, false)), "off by default");
		assert!(!r.delivery_destinations[&hash].ratchets_frozen);
		assert_eq!(r.delivery_destinations[&hash].ratchets_mirror_path, None);

		r.set_ratchets_mirror_dir(Some(format!("{}/", mirror_dir)));
		let mirror = ratchets_mirror_file(&mirror_dir, &hash);
		assert_eq!(r.delivery_destinations[&hash].ratchets_mirror_path.as_deref(), Some(mirror.as_str()));
		assert_eq!(Transport::registered_ratchet_settings(&hash), Some((Some(mirror.clone()), false)));

		r.set_ratchets_frozen(true);
		assert!(r.delivery_destinations[&hash].ratchets_frozen);
		assert_eq!(Transport::registered_ratchet_settings(&hash), Some((Some(mirror.clone()), true)));

		r.set_ratchets_mirror_dir(None);
		r.set_ratchets_frozen(false);
		assert_eq!(r.delivery_destinations[&hash].ratchets_mirror_path, None);
		assert!(!r.delivery_destinations[&hash].ratchets_frozen);
		assert_eq!(Transport::registered_ratchet_settings(&hash), Some((None, false)));
		Transport::deregister_destination(&hash);
	}

	/// The router's copy of a delivery destination and Transport's
	/// registered copy share their ratchet state (they are cloned after
	/// enable_ratchets): after Transport's copy rotates to answer a path
	/// request, the router's announce adopts that ratchet instead of
	/// rotating again from its own list, so the ratchet the path response
	/// advertised stays in the file and its mirror.
	#[test]
	fn the_router_adopts_a_rotation_transports_copy_made() {
		let tmp = TempDir::new("shared");
		let mirror_dir = tmp.path("nse_ratchets");
		std::fs::create_dir_all(&mirror_dir).unwrap();
		let router = router(&tmp.path("storage"));
		let mut r = router.lock().unwrap();
		r.set_ratchets_mirror_dir(Some(mirror_dir.clone()));
		let destination = r.register_delivery_identity(Identity::new(true), None, None).expect("register");
		let hash = destination.hash.clone();
		let primary = primary_file(&r, &hash);
		let mirror = ratchets_mirror_file(&mirror_dir, &hash);

		// Transport's copy answers a path request: it rotates and persists.
		Transport::path_request(hash.clone(), false, None, None, Some(reticulum_rust::identity::Identity::get_random_hash()));
		let load = |path: &str| {
			let mut reader = Destination::new_inbound(
				destination.identity.clone(), DestinationType::Single, APP_NAME.to_string(), vec!["delivery".to_string()],
			).expect("reader");
			reader.set_ratchets_frozen(true);
			reader.enable_ratchets(path.to_string()).expect("load");
			reader.ratchets.expect("ratchets")
		};
		let advertised = load(&primary);
		assert_eq!(advertised.len(), 1, "the path response rotated Transport's copy");

		// Step past RNS 1.6.2's 1-second local announce timebase deduplication window
		// so the router's publish executes immediately instead of being deferred 2.5s.
		std::thread::sleep(std::time::Duration::from_millis(1100));
		// The router's own announce (a publish): no second rotation.
		assert!(r.announce(&hash, None));
		assert_eq!(r.delivery_destinations[&hash].ratchets.as_ref(), Some(&advertised), "the router adopted Transport's rotation");
		assert_eq!(load(&primary), advertised, "the file still holds the advertised ratchet");
		assert_eq!(load(&mirror), advertised, "and so does the mirror");
		Transport::deregister_destination(&hash);
	}
}

/// DESIGN_PRINCIPLES §1, bulk transfers (James, 2026-09-30), at the router's
/// own assertion (`process_outbound`, debug build: a violation panics). A
/// send whose payload goes as a Resource is measured by its progress, never
/// by its total time; a send that fits one packet keeps the assertion from
/// its start. Until 2026-10-01 a moving 14-part photo on the Pixel tripped
/// it 5.23 s after the send, 0.8 s after its last part request.
#[cfg(test)]
mod send_assertion_router_tests {
	use super::*;

	fn temp_storage(label: &str) -> String {
		let mut bytes = [0u8; 8];
		rand::thread_rng().fill(&mut bytes);
		std::env::temp_dir()
			.join(format!("lxmf-router-send-assert-{label}-{}", hexrep(&bytes, false)))
			.to_string_lossy()
			.into_owned()
	}

	/// A router, and a DIRECT message to a destination nobody opened, in
	/// flight (SENDING) since `sent_secs_ago`, with `content_len` bytes of
	/// content. Its next attempt is far off, so the pass does nothing for it
	/// but the §1 assertion.
	fn in_flight(label: &str, content_len: usize, sent_secs_ago: f64) -> (Arc<Mutex<LXMRouter>>, Arc<Mutex<LXMessage>>) {
		let router = LXMRouter::new(
			Some(Identity::new(true)), temp_storage(label), None, None, None, None, None,
			false, false, Vec::new(), None, false, 0, 0.0, 0.0, 0.0, 0.0, None,
		)
		.expect("router");
		let source = router
			.lock()
			.unwrap()
			.register_delivery_identity(Identity::new(true), None, None)
			.expect("register");
		let recipient = Destination::new_outbound(
			Some(Identity::new(true)), DestinationType::Single, "lxmf".into(), vec!["delivery".into()],
		)
		.unwrap();
		let mut lxm = LXMessage::new(Some(recipient), Some(source), Some(vec![0x42; content_len]), None, None,
			Some(LXMessage::DIRECT), None, None, None, false).unwrap();
		lxm.pack(false).expect("pack");
		lxm.state = LXMessage::SENDING;
		lxm.timestamp = Some(now() - sent_secs_ago);
		lxm.next_delivery_attempt = Some(now() + 3600.0);
		(router, Arc::new(Mutex::new(lxm)))
	}

	/// One router pass over the message; afterwards the router lets go of it,
	/// so its job thread does not assert it again after the test.
	fn pass(router: &Arc<Mutex<LXMRouter>>, message: &Arc<Mutex<LXMessage>>) {
		let mut r = router.lock().unwrap();
		r.pending_outbound.push(message.clone());
		r.process_outbound();
		r.pending_outbound.clear();
	}

	/// The photo has been moving for 30 s, its last progress 1 s ago: no
	/// violation, however long the whole transfer has run.
	#[test]
	fn a_moving_resource_send_does_not_trip_the_assertion() {
		let (router, photo) = in_flight("moving", 2000, 30.0);
		assert!(photo.lock().unwrap().packed.as_ref().unwrap().len() > reticulum_rust::link::MDU);
		photo.lock().unwrap().note_transfer_progress(now() - 1.0);
		pass(&router, &photo);
		assert_eq!(photo.lock().unwrap().state, LXMessage::SENDING);
		assert!(photo.lock().unwrap().send_violations.is_empty());
	}

	/// The photo's transfer was silent for 6 s: a §1 violation. "Panic at
	/// the end" (James, 2026-10-10): it is found where locks are held (the
	/// silence's end, reported by the progress callback under the Resource's
	/// lock; the router's pass, under the router's, the message's and the
	/// outbound processing lock), and it panics at none of them. It is
	/// logged and recorded there, nothing is poisoned, and the send
	/// concludes by its own event, its proof. Only once the router has let
	/// go of it, its outcome handled, is it asserted: in a debug build on a
	/// thread of its own, in release not at all beyond the log.
	#[test]
	fn a_six_second_silence_is_recorded_where_found_and_panics_at_no_lock() {
		let (router, photo) = in_flight("silent", 2000, 30.0);
		photo.lock().unwrap().note_transfer_progress(now() - 6.0);

		// A request served after the silence: the progress callback runs on
		// the thread serving it, with the Resource's lock held (a stand-in).
		let resource_lock = Arc::new(Mutex::new(()));
		let served = {
			let resource_lock = resource_lock.clone();
			let report = crate::lx_message::transfer_progress_reporter(&photo);
			thread::spawn(move || {
				let _resource = resource_lock.lock().unwrap();
				report(app_links::SendProgress::Fraction(0.5));
			})
		};
		assert!(served.join().is_ok(), "no panic under the Resource's lock");
		assert!(!resource_lock.is_poisoned() && !photo.is_poisoned());

		// The router's pass, under the router's lock as its job thread holds it.
		let mut r = router.lock().unwrap();
		r.pending_outbound.push(photo.clone());
		let ends = r.process_outbound_pass();
		assert!(ends.is_empty(), "nothing is asserted while the send is the router's");
		assert!(!photo.is_poisoned() && !r.outbound_processing_lock.is_poisoned(), "nothing poisoned");
		{
			let lxm = photo.lock().unwrap();
			assert_eq!(lxm.state, LXMessage::SENDING, "it decides nothing");
			assert_eq!(lxm.send_violations.len(), 1, "{:?}", lxm.send_violations);
			assert!(lxm.send_violations[0].contains("Resource transfer silent for 6."), "{}", lxm.send_violations[0]);
			assert!(lxm.send_violations[0].contains("over before this pass"), "{}", lxm.send_violations[0]);
		}
		assert_eq!(r.pending_outbound.len(), 1, "still in flight");

		// Its own event concludes it: the proof (AppLinks' on_delivered).
		crate::lx_message::mark_delivered_shared(&photo);
		assert_eq!(photo.lock().unwrap().state, LXMessage::DELIVERED, "the proof is recorded");
		let ends = r.process_outbound_pass();
		assert!(r.pending_outbound.is_empty(), "the router let go of it, delivered");
		assert!(photo.lock().unwrap().send_violations.is_empty(), "taken for the end point");
		drop(r);
		assert!(!router.is_poisoned());

		#[cfg(debug_assertions)]
		{
			assert_eq!(ends.len(), 1);
			let panic = ends
				.into_iter()
				.next()
				.unwrap()
				.join()
				.expect_err("debug: asserted at the end, on a thread of its own");
			let report = panic.downcast_ref::<String>().cloned().unwrap_or_default();
			assert!(report.contains("Resource transfer silent for 6."), "{}", report);
		}
		#[cfg(not(debug_assertions))]
		assert!(ends.is_empty(), "release: logged where found, and nothing more");
	}

	/// In a debug build the recorded silence panics once the router has let
	/// go of the send, its outcome handled, and not in the pass that found it.
	#[test]
	#[cfg(debug_assertions)]
	#[should_panic(expected = "Resource transfer silent for 6.")]
	fn in_debug_a_recorded_silence_panics_once_the_router_let_go_of_the_send() {
		let (router, photo) = in_flight("silent-end", 2000, 30.0);
		photo.lock().unwrap().note_transfer_progress(now() - 6.0);
		let mut r = router.lock().unwrap();
		r.pending_outbound.push(photo.clone());
		assert!(r.process_outbound_pass().is_empty(), "the running silence is recorded, not panicked on");
		assert_eq!(photo.lock().unwrap().send_violations.len(), 1);
		crate::lx_message::mark_delivered_shared(&photo);
		let ends = r.process_outbound_pass();
		assert!(r.pending_outbound.is_empty());
		drop(r);
		for end in ends {
			if let Err(panic) = end.join() {
				std::panic::resume_unwind(panic);
			}
		}
	}

	/// In a release build the router's watch only logs, as before: the
	/// silence is logged in the pass that finds it, with no state change,
	/// and nothing more happens when the router lets go of the send.
	#[test]
	#[cfg(not(debug_assertions))]
	fn in_release_a_recorded_silence_only_logs() {
		let (router, photo) = in_flight("silent-release", 2000, 30.0);
		photo.lock().unwrap().note_transfer_progress(now() - 6.0);
		let mut r = router.lock().unwrap();
		r.pending_outbound.push(photo.clone());
		assert!(r.process_outbound_pass().is_empty());
		assert_eq!(photo.lock().unwrap().state, LXMessage::SENDING);
		assert_eq!(photo.lock().unwrap().send_violations.len(), 1, "logged");
		crate::lx_message::mark_delivered_shared(&photo);
		assert!(r.process_outbound_pass().is_empty(), "nothing more at the end");
		assert!(r.pending_outbound.is_empty());
	}

	/// The photo has been handed over as a Resource and is queued behind
	/// another transfer on its link (or AppLinks is still racing its path
	/// and setting up its link), not yet advertised, 30 s after the send:
	/// not measured here (`LXMessage::measured_by_transfer_progress`).
	#[test]
	fn a_resource_send_handed_over_but_not_yet_advertised_does_not_trip_the_assertion() {
		let (router, photo) = in_flight("queued", 2000, 30.0);
		photo.lock().unwrap().transfer_by_resource = true;
		pass(&router, &photo);
		assert_eq!(photo.lock().unwrap().state, LXMessage::SENDING);
		assert!(photo.lock().unwrap().send_violations.is_empty());
	}

	/// The reviewer's case of 2026-10-01: tier 1's Resource moved, then
	/// ended (its link closed) 7 s ago, and the next tier is still racing
	/// its path and setting up its link. That is not a silence of any
	/// Resource: no violation. Until the fix the watch ran on from tier 1's
	/// last request and a debug build panicked here.
	#[test]
	fn a_tier_handover_does_not_trip_the_assertion() {
		let (router, photo) = in_flight("handover", 2000, 30.0);
		{
			let mut photo = photo.lock().unwrap();
			photo.note_handed_to_app_links();
			photo.note_transfer_progress(now() - 8.0); // tier 1 advertised
			photo.note_transfer_progress(now() - 7.5); // its last request served
			photo.note_transfer_ended(now() - 7.0); // its Resource failed
		}
		pass(&router, &photo);
		assert_eq!(photo.lock().unwrap().state, LXMessage::SENDING);
		assert!(photo.lock().unwrap().send_violations.is_empty(), "no violation recorded");
	}

	/// One pass under the router's lock over a send stuck by its total
	/// time: it panics at no lock, poisons nothing, keeps the message
	/// (SENDING, in flight) and records exactly one line, which it returns.
	fn stuck_line_recorded_under_the_router_lock(r: &mut LXMRouter, message: &Arc<Mutex<LXMessage>>) -> String {
		r.pending_outbound.push(message.clone());
		let ends = r.process_outbound_pass();
		assert!(ends.is_empty(), "nothing is asserted while the send is the router's");
		assert!(!message.is_poisoned() && !r.outbound_processing_lock.is_poisoned(), "nothing poisoned");
		assert_eq!(r.pending_outbound.len(), 1, "still in flight");
		let lxm = message.lock().unwrap();
		assert_eq!(lxm.state, LXMessage::SENDING, "it decides nothing");
		assert!(lxm.violation_reported);
		assert_eq!(lxm.send_violations.len(), 1, "{:?}", lxm.send_violations);
		lxm.send_violations[0].clone()
	}

	/// A send stuck past the limit, by its total time, is a §1 violation
	/// found where the router's pass holds the router's, the message's and
	/// the outbound processing lock. "Panic at the end" (James,
	/// 2026-10-10): it panics at none of them. Until the fix it panicked
	/// there in a debug build, poisoning them, and every later pass
	/// returned at the poisoned processing lock: all messaging stopped. It
	/// is logged and recorded there, once per attempt, nothing is poisoned,
	/// and the send concludes by its own event (here its proof). Only once
	/// the router has let go of it, its outcome handled, is it asserted: in
	/// a debug build on a thread of its own, in release not at all beyond
	/// the log.
	#[test]
	fn a_stuck_send_is_recorded_under_the_router_lock_and_panics_at_no_lock() {
		let (router, text) = in_flight("stuck", 10, 6.0);
		let mut r = router.lock().unwrap();
		let line = stuck_line_recorded_under_the_router_lock(&mut r, &text);
		assert!(line.contains("stuck for 6."), "{}", line);

		// A later pass that keeps it records nothing more (one line per
		// attempt) and keeps what was recorded.
		assert!(r.process_outbound_pass().is_empty());
		assert_eq!(text.lock().unwrap().send_violations, vec![line.clone()], "kept until the router lets go");

		// Its own event concludes it: the proof.
		crate::lx_message::mark_delivered_shared(&text);
		let ends = r.process_outbound_pass();
		assert!(r.pending_outbound.is_empty(), "the router let go of it, delivered");
		assert_eq!(text.lock().unwrap().state, LXMessage::DELIVERED);
		assert!(text.lock().unwrap().send_violations.is_empty(), "taken for the end point");
		drop(r);
		assert!(!router.is_poisoned() && !text.is_poisoned());

		#[cfg(debug_assertions)]
		{
			assert_eq!(ends.len(), 1);
			let panic = ends
				.into_iter()
				.next()
				.unwrap()
				.join()
				.expect_err("debug: asserted at the end, on a thread of its own");
			let report = panic.downcast_ref::<String>().cloned().unwrap_or_default();
			assert_eq!(report, line, "the line it logged");
		}
		#[cfg(not(debug_assertions))]
		assert!(ends.is_empty(), "release: logged where found, and nothing more");
	}

	/// On the router's own DIRECT path (a destination nobody opened through
	/// AppLinks) a photo not yet handed over is in its path request or link
	/// setup, which nothing else bounds: 6 s after the send it is stuck, as
	/// a packet send would be. Until the fix the photo was exempt from the
	/// start, and these waits went unasserted. In a debug build it panics
	/// once the router has let go of the send (here cancelled), not in the
	/// pass that found it.
	#[test]
	#[cfg(debug_assertions)]
	#[should_panic(expected = "stuck for 6.")]
	fn a_resource_send_not_yet_handed_over_keeps_the_total_time_assertion() {
		let (router, photo) = in_flight("setup", 2000, 6.0);
		assert!(photo.lock().unwrap().packed.as_ref().unwrap().len() > reticulum_rust::link::MDU);
		let mut r = router.lock().unwrap();
		stuck_line_recorded_under_the_router_lock(&mut r, &photo);
		let id = photo.lock().unwrap().message_id.clone().expect("packed");
		r.cancel_outbound(&id, LXMessage::CANCELLED);
		let ends = r.process_outbound_pass();
		assert!(r.pending_outbound.is_empty(), "the router let go of it, cancelled");
		drop(r);
		for end in ends {
			if let Err(panic) = end.join() {
				std::panic::resume_unwind(panic);
			}
		}
	}

	/// In a release build the same send is only logged, in the pass that
	/// finds it, with no state change, and nothing more happens when the
	/// router lets go of it.
	#[test]
	#[cfg(not(debug_assertions))]
	fn in_release_a_resource_send_not_yet_handed_over_only_logs_its_total_time() {
		let (router, photo) = in_flight("setup-release", 2000, 6.0);
		assert!(photo.lock().unwrap().packed.as_ref().unwrap().len() > reticulum_rust::link::MDU);
		let mut r = router.lock().unwrap();
		let line = stuck_line_recorded_under_the_router_lock(&mut r, &photo);
		assert!(line.contains("stuck for 6."), "{}", line);
		let id = photo.lock().unwrap().message_id.clone().expect("packed");
		r.cancel_outbound(&id, LXMessage::CANCELLED);
		assert!(r.process_outbound_pass().is_empty(), "nothing more at the end");
		assert!(r.pending_outbound.is_empty());
	}

	/// A text message that fits one packet keeps the assertion: 6 s after
	/// the send it is stuck. In a debug build it panics once the router
	/// has let go of the send (here delivered), not in the pass that found
	/// it.
	#[test]
	#[cfg(debug_assertions)]
	#[should_panic(expected = "stuck for 6.")]
	fn a_packet_send_keeps_the_total_time_assertion() {
		let (router, text) = in_flight("packet", 10, 6.0);
		assert!(text.lock().unwrap().packed.as_ref().unwrap().len() <= reticulum_rust::link::MDU);
		let mut r = router.lock().unwrap();
		stuck_line_recorded_under_the_router_lock(&mut r, &text);
		crate::lx_message::mark_delivered_shared(&text);
		let ends = r.process_outbound_pass();
		assert!(r.pending_outbound.is_empty(), "the router let go of it, delivered");
		drop(r);
		for end in ends {
			if let Err(panic) = end.join() {
				std::panic::resume_unwind(panic);
			}
		}
	}

	/// In a release build the same send is only logged, in the pass that
	/// finds it, with no state change, and nothing more happens when the
	/// router lets go of it.
	#[test]
	#[cfg(not(debug_assertions))]
	fn in_release_a_packet_send_only_logs_its_total_time() {
		let (router, text) = in_flight("packet-release", 10, 6.0);
		assert!(text.lock().unwrap().packed.as_ref().unwrap().len() <= reticulum_rust::link::MDU);
		let mut r = router.lock().unwrap();
		let line = stuck_line_recorded_under_the_router_lock(&mut r, &text);
		assert!(line.contains("stuck for 6."), "{}", line);
		crate::lx_message::mark_delivered_shared(&text);
		assert!(r.process_outbound_pass().is_empty(), "nothing more at the end");
		assert!(r.pending_outbound.is_empty());
	}

	/// …and inside 5 s it is not.
	#[test]
	fn a_packet_send_inside_five_seconds_does_not_trip_the_assertion() {
		let (router, text) = in_flight("packet-ok", 10, 2.0);
		pass(&router, &text);
		assert_eq!(text.lock().unwrap().state, LXMessage::SENDING);
		assert!(!text.lock().unwrap().violation_reported);
		assert!(text.lock().unwrap().send_violations.is_empty(), "no violation recorded");
	}
}

#[cfg(test)]
mod delivered_ids_tests {
	use super::*;

	struct TempDir(std::path::PathBuf);
	impl TempDir {
		fn new(label: &str) -> Self {
			let mut bytes = [0u8; 8];
			rand::thread_rng().fill(&mut bytes);
			let dir = std::env::temp_dir().join(format!("lxmf-router-delivered-{label}-{}", hexrep(&bytes, false)));
			std::fs::create_dir_all(&dir).expect("temp dir");
			TempDir(dir)
		}
		fn path(&self, name: &str) -> String {
			self.0.join(name).to_string_lossy().into_owned()
		}
	}
	impl Drop for TempDir {
		fn drop(&mut self) {
			let _ = std::fs::remove_dir_all(&self.0);
		}
	}

	fn router(storage: &str) -> Arc<Mutex<LXMRouter>> {
		LXMRouter::new(
			Some(Identity::new(true)), storage.to_string(), None, None, None, None, None,
			false, false, Vec::new(), None, false, 0, 0.0, 0.0, 0.0, 0.0, None,
		)
		.expect("router")
	}

	/// The lxmf_data a node holds for a message to `receiver`: what rfed
	/// pushes, stamp-free, and what its transient id is the hash of.
	fn propagated_to(receiver: &Identity) -> Vec<u8> {
		let public = Identity::from_public_key(&receiver.get_public_key().unwrap()).unwrap();
		let dest = Destination::new_outbound(Some(public), DestinationType::Single, "lxmf".to_string(), vec!["delivery".to_string()])
			.expect("destination");
		let source = Destination::new_inbound(Some(Identity::new(true)), DestinationType::Single, "lxmf".to_string(), vec!["delivery".to_string()])
			.expect("source");
		let (dest_hash, source_hash) = (dest.hash.clone(), source.hash.clone());
		let mut message = LXMessage::new(
			Some(dest), Some(source), Some(b"pushed".to_vec()), Some(Vec::new()), None,
			Some(LXMessage::PROPAGATED), Some(dest_hash), Some(source_hash), None, false,
		)
		.expect("message");
		message.pack(false).expect("pack");
		let packed = message.propagation_packed.clone().expect("propagation packed");
		match read_value(&mut packed.as_slice()).expect("msgpack") {
			Value::Array(parts) => match &parts[1] {
				Value::Array(datas) => match &datas[0] {
					Value::Binary(lxmf_data) => {
						assert_eq!(message.transient_id.as_deref(), Some(reticulum_rust::identity::full_hash(lxmf_data).as_slice()));
						lxmf_data.clone()
					}
					other => panic!("lxmf_data {other:?}"),
				},
				other => panic!("messages {other:?}"),
			},
			other => panic!("propagation packed {other:?}"),
		}
	}

	/// A message that came by propagation (a sync, or a node's push) is
	/// delivered with its transient id, the hash of the lxmf_data the node
	/// held: an rfed wake names the message by it (RFed-spec Notify.md), so
	/// the app can show one notification per message.
	#[test]
	fn a_propagated_message_is_delivered_with_its_transient_id() {
		let tmp = TempDir::new("transient");
		let receiver = Identity::new(true);
		let lxmf_data = propagated_to(&receiver);
		let delivered: Arc<Mutex<Vec<Option<Vec<u8>>>>> = Arc::new(Mutex::new(Vec::new()));

		let router = router(&tmp.path("storage"));
		let mut r = router.lock().unwrap();
		r.register_delivery_identity(receiver, None, None).expect("register");
		let seen = Arc::clone(&delivered);
		r.register_delivery_callback(Arc::new(move |message: &LXMessage| {
			seen.lock().unwrap().push(message.transient_id.clone());
		}));
		r.ingest_propagated_lxmf(&lxmf_data);

		assert_eq!(*delivered.lock().unwrap(), vec![Some(reticulum_rust::identity::full_hash(&lxmf_data))]);
	}

	/// L80: a message the node pushed is still had after the app is killed
	/// (no shutdown, no sync since), so the next sync does not download it
	/// again: the node keeps it until that sync lists it as had.
	#[test]
	fn a_pushed_message_is_still_had_after_a_kill() {
		let tmp = TempDir::new("pushed");
		let storage = tmp.path("storage");
		let receiver = Identity::new(true);
		let lxmf_data = propagated_to(&receiver);
		let transient_id = reticulum_rust::identity::full_hash(&lxmf_data);

		let before = router(&storage);
		{
			let mut r = before.lock().unwrap();
			r.register_delivery_identity(receiver, None, None).expect("register");
			r.ingest_propagated_lxmf(&lxmf_data);
			assert!(r.has_message(&transient_id), "delivered by the push");
		}

		let after = router(&storage);
		assert!(after.lock().unwrap().has_message(&transient_id), "a sync after the kill would download it again");
		let leftovers: Vec<_> = std::fs::read_dir(&storage).unwrap()
			.filter_map(|e| e.ok()?.file_name().into_string().ok())
			.filter(|name| name.contains(".tmp."))
			.collect();
		assert!(leftovers.is_empty(), "the save leaves no temporary file: {leftovers:?}");
	}
}

/// The propagation carrier (`set_propagation_carrier`): the router reaches its
/// propagation node by a way the app holds, which carries its upload and its
/// message get in LXMF's own terms. These drive the router against a fake node
/// that ends each operation on a thread of its own, as an app does.
#[cfg(test)]
mod propagation_carrier_tests {
	use super::*;
	use crate::lxm_peer::LXMPeer;
	use std::time::{Duration, Instant};

	struct TempDir(std::path::PathBuf);
	impl TempDir {
		fn new(label: &str) -> Self {
			let mut bytes = [0u8; 8];
			rand::thread_rng().fill(&mut bytes);
			let dir = std::env::temp_dir().join(format!("lxmf-router-carrier-{label}-{}", hexrep(&bytes, false)));
			std::fs::create_dir_all(&dir).expect("temp dir");
			TempDir(dir)
		}
		fn path(&self, name: &str) -> String {
			self.0.join(name).to_string_lossy().into_owned()
		}
	}
	impl Drop for TempDir {
		fn drop(&mut self) {
			let _ = std::fs::remove_dir_all(&self.0);
		}
	}

	fn router(storage: &str) -> Arc<Mutex<LXMRouter>> {
		LXMRouter::new(
			Some(Identity::new(true)), storage.to_string(), None, None, None, None, None,
			false, false, Vec::new(), None, false, 0, 0.0, 0.0, 0.0, 0.0, None,
		)
		.expect("router")
	}

	/// The node at the far end of the app's way: it takes each upload and
	/// each request of the get, and ends it with the next scripted outcome
	/// (for the get, `None`: no answer), from a thread of its own.
	#[derive(Default)]
	struct FakeNode {
		uploads: Mutex<Vec<Vec<u8>>>,
		gets: Mutex<Vec<Value>>,
		outcomes: Mutex<VecDeque<CarriedUpload>>,
		answers: Mutex<VecDeque<Option<Value>>>,
	}

	impl FakeNode {
		fn ending(outcomes: Vec<CarriedUpload>, answers: Vec<Option<Value>>) -> Arc<Self> {
			Arc::new(FakeNode {
				uploads: Mutex::new(Vec::new()),
				gets: Mutex::new(Vec::new()),
				outcomes: Mutex::new(outcomes.into()),
				answers: Mutex::new(answers.into()),
			})
		}

		fn carrier(self: &Arc<Self>, for_node: &[u8]) -> PropagationCarrier {
			self.carrier_at(for_node, 0.0)
		}

		fn carrier_at(self: &Arc<Self>, for_node: &[u8], stamp_cost: f64) -> PropagationCarrier {
			let (uploads, gets) = (self.clone(), self.clone());
			PropagationCarrier {
				node: for_node.to_vec(),
				stamp_cost,
				upload: Arc::new(move |pdata: Vec<u8>, done: UploadDone| {
					uploads.uploads.lock().unwrap().push(pdata);
					let outcome = uploads.outcomes.lock().unwrap().pop_front().unwrap_or(CarriedUpload::NotProved);
					std::thread::spawn(move || done(outcome));
				}),
				get: Arc::new(move |data: Vec<u8>, done: CarrierDone| {
					let value = read_value(&mut data.as_slice()).expect("msgpack get data");
					gets.gets.lock().unwrap().push(value);
					let answer = gets.answers.lock().unwrap().pop_front().flatten();
					std::thread::spawn(move || done(answer.map(LXMRouter::encode_value)));
				}),
			}
		}

		fn uploads(&self) -> Vec<Vec<u8>> {
			self.uploads.lock().unwrap().clone()
		}

		fn gets(&self) -> Vec<Value> {
			self.gets.lock().unwrap().clone()
		}
	}

	fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
		let started = Instant::now();
		while !done() {
			assert!(started.elapsed() < Duration::from_secs(5), "waited 5 s for {what}");
			std::thread::sleep(Duration::from_millis(5));
		}
	}

	/// A PROPAGATED message to `receiver`, packed, and its lxmf_data.
	fn propagated_to(receiver: &Identity) -> (LXMessage, Vec<u8>) {
		let public = Identity::from_public_key(&receiver.get_public_key().unwrap()).unwrap();
		let dest = Destination::new_outbound(Some(public), DestinationType::Single, "lxmf".to_string(), vec!["delivery".to_string()])
			.expect("destination");
		let source = Destination::new_inbound(Some(Identity::new(true)), DestinationType::Single, "lxmf".to_string(), vec!["delivery".to_string()])
			.expect("source");
		let (dest_hash, source_hash) = (dest.hash.clone(), source.hash.clone());
		let mut message = LXMessage::new(
			Some(dest), Some(source), Some(b"by the app's way".to_vec()), Some(Vec::new()), None,
			Some(LXMessage::PROPAGATED), Some(dest_hash), Some(source_hash), None, false,
		)
		.expect("message");
		message.pack(false).expect("pack");
		let packed = message.propagation_packed.clone().expect("propagation packed");
		let lxmf_data = match read_value(&mut packed.as_slice()).expect("msgpack") {
			Value::Array(parts) => match &parts[1] {
				Value::Array(datas) => match &datas[0] {
					Value::Binary(lxmf_data) => lxmf_data.clone(),
					other => panic!("lxmf_data {other:?}"),
				},
				other => panic!("messages {other:?}"),
			},
			other => panic!("propagation packed {other:?}"),
		};
		(message, lxmf_data)
	}

	/// The carrier is handed the upload as LXMF sends it, its
	/// `propagation_packed`, and its outcome decides the state: held is SENT,
	/// refused REJECTED, and not proved sends the message back to OUTBOUND for
	/// its next attempt.
	#[test]
	fn an_upload_goes_as_lxmf_sends_it_and_its_outcome_decides_the_state() {
		let tmp = TempDir::new("upload");
		let router = router(&tmp.path("storage"));
		let receiver = Identity::new(true);
		for (outcome, state) in [
			(CarriedUpload::Held, LXMessage::SENT),
			(CarriedUpload::Refused(LXMPeer::ERROR_INVALID_STAMP), LXMessage::REJECTED),
			(CarriedUpload::NotProved, LXMessage::OUTBOUND),
		] {
			let node = FakeNode::ending(vec![outcome], vec![]);
			let carrier = node.carrier(&[0xAA; 16]);
			let (message, lxmf_data) = propagated_to(&receiver);
			let pdata = message.propagation_packed.clone().unwrap();
			let attempts = message.delivery_attempts;
			let handle = Arc::new(Mutex::new(message));
			{
				let r = router.lock().unwrap();
				let mut lxm = handle.lock().unwrap();
				r.upload_via_carrier(&carrier, &handle, &mut lxm, pdata.clone(), "test");
				assert_eq!(lxm.state, LXMessage::SENDING, "SENDING until the carrier says how it ended");
			}
			wait_until("the outcome", || handle.lock().unwrap().state != LXMessage::SENDING);
			let lxm = handle.lock().unwrap();
			assert_eq!(lxm.state, state, "outcome {outcome:?}");
			if outcome == CarriedUpload::NotProved {
				assert_eq!(lxm.delivery_attempts, attempts + 1);
				assert!(lxm.next_delivery_attempt.is_some_and(|t| t > now()), "the next attempt waits");
			}
			let uploads = node.uploads();
			assert_eq!(uploads, vec![pdata.clone()], "the propagation_packed an LXMF client uploads, as it is");
			match read_value(&mut uploads[0].as_slice()).unwrap() {
				Value::Array(parts) => assert_eq!(parts[1], Value::Array(vec![Value::Binary(lxmf_data)])),
				other => panic!("{other:?}"),
			}
		}
	}

	/// The message get goes as `/get` does — list, then fetch what is wanted,
	/// then purge what was fetched — by the carrier, and the fetched message
	/// is taken in.
	#[test]
	fn the_message_get_goes_by_the_carrier() {
		let tmp = TempDir::new("get");
		let router = router(&tmp.path("storage"));
		let me = Identity::new(true);
		router.lock().unwrap().register_delivery_identity(me.clone(), None, None).expect("register");
		let (_, lxmf_data) = propagated_to(&me);
		let transient_id = reticulum_rust::identity::full_hash(&lxmf_data);
		let node = FakeNode::ending(vec![], vec![
			Some(Value::Array(vec![Value::Binary(transient_id.clone())])),
			Some(Value::Array(vec![Value::Binary(lxmf_data.clone())])),
			Some(Value::Boolean(true)),
		]);
		{
			let mut r = router.lock().unwrap();
			r.set_propagation_carrier(Some(node.carrier(&[0xAB; 16])));
			r.set_outbound_propagation_node(vec![0xAB; 16]).expect("node");
			r.request_messages_from_propagation_node(me.clone(), None);
			assert_eq!(r.propagation_transfer_state, LXMRouter::PR_REQUEST_SENT);
		}
		wait_until("the sync", || router.lock().unwrap().propagation_transfer_state == LXMRouter::PR_COMPLETE);
		wait_until("the purge", || node.gets().len() == 3);
		let gets = node.gets();
		assert_eq!(gets[0], Value::Array(vec![Value::Nil, Value::Nil]));
		match &gets[1] {
			Value::Array(parts) => {
				assert_eq!(parts[0], Value::Array(vec![Value::Binary(transient_id.clone())]), "wants");
				assert_eq!(parts[1], Value::Array(vec![]), "haves");
			}
			other => panic!("{other:?}"),
		}
		assert_eq!(gets[2], Value::Array(vec![Value::Nil, Value::Array(vec![Value::Binary(transient_id.clone())])]));
		assert!(node.uploads().is_empty(), "a get uploads nothing");
		assert!(router.lock().unwrap().has_message(&transient_id), "the fetched message was taken in");
	}

	/// A get the node never answered fails the sync; it is not left waiting.
	#[test]
	fn an_unanswered_get_fails_the_sync() {
		let tmp = TempDir::new("get_failed");
		let router = router(&tmp.path("storage"));
		let node = FakeNode::ending(vec![], vec![None]);
		{
			let mut r = router.lock().unwrap();
			r.set_propagation_carrier(Some(node.carrier(&[0xAC; 16])));
			r.set_outbound_propagation_node(vec![0xAC; 16]).expect("node");
			r.request_messages_from_propagation_node(Identity::new(true), None);
		}
		wait_until("the failure", || router.lock().unwrap().propagation_transfer_state == LXMRouter::PR_TRANSFER_FAILED);
	}

	/// With a carrier no link to `lxmf.propagation` is opened, and an upload
	/// is stamped at the carrier's cost, with no announce asked for. With the
	/// carrier removed the cost is read from the node's announce again, of
	/// which none is known here.
	#[test]
	fn with_a_carrier_no_propagation_link_is_opened_and_its_cost_is_the_stamps() {
		let tmp = TempDir::new("no_link");
		let router = router(&tmp.path("storage"));
		let node_hash = vec![0xAD; 16];
		let mut r = router.lock().unwrap();
		r.set_propagation_carrier(Some(FakeNode::ending(vec![], vec![]).carrier_at(&node_hash, 8.0)));
		r.set_outbound_propagation_node(node_hash.clone()).expect("node");
		r.open_persistent_propagation_link();
		assert_eq!(AppLinks::status(&node_hash), rns_app_links::APP_LINK_NONE, "no link to lxmf.propagation");
		assert_eq!(r.get_outbound_propagation_cost(), Some(8.0), "the carrier's cost");
		r.set_propagation_carrier(None);
		assert_eq!(r.get_outbound_propagation_cost(), None, "no carrier: the announce's, as before, and none is known");
	}

	/// Without a carrier an upload is stamped at the cost in the node's
	/// announce. A fraction there, where LXMF 1.3.2 says element 5 will carry
	/// it after Reticulum 1.6.2, is rounded up, and the network stamp after
	/// the app_data is not read.
	#[test]
	fn a_fractional_cost_in_the_nodes_announce_is_rounded_up() {
		use crate::lxmf::announce_cost_tests::propagation_announce;
		let tmp = TempDir::new("fractional_cost");
		let router = router(&tmp.path("storage"));
		let node = Identity::new(true);
		let node_hash = Destination::hash_from_name_and_identity("lxmf.propagation", Some(&node));
		let app_data = propagation_announce(vec![Value::F64(22.5), Value::F64(8.3), Value::F64(23.2)]);
		Identity::remember_destination(&node_hash, &node.get_public_key().unwrap(), Some(app_data)).unwrap();
		let mut r = router.lock().unwrap();
		r.outbound_propagation_node = Some(node_hash);
		assert_eq!(r.get_outbound_propagation_cost(), Some(22.5));
	}

	/// The router stamps a carried upload at the carrier's cost: the message
	/// it hands over ends in a stamp worth that much.
	#[test]
	fn a_carried_upload_is_stamped_at_the_carriers_cost() {
		let tmp = TempDir::new("stamp");
		let router = router(&tmp.path("storage"));
		let node = FakeNode::ending(vec![CarriedUpload::Held], vec![]);
		let node_hash = vec![0xB0; 16];
		{
			let mut r = router.lock().unwrap();
			r.set_propagation_carrier(Some(node.carrier_at(&node_hash, 6.0)));
			r.set_outbound_propagation_node(node_hash.clone()).expect("node");
		}
		let (message, _) = propagated_to(&Identity::new(true));
		router.lock().unwrap().handle_outbound(Arc::new(Mutex::new(message)));
		wait_until("the upload", || !node.uploads().is_empty());
		let upload = node.uploads().remove(0);
		let stamped = match read_value(&mut upload.as_slice()).unwrap() {
			Value::Array(parts) => match &parts[1] {
				Value::Array(datas) => match &datas[0] {
					Value::Binary(data) => data.clone(),
					other => panic!("{other:?}"),
				},
				other => panic!("{other:?}"),
			},
			other => panic!("{other:?}"),
		};
		let worth = crate::lx_stamper::validate_pn_stamp(&stamped, 6.0).map(|(_, _, value, _)| value);
		assert!(worth.is_some_and(|w| w >= 6.0), "stamped at the carrier's 6: {worth:?}");
	}

	/// A carrier reaches one node: with another outbound propagation node
	/// the router does not use it, and that node's traffic never goes on it.
	#[test]
	fn a_carrier_serves_only_its_own_node() {
		let tmp = TempDir::new("other_node");
		let router = router(&tmp.path("storage"));
		let node = FakeNode::ending(vec![], vec![Some(Value::Array(vec![]))]);
		let mut r = router.lock().unwrap();
		r.set_propagation_carrier(Some(node.carrier(&[0xAE; 16])));
		r.set_outbound_propagation_node(vec![0xAF; 16]).expect("another node");
		assert!(r.carrier().is_none());
		r.request_messages_from_propagation_node(Identity::new(true), None);
		drop(r);
		std::thread::sleep(Duration::from_millis(50));
		assert!(node.gets().is_empty() && node.uploads().is_empty(), "nothing went on the carrier");
		let mut r = router.lock().unwrap();
		r.set_outbound_propagation_node(vec![0xAE; 16]).expect("its node");
		assert!(r.carrier().is_some(), "used again once its node is the outbound one");
		r.set_propagation_carrier(None);
		assert!(r.carrier().is_none() && r.outbound_propagation_carrier.is_none(), "and removed with None");
	}
}
