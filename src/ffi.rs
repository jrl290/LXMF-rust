//! FFI support module for LXMF.
//!
//! Builds on the handle registry in `reticulum_rust::ffi` to expose
//! LXMRouter and LXMessage operations through opaque handles.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use once_cell::sync::Lazy;
use reticulum_rust::destination::Destination;
use reticulum_rust::ffi::{
    destroy_handle, get_handle, store_handle,
};
use reticulum_rust::identity::Identity;
use reticulum_rust::transport::Transport;
use rmpv::Value;

use crate::lx_message::LXMessage;
use crate::lxm_router::{CarrierDone, LXMRouter, PropagationCarrier};

// ---------------------------------------------------------------------------
// LXMF propagation over the app's rfed.link (RFed-spec/Link.md)
// ---------------------------------------------------------------------------

/// The paths an RFed node of protocol version 2 takes a client's propagation
/// operations on, on its `rfed.link`.
pub const RFED_PROPAGATION_UPLOAD_PATH: &str = "/propagation/upload";
pub const RFED_PROPAGATION_GET_PATH: &str = "/propagation/get";

/// The app's side of a propagation carrier: send `data` (msgpack) as a
/// request on `path` over its `rfed.link` to the node, then answer with
/// `propagation_carrier_complete(token, ...)`. Called on a thread of its own.
pub type CarrierAsk = Arc<dyn Fn(u64, &str, &[u8]) + Send + Sync>;

/// Carrier requests the app has not answered yet, by token.
static CARRIER_PENDING: Lazy<Mutex<HashMap<u64, CarrierDone>>> = Lazy::new(|| Mutex::new(HashMap::new()));
static CARRIER_NEXT_TOKEN: AtomicU64 = AtomicU64::new(1);

/// What an RFed node's announce says (RFed SPEC §12): `[node_name,
/// channel_stamp_cost, protocol_version, propagation_stamp_cost,
/// propagation_transfer_limit_kb]`. A version-1 node sends the first three.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RfedNodeAnnounce {
    pub protocol_version: u64,
    pub propagation_stamp_cost: Option<u32>,
}

/// Read an RFed node's announce app_data (`RfedNodeAnnounce`). A reader takes
/// the positions it knows and ignores the rest.
pub fn rfed_node_announce(app_data: &[u8]) -> Option<RfedNodeAnnounce> {
    let items = match rmpv::decode::read_value(&mut std::io::Cursor::new(app_data)).ok()? {
        Value::Array(items) => items,
        _ => return None,
    };
    Some(RfedNodeAnnounce {
        protocol_version: items.get(2).and_then(Value::as_u64).unwrap_or(0),
        propagation_stamp_cost: items.get(3).and_then(Value::as_u64).map(|cost| cost as u32),
    })
}

/// The announce Transport holds for an RFed node's `rfed.link` (or
/// `rfed.node`) destination.
pub fn recall_rfed_node_announce(dest_hash: &[u8]) -> Option<RfedNodeAnnounce> {
    Identity::recall_app_data(dest_hash).and_then(|app_data| rfed_node_announce(&app_data))
}

/// The propagation stamp cost the RFed node behind `rfed_link_hash` takes the
/// propagation operations on its rfed.link with (protocol version 2, with a
/// propagation stamp cost). `None` otherwise: the router links to its
/// `lxmf.propagation` as before.
fn rfed_carrier_cost(rfed_link_hash: &[u8]) -> Option<u32> {
    let announce = recall_rfed_node_announce(rfed_link_hash)?;
    if announce.protocol_version < 2 {
        return None;
    }
    announce.propagation_stamp_cost
}

/// A carrier to `node` whose requests go to `ask`, each on a thread of its
/// own, never under the router's lock; the app answers with
/// `propagation_carrier_complete`.
fn rfed_carrier(node: Vec<u8>, ask: CarrierAsk, stamp_cost: u32) -> PropagationCarrier {
    PropagationCarrier {
        node,
        request: Arc::new(move |path: &str, data: Vec<u8>, done: CarrierDone| {
            let token = CARRIER_NEXT_TOKEN.fetch_add(1, Ordering::Relaxed);
            CARRIER_PENDING.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).insert(token, done);
            let ask = ask.clone();
            let path = path.to_string();
            std::thread::spawn(move || ask(token, &path, &data));
        }),
        upload_path: RFED_PROPAGATION_UPLOAD_PATH.into(),
        get_path: RFED_PROPAGATION_GET_PATH.into(),
        stamp_cost,
    }
}

/// Install the router's propagation carrier to the RFed node behind
/// `rfed_link_hash` when that node takes the propagation operations on its
/// rfed.link, and remove a carrier to that node otherwise (RFed-spec/Link.md:
/// a client uses those paths only with a node that announces protocol version
/// 2). A carrier to another node is left as it is, and nothing is decided for
/// a node whose identity is not known yet. The router uses the carrier while
/// its node's `lxmf.propagation` is its outbound propagation node. Returns the
/// `lxmf.propagation` hash the router's carrier reaches after the call, if any.
///
/// The app calls this for the RFed node it propagates through, whenever what
/// it decides on may have changed: when it sets its rfed.link up, and when
/// that link comes up (the path response before it carries the announce).
pub fn router_sync_rfed_carrier(router_handle: u64, rfed_link_hash: &[u8], ask: CarrierAsk) -> Result<Option<Vec<u8>>, String> {
    let router: Arc<Mutex<LXMRouter>> = get_handle(router_handle)
        .ok_or_else(|| "invalid router handle".to_string())?;
    let mut router = router.lock().map_err(|e| e.to_string())?;
    if let Some(identity) = Identity::recall(rfed_link_hash) {
        let node = Destination::hash_from_name_and_identity("lxmf.propagation", Some(&identity));
        let current = router.outbound_propagation_carrier.as_ref().map(|carrier| carrier.node.clone());
        match carrier_change(current.as_deref(), &node, rfed_carrier_cost(rfed_link_hash)) {
            CarrierChange::Install(cost) => router.set_propagation_carrier(Some(rfed_carrier(node, ask, cost))),
            CarrierChange::Remove => router.set_propagation_carrier(None),
            CarrierChange::Keep => {}
        }
    }
    Ok(router.outbound_propagation_carrier.as_ref().map(|carrier| carrier.node.clone()))
}

/// What a sync for the RFed node whose `lxmf.propagation` is `node`, which
/// announces `cost` (`rfed_carrier_cost`), does to a carrier to `current`.
#[derive(Debug, PartialEq, Eq)]
enum CarrierChange {
    /// The node takes the propagation on its rfed.link: carry it there.
    Install(u32),
    /// It does not, and the carrier reaches it: remove the carrier.
    Remove,
    /// It does not, and the carrier reaches another node, or there is none.
    Keep,
}

fn carrier_change(current: Option<&[u8]>, node: &[u8], cost: Option<u32>) -> CarrierChange {
    match cost {
        Some(cost) => CarrierChange::Install(cost),
        None if current == Some(node) => CarrierChange::Remove,
        None => CarrierChange::Keep,
    }
}

/// The app's answer to carrier request `token`: the node's response
/// (msgpack), or `None` when the request failed. Returns false for a token
/// that is not waiting (answered already, or never asked).
pub fn propagation_carrier_complete(token: u64, response: Option<Vec<u8>>) -> bool {
    let done = CARRIER_PENDING.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).remove(&token);
    match done {
        Some(done) => {
            done(response);
            true
        }
        None => false,
    }
}

// ---------------------------------------------------------------------------
// Snapshot of a received message (safe to send across FFI)
// ---------------------------------------------------------------------------

/// A plain-data snapshot of an inbound `LXMessage`, suitable for marshalling
/// across the FFI boundary without requiring a handle or mutex.
#[derive(Debug, Clone)]
pub struct ReceivedMessage {
    pub hash: Vec<u8>,
    pub source_hash: Vec<u8>,
    pub destination_hash: Vec<u8>,
    pub title: String,
    pub content: String,
    pub timestamp: f64,
    pub signature_validated: bool,
    /// Why the signature is not validated: 0 validated, 1 source unknown (no
    /// key for the source yet), 2 signature invalid (`LXMessage::SOURCE_UNKNOWN`
    /// / `SIGNATURE_INVALID`). DISPLAY_NAMES.md §5.2 treats the last two
    /// differently, so a bool is not enough.
    pub unverified_reason: u8,
    pub attachments: Vec<(String, Vec<u8>)>,
    pub rssi: Option<f64>,
    pub snr: Option<f64>,
    pub q: Option<f64>,

    /// The raw msgpack-encoded LXMF fields map.
    /// Consumers deserialize and interpret application-level fields themselves.
    pub fields_raw: Vec<u8>,
}

impl ReceivedMessage {
    /// Build a snapshot from a borrowed `LXMessage`.
    pub fn from_lxmessage(msg: &LXMessage) -> Self {
        let attachments = msg.get_file_attachments();

        // Serialize the fields map to msgpack bytes for passthrough.
        let fields_raw = {
            let mut buf = Vec::new();
            rmpv::encode::write_value(&mut buf, msg.get_fields())
                .unwrap_or_default();
            buf
        };

        ReceivedMessage {
            hash: msg.hash.clone().unwrap_or_default(),
            source_hash: msg.source_hash.clone(),
            destination_hash: msg.destination_hash.clone(),
            title: msg.title_as_string().unwrap_or_default(),
            content: msg.content_as_string().unwrap_or_default(),
            timestamp: msg.timestamp.unwrap_or(0.0),
            signature_validated: msg.signature_validated,
            unverified_reason: if msg.signature_validated {
                0
            } else {
                // Unpack always names the reason; were it missing, "invalid"
                // is the answer that never lets a name through.
                msg.unverified_reason.unwrap_or(LXMessage::SIGNATURE_INVALID)
            },
            attachments,
            rssi: msg.rssi,
            snr: msg.snr,
            q: msg.q,
            fields_raw,
        }
    }
}

// ---------------------------------------------------------------------------
// LXMRouter
// ---------------------------------------------------------------------------

/// Create an `LXMRouter` with sensible defaults for a mobile chat client.
///
/// `identity_handle` – handle to a previously created `Identity`.
/// `storage_path`    – base directory for LXMF state (e.g. app internal storage).
///
/// Returns a handle to the `Arc<Mutex<LXMRouter>>`.
pub fn router_create(
    identity_handle: u64,
    storage_path: &str,
) -> Result<u64, String> {
    let id: Identity = get_handle(identity_handle)
        .ok_or_else(|| "invalid identity handle".to_string())?;

    let router = LXMRouter::new(
        Some(id),
        storage_path.to_string(),
        None,            // autopeer
        None,            // autopeer_maxdepth
        None,            // propagation_limit
        Some(1_000_000.0), // delivery_limit — no practical cap on mobile
        None,            // sync_limit
        false,           // enforce_ratchets
        false,           // enforce_stamps
        Vec::new(),      // static_peers
        None,            // max_peers
        false,           // from_static_only
        0,               // sync_strategy
        0,               // propagation_cost
        0,               // propagation_cost_flexibility
        0,               // peering_cost
        0,               // max_peering_cost
        None,            // name
    )?;

    Ok(store_handle(router))
}

/// Register an identity for receiving messages.
///
/// `display_name` is the initial Message Display Name (DISPLAY_NAMES.md
/// §4.1): sent inside messages by the name-ledger rule, never announced.
/// The Announce Display Name starts empty (`router_set_announce_display_name`).
///
/// Returns a handle to the `Destination` that was created (the delivery
/// destination hash, useful for announcing).
pub fn router_register_delivery(
    router_handle: u64,
    identity_handle: u64,
    display_name: Option<&str>,
    stamp_cost: Option<u32>,
) -> Result<u64, String> {
    let router: Arc<Mutex<LXMRouter>> = get_handle(router_handle)
        .ok_or_else(|| "invalid router handle".to_string())?;
    let id: Identity = get_handle(identity_handle)
        .ok_or_else(|| "invalid identity handle".to_string())?;

    let dest = router
        .lock()
        .map_err(|e| e.to_string())?
        .register_delivery_identity(id, display_name.map(|s| s.to_string()), stamp_cost)?;

    Ok(store_handle(dest))
}

/// Retichat iOS only (A29): mirror the router's delivery ratchet files into
/// `dir` (`None` stops). See `LXMRouter::set_ratchets_mirror_dir`.
pub fn router_set_ratchets_mirror_dir(router_handle: u64, dir: Option<&str>) -> Result<(), String> {
    let router: Arc<Mutex<LXMRouter>> = get_handle(router_handle)
        .ok_or_else(|| "invalid router handle".to_string())?;
    router.lock().map_err(|e| e.to_string())?.set_ratchets_mirror_dir(dir.map(|d| d.to_string()));
    Ok(())
}

/// Retichat iOS Notification Service Extension only (A29): make the router's
/// delivery ratchets read-only. See `LXMRouter::set_ratchets_frozen`.
pub fn router_set_ratchets_frozen(router_handle: u64, frozen: bool) -> Result<(), String> {
    let router: Arc<Mutex<LXMRouter>> = get_handle(router_handle)
        .ok_or_else(|| "invalid router handle".to_string())?;
    router.lock().map_err(|e| e.to_string())?.set_ratchets_frozen(frozen);
    Ok(())
}

/// DISPLAY_NAMES.md §4.1: set the router's Message Display Name at runtime.
/// `None` or a name that cleans to nothing clears it. Returns the cleaned name.
pub fn router_set_message_display_name(router_handle: u64, name: Option<&str>) -> Result<Option<String>, String> {
    let router: Arc<Mutex<LXMRouter>> = get_handle(router_handle)
        .ok_or_else(|| "invalid router handle".to_string())?;
    let stored = router.lock().map_err(|e| e.to_string())?.set_message_display_name(name);
    Ok(stored)
}

/// DISPLAY_NAMES.md §2.2: set the router's Announce Display Name at runtime
/// and refresh every delivery destination's announce app_data. Returns the
/// cleaned name (`None` for none, including "Anonymous Peer").
pub fn router_set_announce_display_name(router_handle: u64, name: Option<&str>) -> Result<Option<String>, String> {
    let router: Arc<Mutex<LXMRouter>> = get_handle(router_handle)
        .ok_or_else(|| "invalid router handle".to_string())?;
    let stored = router.lock().map_err(|e| e.to_string())?.set_announce_display_name(name);
    Ok(stored)
}

/// Put `dest_hash` in Transport's auto-announce set (see
/// `reticulum_rust::ffi::transport_publish_destination`). When it is a delivery
/// destination of the process's LXMF router, the published announces carry
/// the router's app_data — `[announce_name | nil, stamp_cost]` — which the
/// router keeps current when the Announce Display Name or the stamp cost
/// changes (DISPLAY_NAMES.md §2.2). Any other destination is published with
/// its own configured app_data, as before.
pub fn publish_destination(dest_hash: &[u8], refresh_secs: f64) -> Result<(), String> {
    publish_with_router_app_data(crate::lxm_router::global_router().as_deref(), dest_hash, refresh_secs)
}

/// `publish_destination` for the router behind `router_handle`
/// (`LxmfClient::publish`).
pub fn router_publish_destination(router_handle: u64, dest_hash: &[u8], refresh_secs: f64) -> Result<(), String> {
    let router: Arc<Mutex<LXMRouter>> = get_handle(router_handle)
        .ok_or_else(|| "invalid router handle".to_string())?;
    publish_with_router_app_data(Some(&router), dest_hash, refresh_secs)
}

/// Publish `dest_hash` with `router`'s announce app_data when it is one of
/// its delivery destinations. The router lock is held until the entry is in
/// Transport, so a concurrent name change (which updates the published entry
/// under the same lock) cannot fall between reading the app_data and
/// publishing it. A poisoned router lock is an error, never a silent publish
/// without the name.
pub(crate) fn publish_with_router_app_data(router: Option<&Mutex<LXMRouter>>, dest_hash: &[u8], refresh_secs: f64) -> Result<(), String> {
    let guard = match router {
        Some(router) => Some(router.lock().map_err(|e| e.to_string())?),
        None => None,
    };
    let app_data = guard.as_ref().and_then(|r| r.get_announce_app_data(dest_hash));
    reticulum_rust::ffi::transport_publish_destination(dest_hash, refresh_secs, app_data.as_deref());
    drop(guard);
    Ok(())
}

/// Register a callback that fires when an inbound message is fully received.
///
/// The callback receives a `ReceivedMessage` snapshot.  The caller keeps
/// ownership of the callback `Arc` (drop it to unregister).
pub fn router_set_delivery_callback(
    router_handle: u64,
    callback: Arc<dyn Fn(ReceivedMessage) + Send + Sync>,
) -> Result<(), String> {
    let router: Arc<Mutex<LXMRouter>> = get_handle(router_handle)
        .ok_or_else(|| "invalid router handle".to_string())?;

    let cb = callback.clone();
    router
        .lock()
        .map_err(|e| e.to_string())?
        .register_delivery_callback(Arc::new(move |msg: &LXMessage| {
            let snapshot = ReceivedMessage::from_lxmessage(msg);
            cb(snapshot);
        }));

    Ok(())
}

/// Register a callback that fires when propagation sync completes.
///
/// The callback receives the number of messages that were synced (0 means
/// the propagation node had nothing new).
pub fn router_set_sync_complete_callback(
    router_handle: u64,
    callback: Arc<dyn Fn(u32) + Send + Sync>,
) -> Result<(), String> {
    let router: Arc<Mutex<LXMRouter>> = get_handle(router_handle)
        .ok_or_else(|| "invalid router handle".to_string())?;

    router
        .lock()
        .map_err(|e| e.to_string())?
        .register_sync_complete_callback(callback);

    Ok(())
}

/// Register a callback that fires when a delivery announce is received.
///
/// The callback receives the 16-byte destination hash and the announce's
/// display name (DISPLAY_NAMES.md §5.1 `announceName`: cleaned, "Anonymous
/// Peer" and no name both `None`).
pub fn router_set_announce_callback(
    router_handle: u64,
    callback: Arc<dyn Fn(&[u8], Option<String>) + Send + Sync>,
) -> Result<(), String> {
    let router: Arc<Mutex<LXMRouter>> = get_handle(router_handle)
        .ok_or_else(|| "invalid router handle".to_string())?;

    router
        .lock()
        .map_err(|e| e.to_string())?
        .register_announce_callback(callback);

    Ok(())
}

/// Announce a delivery destination on the network.
pub fn router_announce(router_handle: u64, dest_hash: &[u8]) -> Result<(), String> {
    let router: Arc<Mutex<LXMRouter>> = get_handle(router_handle)
        .ok_or_else(|| "invalid router handle".to_string())?;

    let ok = router
        .lock()
        .map_err(|e| e.to_string())?
        .announce(dest_hash, None);
    if ok { Ok(()) } else { Err("announce failed or destination not registered".to_string()) }
}

/// Add a destination hash to the announce watch list.
/// Only announces from watched destinations are processed.
pub fn router_watch_destination(router_handle: u64, dest_hash: &[u8]) -> Result<(), String> {
    let router: Arc<Mutex<LXMRouter>> = get_handle(router_handle)
        .ok_or_else(|| "invalid router handle".to_string())?;

    router
        .lock()
        .map_err(|e| e.to_string())?
        .watch_destination(dest_hash);
    Ok(())
}

/// Remove a destination hash from the announce watch list.
pub fn router_unwatch_destination(router_handle: u64, dest_hash: &[u8]) -> Result<(), String> {
    let router: Arc<Mutex<LXMRouter>> = get_handle(router_handle)
        .ok_or_else(|| "invalid router handle".to_string())?;

    router
        .lock()
        .map_err(|e| e.to_string())?
        .unwatch_destination(dest_hash);
    Ok(())
}

pub fn router_set_delivery_filter_strangers(router_handle: u64, enabled: bool) -> Result<(), String> {
    let router: Arc<Mutex<LXMRouter>> = get_handle(router_handle)
        .ok_or_else(|| "invalid router handle".to_string())?;
    router.lock().map_err(|e| e.to_string())?.set_delivery_filter_strangers(enabled);
    Ok(())
}

pub fn router_clear_delivery_allowlist(router_handle: u64) -> Result<(), String> {
    let router: Arc<Mutex<LXMRouter>> = get_handle(router_handle)
        .ok_or_else(|| "invalid router handle".to_string())?;
    router.lock().map_err(|e| e.to_string())?.clear_delivery_allowlist();
    Ok(())
}

pub fn router_allow_delivery_identity(router_handle: u64, identity_hash: &[u8]) -> Result<(), String> {
    let router: Arc<Mutex<LXMRouter>> = get_handle(router_handle)
        .ok_or_else(|| "invalid router handle".to_string())?;
    router.lock().map_err(|e| e.to_string())?.allow_delivery_identity(identity_hash.to_vec());
    Ok(())
}

pub fn router_disallow_delivery_identity(router_handle: u64, identity_hash: &[u8]) -> Result<(), String> {
    let router: Arc<Mutex<LXMRouter>> = get_handle(router_handle)
        .ok_or_else(|| "invalid router handle".to_string())?;
    router.lock().map_err(|e| e.to_string())?.disallow_delivery_identity(identity_hash);
    Ok(())
}

/// Trigger a processing pass on outbound messages (retries, link mgmt, etc).
pub fn router_process_outbound(router_handle: u64) -> Result<(), String> {
    let router: Arc<Mutex<LXMRouter>> = get_handle(router_handle)
        .ok_or_else(|| "invalid router handle".to_string())?;

    router.lock().map_err(|e| e.to_string())?.process_outbound();
    Ok(())
}

/// Destroy a router handle.
pub fn router_destroy(router_handle: u64) -> Result<(), String> {
    // Deregister destinations from Transport first so that the next
    // router instance can re-register them with fresh callbacks.
    // Without this, `Transport::register_destination` silently skips
    // new registrations whose hash matches a stale destination left
    // behind by a previous (now destroyed) router — the stale
    // destination's packet/link callbacks hold weak refs to the dead
    // router and silently drop all inbound traffic.
    if let Some(router) = get_handle::<Arc<Mutex<LXMRouter>>>(router_handle) {
        if let Ok(mut r) = router.lock() {
            for dest_hash in r.delivery_destinations.keys() {
                Transport::deregister_destination(dest_hash);
            }
            Transport::deregister_destination(&r.propagation_destination.hash);
            if let Some(ref control) = r.control_destination {
                Transport::deregister_destination(&control.hash);
            }

            // Clear all callbacks so that Transport background threads that are
            // already in-flight (or will fire from network packets arriving after
            // shutdown) cannot call into a stale context pointer after the test
            // (or caller) has released the ctx memory.
            r.announce_callback = None;
            r.delivery_callback = None;
            r.sync_complete_callback = None;
            r.message_state_callback = None;

            // As LXMRouter.exit_handler persists its state on the way out.
            r.save_locally_delivered_transient_ids();
        }
    }
    if destroy_handle(router_handle) {
        Ok(())
    } else {
        Err("invalid router handle".to_string())
    }
}

// ---------------------------------------------------------------------------
// LXMessage (outbound)
// ---------------------------------------------------------------------------

/// Create a new outbound message.
///
/// Returns a handle to `Arc<Mutex<LXMessage>>`.
///
/// `method` values: 0 = opportunistic, 1 = direct, 2 = propagated.
///
/// `source_identity_handle` – handle to the sender's Identity (required for signing).
pub fn message_create(
    dest_hash: &[u8],
    source_hash: &[u8],
    content: &str,
    title: &str,
    method: u8,
    source_identity_handle: u64,
) -> Result<u64, String> {
    use reticulum_rust::destination::{Destination, DestinationType};

    // Kotlin now sends the raw LXMessage constant values directly
    // (OPPORTUNISTIC=0x01, DIRECT=0x02, PROPAGATED=0x03)
    let desired = method;

    // Build source Destination with the identity (needed for signing during pack)
    reticulum_rust::log(&format!(
        "message_create: looking up identity handle={}, handle_count={}",
        source_identity_handle,
        reticulum_rust::ffi::handle_count(),
    ), reticulum_rust::LOG_NOTICE, false, false);
    let source_identity: Identity = get_handle(source_identity_handle)
        .ok_or_else(|| {
            let keys = reticulum_rust::ffi::handle_keys();
            format!(
                "invalid source identity handle {} (existing handles: {:?})",
                source_identity_handle, keys,
            )
        })?;
    let source_dest = Destination::new_inbound(
        Some(source_identity),
        DestinationType::Single,
        "lxmf".to_string(),
        vec!["delivery".to_string()],
    )?;

    let msg = LXMessage::new(
        None,                                       // destination (resolved by router)
        Some(source_dest),                          // source (with identity for signing)
        Some(content.as_bytes().to_vec()),           // content
        Some(title.as_bytes().to_vec()),             // title
        None,                                       // fields
        Some(desired),                              // desired_method
        Some(dest_hash.to_vec()),                   // destination_hash
        Some(source_hash.to_vec()),                 // source_hash
        None,                                       // stamp_cost
        false,                                      // include_ticket
    )?;

    Ok(store_handle(Arc::new(Mutex::new(msg))))
}

/// Add a file attachment to an outbound message.
pub fn message_add_attachment(
    handle: u64,
    filename: &str,
    data: &[u8],
) -> Result<(), String> {
    let msg: Arc<Mutex<LXMessage>> =
        get_handle(handle).ok_or_else(|| "invalid message handle".to_string())?;
    msg.lock()
        .map_err(|e| e.to_string())?
        .add_file_attachment(filename, data.to_vec());
    Ok(())
}

/// An LXMF field key from a host integer. Keys are one byte: anything
/// outside 0..=255 is an error, never truncated (a truncated 0x1D1 would
/// alias 0xD1, FIELD_RETICHAT).
pub fn field_key(key: i64) -> Result<u8, String> {
    u8::try_from(key).map_err(|_| format!("LXMF field key {key} is outside 0..=255"))
}

/// The generic field setters never write the Retichat field whole: a str or
/// bool there would replace the map (and every entry in it, the router's
/// name included). Its entries go through `message_set_retichat_*`.
fn generic_field_key(key: u8) -> Result<u8, String> {
    if key == crate::lxmf::FIELD_RETICHAT {
        return Err(
            "field 0xD1 is the Retichat field (a map); set its entries with lxmf_message_set_retichat_string/_bool"
                .to_string(),
        );
    }
    Ok(key)
}

fn with_message(handle: u64, f: impl FnOnce(&mut LXMessage)) -> Result<(), String> {
    let msg: Arc<Mutex<LXMessage>> =
        get_handle(handle).ok_or_else(|| "invalid message handle".to_string())?;
    let mut guard = msg.lock().map_err(|e| e.to_string())?;
    f(&mut guard);
    Ok(())
}

/// Add a string-valued field to an outbound message.
///
/// `key` is an LXMF field ID (e.g. 0x08 for FIELD_THREAD); 0xD1 is refused
/// (see `message_set_retichat_string`).
/// `value` is the UTF-8 string to store.
pub fn message_add_field_string(
    handle: u64,
    key: u8,
    value: &str,
) -> Result<(), String> {
    let key = generic_field_key(key)?;
    with_message(handle, |m| m.set_field(key, rmpv::Value::String(value.into())))
}

/// Add a boolean-valued field to an outbound message. 0xD1 is refused.
pub fn message_add_field_bool(
    handle: u64,
    key: u8,
    value: bool,
) -> Result<(), String> {
    let key = generic_field_key(key)?;
    with_message(handle, |m| m.set_field(key, rmpv::Value::Boolean(value)))
}

/// Set a string entry of the Retichat field 0xD1 (DISPLAY_NAMES.md §10) on
/// an outbound message: `{0xD1: {key: str}}`, merged with the entries
/// already there. `key` must be 1..=127 (0 is the router's display name);
/// a defined group key must be a str key (every one but 8). Returns an
/// error, and changes nothing, otherwise.
pub fn message_set_retichat_string(handle: u64, key: i64, value: &str) -> Result<(), String> {
    let key = crate::retichat_field::check_app_entry(key, crate::retichat_field::EntryType::Str)?;
    with_message(handle, |m| m.set_retichat_entry(key, rmpv::Value::String(value.into())))
}

/// Set a bool entry of the Retichat field 0xD1 (§10): as
/// `message_set_retichat_string`; of the defined keys only 8
/// (`RF_GROUP_RELAY_DONE`) is a bool.
pub fn message_set_retichat_bool(handle: u64, key: i64, value: bool) -> Result<(), String> {
    let key = crate::retichat_field::check_app_entry(key, crate::retichat_field::EntryType::Bool)?;
    with_message(handle, |m| m.set_retichat_entry(key, rmpv::Value::Boolean(value)))
}

/// Make an outbound message a reaction (upstream LXMF 1.2.0
/// `FIELD_REACTION`, REACTIONS-DESIGN.md): `{0x40: {0x00: to, 0x01:
/// content}}`, both bin. `to` is the target's 32-byte LXMF hash, or in a
/// Group its 16-byte post id; `content` is the reaction, empty to remove
/// one, at most `REACTION_CONTENT_MAX` bytes. Returns an error, and changes
/// nothing, otherwise.
pub fn message_set_reaction(handle: u64, to: &[u8], content: &str) -> Result<(), String> {
    use crate::lxmf::{FIELD_REACTION, REACTION_CONTENT, REACTION_CONTENT_MAX, REACTION_TO};
    if to.len() != 32 && to.len() != 16 {
        return Err(format!("a reaction's target is 32 bytes (an LXMF hash) or 16 (a post id), not {}", to.len()));
    }
    if content.len() > REACTION_CONTENT_MAX {
        return Err(format!("a reaction is at most {REACTION_CONTENT_MAX} bytes, not {}", content.len()));
    }
    let value = rmpv::Value::Map(vec![
        (rmpv::Value::from(REACTION_TO), rmpv::Value::Binary(to.to_vec())),
        (rmpv::Value::from(REACTION_CONTENT), rmpv::Value::Binary(content.as_bytes().to_vec())),
    ]);
    with_message(handle, |m| m.set_field(FIELD_REACTION, value))
}

/// Set FIELD_IMAGE (0x06): `[image_type, data]`, the type a str ("jpg",
/// "png", "webp", no "image/" prefix, which Sideband does not show) and the
/// image a bin, as MeshChat and Sideband write a picture and show it inline
/// (a FIELD_FILE_ATTACHMENTS entry is a download there). One image per
/// message: a second call replaces the first. The type is 1 to 16 ASCII
/// letters or digits and the data is not empty; anything else is an error
/// and changes nothing.
pub fn message_set_image(handle: u64, image_type: &str, data: &[u8]) -> Result<(), String> {
    if image_type.is_empty() || image_type.len() > 16 || !image_type.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(format!("an image type is 1 to 16 ASCII letters or digits, not {image_type:?}"));
    }
    if data.is_empty() {
        return Err("an image is not empty".to_string());
    }
    let value = rmpv::Value::Array(vec![
        rmpv::Value::String(image_type.into()),
        rmpv::Value::Binary(data.to_vec()),
    ]);
    with_message(handle, |m| m.set_field(crate::lxmf::FIELD_IMAGE, value))
}

/// Clone an outbound message as a fresh PROPAGATED message, preserving all
/// application fields and attachments while resetting transport state.
pub fn message_clone_propagated(handle: u64) -> Result<u64, String> {
    let msg: Arc<Mutex<LXMessage>> =
        get_handle(handle).ok_or_else(|| "invalid message handle".to_string())?;
    let copy = msg.lock().map_err(|e| e.to_string())?.propagated_copy()?;
    Ok(store_handle(Arc::new(Mutex::new(copy))))
}

/// Submit a message to the router for sending.
pub fn message_send(router_handle: u64, msg_handle: u64) -> Result<(), String> {
    let router: Arc<Mutex<LXMRouter>> = get_handle(router_handle)
        .ok_or_else(|| "invalid router handle".to_string())?;
    let msg: Arc<Mutex<LXMessage>> =
        get_handle(msg_handle).ok_or_else(|| "invalid message handle".to_string())?;

    router.lock().map_err(|e| e.to_string())?.handle_outbound(msg);
    Ok(())
}

/// Submit a message via the top-level `AppLinks::send` pipeline.
///
/// Queues `msg_handle` on the process-wide global router.  The
/// `process_outbound` loop drives the three-tier send hierarchy via
/// [`app_links::AppLinks::send`] once the message reaches the DIRECT
/// branch.
///
/// Returns immediately; delivery outcome arrives via the message-state
/// callback registered with [`router_set_message_state_callback`].
pub fn message_send_via_app_links(msg_handle: u64) -> Result<(), String> {
    let msg: Arc<Mutex<LXMessage>> =
        get_handle(msg_handle).ok_or_else(|| "invalid message handle".to_string())?;
    let router = crate::lxm_router::global_router()
        .ok_or_else(|| "no LXMRouter registered".to_string())?;
    router
        .lock()
        .map_err(|e| e.to_string())?
        .handle_outbound(msg);
    Ok(())
}

/// Shut the whole stack down: every app-link registration and held link is
/// dropped, then Reticulum itself (`reticulum_rust::ffi::shutdown`). Both
/// registries are process-global; a host that restarts the stack in one
/// process must call this rather than the Reticulum shutdown alone.
pub fn shutdown() -> Result<(), String> {
    app_links::AppLinks::close_all();
    reticulum_rust::ffi::shutdown()
}

/// RFed SPEC §17.10: whether `dest_hash` announced itself as a distro
/// address. Hosts use it to skip the direct attempt and send propagated at
/// once; unknown destinations are not distros.
pub fn peer_is_distro(dest_hash: &[u8]) -> bool {
    crate::lxmf::peer_is_distro(dest_hash)
}

/// Forget the cached liveness winner for `dest_hash` so the next
/// [`message_send_via_app_links`] re-races interfaces.
///
/// Hosts call this on known network-state changes (iOS WiFi→cellular,
/// Android `ConnectivityManager` callbacks) where the cached iface may
/// have just gone offline.
pub fn app_links_invalidate_liveness(dest_hash: &[u8]) {
    app_links::AppLinks::invalidate_liveness(dest_hash);
}

/// Query the current state of a message.
///
/// Returns the state constant (e.g. `LXMessage::DELIVERED`).
pub fn message_get_state(handle: u64) -> Result<u8, String> {
    let msg: Arc<Mutex<LXMessage>> =
        get_handle(handle).ok_or_else(|| "invalid message handle".to_string())?;
    let guard = msg.lock().map_err(|e| e.to_string())?;
    Ok(guard.state)
}

/// Query the send progress (0.0 – 1.0).
pub fn message_get_progress(handle: u64) -> Result<f32, String> {
    let msg: Arc<Mutex<LXMessage>> =
        get_handle(handle).ok_or_else(|| "invalid message handle".to_string())?;
    let guard = msg.lock().map_err(|e| e.to_string())?;
    Ok(guard.progress as f32)
}

/// Get the message hash (after packing / sending).
pub fn message_get_hash(handle: u64) -> Result<Vec<u8>, String> {
    let msg: Arc<Mutex<LXMessage>> =
        get_handle(handle).ok_or_else(|| "invalid message handle".to_string())?;
    let guard = msg.lock().map_err(|e| e.to_string())?;
    guard.hash
        .clone()
        .ok_or_else(|| "message has no hash yet".to_string())
}

/// Destroy a message handle.
pub fn message_destroy(handle: u64) -> Result<(), String> {
    if destroy_handle(handle) {
        Ok(())
    } else {
        Err("invalid message handle".to_string())
    }
}

// ---------------------------------------------------------------------------
// Propagation node management
// ---------------------------------------------------------------------------

/// Set the outbound propagation node by destination hash (16 bytes).
pub fn router_set_propagation_node(
    router_handle: u64,
    dest_hash: &[u8],
) -> Result<(), String> {
    let router: Arc<Mutex<LXMRouter>> = get_handle(router_handle)
        .ok_or_else(|| "invalid router handle".to_string())?;

    let mut guard = router.lock().map_err(|e| e.to_string())?;
    guard.set_outbound_propagation_node(dest_hash.to_vec())
}

/// Request messages from the configured propagation node.
///
/// `identity_handle` – identity to use for authentication with the prop node.
pub fn router_request_messages(
    router_handle: u64,
    identity_handle: u64,
) -> Result<(), String> {
    let router: Arc<Mutex<LXMRouter>> = get_handle(router_handle)
        .ok_or_else(|| "invalid router handle".to_string())?;
    let id: Identity = get_handle(identity_handle)
        .ok_or_else(|| "invalid identity handle".to_string())?;

    let mut guard = router.lock().map_err(|e| e.to_string())?;
    guard.request_messages_from_propagation_node(id, None);
    Ok(())
}

/// Feed raw propagated `lxmf_data` into the router's normal client ingress
/// path. Returns `true` if the packet was accepted for local delivery or
/// duplicate tracking, `false` if it was ignored.
pub fn router_ingest_propagated_lxmf(
    router_handle: u64,
    lxmf_data: &[u8],
) -> Result<bool, String> {
    let router: Arc<Mutex<LXMRouter>> = get_handle(router_handle)
        .ok_or_else(|| "invalid router handle".to_string())?;

    let mut guard = router.lock().map_err(|e| e.to_string())?;
    Ok(guard.ingest_propagated_lxmf(lxmf_data))
}

/// Get the current propagation transfer state.
///
/// Returns one of the `PR_*` constants (e.g. PR_IDLE=0x00, PR_COMPLETE=0x07).
pub fn router_get_propagation_state(router_handle: u64) -> Result<u8, String> {
    let router: Arc<Mutex<LXMRouter>> = get_handle(router_handle)
        .ok_or_else(|| "invalid router handle".to_string())?;

    let guard = router.lock().map_err(|e| e.to_string())?;
    Ok(guard.propagation_transfer_state)
}

/// Get the current propagation transfer progress (0.0 – 1.0).
pub fn router_get_propagation_progress(router_handle: u64) -> Result<f64, String> {
    let router: Arc<Mutex<LXMRouter>> = get_handle(router_handle)
        .ok_or_else(|| "invalid router handle".to_string())?;

    let guard = router.lock().map_err(|e| e.to_string())?;
    Ok(guard.propagation_transfer_progress)
}

/// Cancel any in-progress propagation node requests.
pub fn router_cancel_propagation(router_handle: u64) -> Result<(), String> {
    let router: Arc<Mutex<LXMRouter>> = get_handle(router_handle)
        .ok_or_else(|| "invalid router handle".to_string())?;

    let mut guard = router.lock().map_err(|e| e.to_string())?;
    guard.cancel_propagation_node_requests();
    Ok(())
}

/// Return the direct-link status for a peer: 0=none, 1=pending, 2=active.
///
/// NEVER acquire the router mutex here. §6: never block the UI. §7: no
/// synchronous waits. outbound_links is a mirror of the AppLinks registry;
/// read outbound and inbound handles directly from AppLinks (lockless reads
/// on the AppLinks registry, which is never held during I/O). Locking the
/// router here causes a deadlock when the job thread holds the router lock
/// and the UI timer calls this on the main thread.
/// NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §6,§7.
pub fn router_peer_link_status(router_handle: u64, dest_hash: &[u8]) -> Result<u8, String> {
    // Validate handle is live — but do NOT lock the router.
    let _: Arc<Mutex<LXMRouter>> = get_handle(router_handle)
        .ok_or_else(|| "invalid router handle".to_string())?;
    let handle = app_links::AppLinks::get_preferred_handle(dest_hash);
    match handle {
        None => Ok(0),
        Some(h) => {
            let s = h.status();
            if s == reticulum_rust::link::STATE_ACTIVE { Ok(2) }
            else if s == reticulum_rust::link::STATE_PENDING { Ok(1) }
            else { Ok(0) }
        }
    }
}

// ---------------------------------------------------------------------------
// App links — proactive link establishment
// ---------------------------------------------------------------------------

/// Open an app link: watch + request path + establish link when available.
///
/// Returns immediately.  The link is established asynchronously via the
/// announce handler (push, no polling).
///
/// `app_name` and `aspects` describe the destination (e.g. `"lxmf"` +
/// `["delivery"]`, or `"rfed"` + `["channel"]`). Without these the router
/// cannot resolve the right identity when re-establishing the link after a
/// teardown.
pub fn router_app_link_open(
    router_handle: u64,
    dest_hash: &[u8],
    app_name: &str,
    aspects: &[&str],
) -> Result<(), String> {
    let router: Arc<Mutex<LXMRouter>> = get_handle(router_handle)
        .ok_or_else(|| "invalid router handle".to_string())?;

    router
        .lock()
        .map_err(|e| e.to_string())?
        .app_link_open(dest_hash, app_name, aspects);
    Ok(())
}

/// Open a persistent app link: watch + request path + hold an outbound link
/// open once established.
///
/// Uses the same AppLinks registry and announce-driven lifecycle as
/// [`router_app_link_open`], but keeps the outbound link in the registry so
/// non-LXMF protocols can reuse it directly.
pub fn router_app_link_open_persistent(
    router_handle: u64,
    dest_hash: &[u8],
    app_name: &str,
    aspects: &[&str],
) -> Result<(), String> {
    let router: Arc<Mutex<LXMRouter>> = get_handle(router_handle)
        .ok_or_else(|| "invalid router handle".to_string())?;

    router
        .lock()
        .map_err(|e| e.to_string())?
        .app_link_open_persistent(dest_hash, app_name, aspects);
    Ok(())
}

/// Close an app link: tear down the direct link and remove from app_links.
pub fn router_app_link_close(router_handle: u64, dest_hash: &[u8]) -> Result<(), String> {
    let router: Arc<Mutex<LXMRouter>> = get_handle(router_handle)
        .ok_or_else(|| "invalid router handle".to_string())?;

    router
        .lock()
        .map_err(|e| e.to_string())?
        .app_link_close(dest_hash);
    Ok(())
}

/// Query the current app-link status.
///
/// Returns: 0 = not tracked, 1 = path requested, 2 = link establishing,
///          3 = link active, 4 = disconnected (reconnects on next announce).
/// Returns `Err` on parameter error.
///
/// NEVER acquire the router mutex here. §6: never block the UI. §7: no
/// synchronous waits. AppLinks::status() reads from its own registry lock
/// which is never held while doing I/O; it does not need or use any router
/// state. Locking the router here causes a deadlock when the job thread
/// holds the router lock and the UI timer calls this on the main thread.
/// NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §6,§7.
pub fn router_app_link_status(router_handle: u64, dest_hash: &[u8]) -> Result<u8, String> {
    // Validate the handle is live — but do NOT lock the router.
    let _: Arc<Mutex<LXMRouter>> = get_handle(router_handle)
        .ok_or_else(|| "invalid router handle".to_string())?;
    Ok(app_links::AppLinks::status(dest_hash))
}

/// Get a clone of the LinkHandle for an app-link destination, if one is
/// currently available.  Returns `Ok(None)` if no link exists yet.
///
/// The lock is held only briefly to clone the handle — the caller can then
/// send requests on the link without blocking other router operations.
pub fn router_app_link_get_handle(
    router_handle: u64,
    dest_hash: &[u8],
) -> Result<Option<reticulum_rust::link::LinkHandle>, String> {
    let router: Arc<Mutex<LXMRouter>> = get_handle(router_handle)
        .ok_or_else(|| "invalid router handle".to_string())?;
    let guard = router.lock().map_err(|e| e.to_string())?;
    Ok(guard.app_link_get_handle(dest_hash))
}

/// Explicit deterministic re-open trigger for a registered app link.
///
/// This routes through the shared AppLinks registry so host callbacks can
/// ask for a fresh path-race/link-establish cycle without duplicating the
/// lifecycle logic above it.
pub fn router_app_link_reopen(router_handle: u64, dest_hash: &[u8]) -> Result<(), String> {
    let router: Arc<Mutex<LXMRouter>> = get_handle(router_handle)
        .ok_or_else(|| "invalid router handle".to_string())?;
    router
        .lock()
        .map_err(|e| e.to_string())?
        .app_link_reopen(dest_hash);
    Ok(())
}

/// Send a plain DATA packet via an ephemeral app-link.
///
/// Registers the destination spec needed for tier-3 destination
/// construction, then lets AppLinks own the establish/send/close cycle.
/// Delivery success/failure is reported through the supplied callbacks.
pub fn router_app_link_send(
    router_handle: u64,
    dest_hash: &[u8],
    app_name: &str,
    aspects: &[&str],
    payload: Vec<u8>,
    on_delivered: Arc<dyn Fn() + Send + Sync + 'static>,
    on_failed: Arc<dyn Fn() + Send + Sync + 'static>,
) -> Result<(), String> {
    let _: Arc<Mutex<LXMRouter>> = get_handle(router_handle)
        .ok_or_else(|| "invalid router handle".to_string())?;
    app_links::AppLinks::send_with_spec(
        dest_hash,
        app_name,
        aspects,
        payload,
        on_delivered,
        Arc::new(|| {}),
        on_failed,
    );
    Ok(())
}

/// Register an app-link reconnect handler for a non-LXMF destination aspect.
///
/// LXMF only auto-reconnects app-links that announce under `lxmf.delivery`.
/// For any other aspect (e.g. `rfed.delivery`, `rfed.channel.subscribe`,
/// `rfed.notify.register`) the caller must register one handler per aspect
/// so the router reconnects when that destination announces. Call once per
/// aspect during application startup. Legacy parent aspects `rfed.channel`
/// and `rfed.notify` are still accepted during the soft-cut transition
/// (REFACTOR.md 2026-05-17).
pub fn router_register_app_link_reconnect_handler(
    router_handle: u64,
    aspect_filter: &str,
) -> Result<(), String> {
    let router: Arc<Mutex<LXMRouter>> = get_handle(router_handle)
        .ok_or_else(|| "invalid router handle".to_string())?;
    let handler = crate::handlers::app_link_reconnect_handler(router, aspect_filter.to_string());
    reticulum_rust::transport::Transport::register_announce_handler(handler);
    Ok(())
}

/// Notify the router that the host's network reachability state has
/// changed (interface up/down, Wi-Fi ↔ cellular, VPN flipped, etc.).
///
/// Triggers ONE fresh app-link establishment attempt for every registered
/// app-link that is not currently active or already establishing.  This is
/// the only way the router will retry an offline destination — it does not
/// poll on its own.
pub fn router_app_link_network_changed(router_handle: u64) -> Result<(), String> {
    let router: Arc<Mutex<LXMRouter>> = get_handle(router_handle)
        .ok_or_else(|| "invalid router handle".to_string())?;
    router
        .lock()
        .map_err(|e| e.to_string())?
        .app_link_network_changed();
    Ok(())
}

/// Set the host lifecycle policy on the global app-link registry.
///
/// `policy` is one of:
///   * `0` — Foreground (default; full triggers active)
///   * `1` — Background (hold links; suppress network-change retries and
///     post-ACTIVE auto-retries; announces still drive establishment)
///   * `2` — Suspended (tear down all tracked links; suppress all triggers)
///
/// Returns `Err` on an unknown policy value.
pub fn router_app_link_set_policy(router_handle: u64, policy: u8) -> Result<(), String> {
    let router: Arc<Mutex<LXMRouter>> = get_handle(router_handle)
        .ok_or_else(|| "invalid router handle".to_string())?;
    let p = match policy {
        0 => app_links::LinkPolicy::Foreground,
        1 => app_links::LinkPolicy::Background,
        2 => app_links::LinkPolicy::Suspended,
        other => return Err(format!("unknown link policy {}", other)),
    };
    router
        .lock()
        .map_err(|e| e.to_string())?
        .app_link_set_policy(p);
    Ok(())
}

/// Read the current host lifecycle policy.  Returns the same encoding as
/// [`router_app_link_set_policy`].
pub fn router_app_link_policy(router_handle: u64) -> Result<u8, String> {
    let router: Arc<Mutex<LXMRouter>> = get_handle(router_handle)
        .ok_or_else(|| "invalid router handle".to_string())?;
    let p = router
        .lock()
        .map_err(|e| e.to_string())?
        .app_link_policy();
    Ok(match p {
        app_links::LinkPolicy::Foreground => 0,
        app_links::LinkPolicy::Background => 1,
        app_links::LinkPolicy::Suspended => 2,
    })
}

/// Register a callback that fires when an outbound message changes delivery state.
///
/// The callback receives the 16-byte message hash and the new state byte:
///   0x02 = SENDING, 0x04 = SENT (propagated), 0x08 = DELIVERED,
///   0xFD = REJECTED, 0xFE = CANCELLED, 0xFF = FAILED.
pub fn router_set_message_state_callback(
    router_handle: u64,
    callback: Arc<dyn Fn(&[u8], u8) + Send + Sync>,
) -> Result<(), String> {
    let router: Arc<Mutex<LXMRouter>> = get_handle(router_handle)
        .ok_or_else(|| "invalid router handle".to_string())?;

    router
        .lock()
        .map_err(|e| e.to_string())?
        .register_message_state_callback(callback);

    Ok(())
}

/// Register a callback that fires when an APP_LINK changes status.
///
/// The callback receives the destination hash and the new status byte:
///   0 = NONE, 1 = PATH_REQUESTED, 2 = ESTABLISHING,
///   3 = ACTIVE, 4 = DISCONNECTED, or the event 5 = RECOVERED (the held
///   link was STALE and heard its peer again: it is ACTIVE; 5 is never a
///   state).
///
/// Multiple callbacks may be registered.  Callbacks fire on whichever
/// thread the underlying link callback runs on (link actor thread) and
/// MUST NOT block.
pub fn router_register_app_link_status_callback(
    router_handle: u64,
    callback: app_links::AppLinkStatusCallback,
) -> Result<(), String> {
    let router: Arc<Mutex<LXMRouter>> = get_handle(router_handle)
        .ok_or_else(|| "invalid router handle".to_string())?;
    router
        .lock()
        .map_err(|e| e.to_string())?
        .register_app_link_status_callback(callback);
    Ok(())
}

/// Register a callback that fires for DATA packets received on an APP_LINK.
///
/// The callback is bound to the persistent link tracked for `dest_hash`. If
/// the link is already ACTIVE, the callback is attached immediately; if the
/// link reconnects later, the callback is reattached on the next ACTIVE
/// transition.
pub fn router_register_app_link_packet_callback(
    router_handle: u64,
    dest_hash: &[u8],
    callback: Arc<dyn Fn(&[u8]) + Send + Sync>,
) -> Result<(), String> {
    let router: Arc<Mutex<LXMRouter>> = get_handle(router_handle)
        .ok_or_else(|| "invalid router handle".to_string())?;
    router
        .lock()
        .map_err(|e| e.to_string())?
        .register_app_link_packet_callback(dest_hash, callback);
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lx_message::LXMessage;
    use reticulum_rust::destination::{Destination, DestinationType};
    use reticulum_rust::ffi::store_handle;
    use reticulum_rust::identity::Identity;

    /// Build a minimal outbound LXMessage handle, no network required.
    fn make_msg_handle() -> u64 {
        let src_identity = Identity::new(true);
        let dst_identity = Identity::new(true);

        let source = Destination::new_inbound(
            Some(src_identity),
            DestinationType::Single,
            "lxmf".to_string(),
            vec!["delivery".to_string()],
        )
        .expect("source dest");

        let dest = Destination::new_outbound(
            Some(dst_identity),
            DestinationType::Single,
            "lxmf".to_string(),
            vec!["delivery".to_string()],
        )
        .expect("dest dest");

        let dest_hash = dest.hash.clone();
        let src_hash = source.hash.clone();

        let msg = LXMessage::new(
            Some(dest),
            Some(source),
            Some(b"hello world".to_vec()),
            Some(b"test".to_vec()),
            None,
            Some(LXMessage::PROPAGATED),
            Some(dest_hash),
            Some(src_hash),
            None,
            false,
        )
        .expect("LXMessage::new");

        store_handle(Arc::new(Mutex::new(msg)))
    }

    /// REGRESSION GUARD: message_get_hash returns Err before pack().
    ///
    /// The hash is only computed during pack(), which runs synchronously inside
    /// handle_outbound() (i.e. sendMessage() in the FFI).  Calling
    /// message_get_hash before sendMessage returns `Err("message has no hash yet")`.
    ///
    /// In Swift / iOS this means messageHash(msgHandle) returns nil and the guard
    /// exits, silently swallowing the send with no UI bubble.  The fix is to call
    /// sendMessage() first, then read the hash.
    ///
    /// If this test is broken (hash becomes available before pack), the ordering
    /// constraint no longer matters — update the Swift call sites accordingly.
    #[test]
    fn message_get_hash_before_pack_is_err() {
        let handle = make_msg_handle();

        let result = message_get_hash(handle);
        assert!(
            result.is_err(),
            "message_get_hash must return Err before pack() runs — \
             Swift callers must call sendMessage() first, then read the hash. \
             Got: {:?}",
            result
        );
        assert_eq!(
            result.unwrap_err(),
            "message has no hash yet",
            "error string must be 'message has no hash yet'"
        );

        destroy_handle(handle);
    }

    /// REGRESSION GUARD: message_get_hash returns Ok after pack().
    ///
    /// pack() is called synchronously from handle_outbound() / sendMessage().
    /// After sendMessage() returns the hash is guaranteed to be set.
    /// If this test fails, pack() has stopped writing the hash field.
    #[test]
    fn message_get_hash_after_pack_is_ok() {
        let handle = make_msg_handle();

        // Simulate what handle_outbound() does: call pack() directly.
        {
            let msg: Arc<Mutex<LXMessage>> = get_handle(handle).unwrap();
            msg.lock().unwrap().pack(false).expect("pack");
        }

        let result = message_get_hash(handle);
        assert!(
            result.is_ok(),
            "message_get_hash must return Ok after pack() — got: {:?}",
            result
        );
        assert!(
            !result.unwrap().is_empty(),
            "hash returned by message_get_hash must be non-empty"
        );

        destroy_handle(handle);
    }

    /// REGRESSION GUARD: message_get_hash matches the internal LXMessage.hash field.
    ///
    /// Ensures message_get_hash is reading the correct field and not truncating
    /// or otherwise corrupting the bytes.
    #[test]
    fn message_get_hash_matches_internal_hash_field() {
        let handle = make_msg_handle();

        {
            let msg: Arc<Mutex<LXMessage>> = get_handle(handle).unwrap();
            msg.lock().unwrap().pack(false).expect("pack");
        }

        let via_fn = message_get_hash(handle).expect("hash must be available after pack");

        let via_field: Vec<u8> = {
            let msg: Arc<Mutex<LXMessage>> = get_handle(handle).unwrap();
            let guard = msg.lock().unwrap();
            guard.hash.clone().expect("LXMessage.hash must be Some after pack")
        };

        assert_eq!(
            via_fn, via_field,
            "message_get_hash must return the same bytes as LXMessage.hash"
        );

        destroy_handle(handle);
    }

    /// REGRESSION GUARD: two separate messages produce distinct hashes.
    ///
    /// Each LXMF message includes a unique timestamp, so hash collisions between
    /// independently created messages are not expected.  A collision would cause
    /// the second message to overwrite the first in the pendingOutbound dict,
    /// losing its state-callback tracking.
    #[test]
    fn distinct_messages_have_distinct_hashes() {
        let h1 = make_msg_handle();
        let h2 = make_msg_handle();

        for h in [h1, h2] {
            let msg: Arc<Mutex<LXMessage>> = get_handle(h).unwrap();
            msg.lock().unwrap().pack(false).expect("pack");
        }

        let hash1 = message_get_hash(h1).unwrap();
        let hash2 = message_get_hash(h2).unwrap();

        assert_ne!(
            hash1, hash2,
            "two independently created messages must have distinct hashes"
        );

        destroy_handle(h1);
        destroy_handle(h2);
    }
}

#[cfg(test)]
mod field_key_tests {
    use super::field_key;

    /// A host key above 0xFF must never alias a one-byte key.
    #[test]
    fn keys_outside_one_byte_are_rejected_not_truncated() {
        assert_eq!(field_key(0), Ok(0));
        assert_eq!(field_key(0xD1), Ok(0xD1));
        assert_eq!(field_key(0xFF), Ok(0xFF));
        assert!(field_key(0x1D1).is_err(), "0x1D1 must not become 0xD1");
        assert!(field_key(0x100).is_err());
        assert!(field_key(-1).is_err());
        assert!(field_key(-47).is_err(), "-47 as u8 is 0xD1");
    }
}

#[cfg(test)]
mod retichat_field_setter_tests {
    use super::*;
    use reticulum_rust::destination::{Destination, DestinationType};

    fn message_handle() -> (u64, Arc<Mutex<LXMessage>>) {
        let dest = |inbound: bool| {
            let identity = Some(Identity::new(true));
            let aspects = vec!["delivery".to_string()];
            if inbound {
                Destination::new_inbound(identity, DestinationType::Single, "lxmf".into(), aspects).unwrap()
            } else {
                Destination::new_outbound(identity, DestinationType::Single, "lxmf".into(), aspects).unwrap()
            }
        };
        let msg = LXMessage::new(
            Some(dest(false)), Some(dest(true)), Some(b"hi".to_vec()), Some(Vec::new()), None,
            Some(LXMessage::DIRECT), None, None, None, false,
        )
        .unwrap();
        let arc = Arc::new(Mutex::new(msg));
        (store_handle(arc.clone()), arc)
    }

    fn fields_bytes(arc: &Arc<Mutex<LXMessage>>) -> Vec<u8> {
        let mut buf = Vec::new();
        rmpv::encode::write_value(&mut buf, &arc.lock().unwrap().fields).unwrap();
        buf
    }

    /// §10: entries merge into one `{0xD1: {...}}` map, keys one byte, in
    /// ascending order; key 0 and keys outside 1..=127 are refused and
    /// change nothing.
    #[test]
    fn retichat_setters_build_the_map() {
        let (handle, arc) = message_handle();
        message_set_retichat_bool(handle, 8, true).unwrap();
        message_set_retichat_string(handle, 1, "g").unwrap();
        assert_eq!(fields_bytes(&arc), vec![0x81, 0xcc, 0xd1, 0x82, 0x01, 0xa1, b'g', 0x08, 0xc3]);

        for key in [0i64, 128, -1, 0x101, 0xD1] {
            assert!(message_set_retichat_string(handle, key, "x").is_err(), "key {key}");
            assert!(message_set_retichat_bool(handle, key, true).is_err(), "key {key}");
        }
        assert!(message_set_retichat_bool(handle, 1, true).is_err(), "group id is a str");
        assert!(message_set_retichat_string(handle, 8, "x").is_err(), "relay done is a bool");
        message_set_retichat_string(handle, 127, "top").unwrap();
        message_set_retichat_bool(handle, 42, false).unwrap();
        assert_eq!(
            fields_bytes(&arc),
            vec![0x81, 0xcc, 0xd1, 0x84, 0x01, 0xa1, b'g', 0x08, 0xc3, 0x2a, 0xc2, 0x7f, 0xa3, b't', b'o', b'p']
        );
        assert!(message_set_retichat_string(0, 1, "x").is_err(), "invalid handle");
    }

    /// The generic setters cannot replace the Retichat map with a scalar.
    #[test]
    fn generic_setters_refuse_the_retichat_field() {
        let (handle, arc) = message_handle();
        message_set_retichat_string(handle, 3, "n").unwrap();
        let before = fields_bytes(&arc);
        assert!(message_add_field_string(handle, 0xD1, "x").is_err());
        assert!(message_add_field_bool(handle, 0xD1, true).is_err());
        assert_eq!(fields_bytes(&arc), before);
        message_add_field_string(handle, 0xA0, "g").unwrap();
        message_add_field_bool(handle, 0xA7, true).unwrap();
        let fields = arc.lock().unwrap().fields.clone();
        assert_eq!(crate::retichat_field::top_level(&fields, 0xA0), Some(&rmpv::Value::String("g".into())));
        assert_eq!(crate::retichat_field::top_level(&fields, 0xA7), Some(&rmpv::Value::Boolean(true)));
    }

    /// Upstream LXMF 1.2.0's reaction: `{0x40: {0x00: bin to, 0x01: bin
    /// content}}`, as Columba writes it; a wrong-sized target or an
    /// over-long reaction is refused and changes nothing.
    #[test]
    fn the_reaction_setter_writes_the_upstream_form() {
        let (handle, arc) = message_handle();
        let hash = [0xABu8; 32];
        message_set_reaction(handle, &hash, "👍").unwrap();
        let mut want = vec![0x81, 0x40, 0x82, 0x00, 0xc4, 32];
        want.extend_from_slice(&hash);
        want.extend_from_slice(&[0x01, 0xc4, 4, 0xf0, 0x9f, 0x91, 0x8d]);
        assert_eq!(fields_bytes(&arc), want);

        for to in [&[0u8; 0][..], &[0u8; 15], &[0u8; 33]] {
            assert!(message_set_reaction(handle, to, "x").is_err(), "{} bytes", to.len());
        }
        assert!(message_set_reaction(handle, &hash, &"a".repeat(65)).is_err(), "over 64 bytes");
        assert_eq!(fields_bytes(&arc), want, "refusals change nothing");

        message_set_reaction(handle, &[7u8; 16], "").unwrap();
        assert_eq!(fields_bytes(&arc), [&[0x81, 0x40, 0x82, 0x00, 0xc4, 16][..], &[7u8; 16], &[0x01, 0xc4, 0]].concat(),
            "a post id, and an empty reaction (a removal)");
        message_set_reaction(handle, &hash, &"a".repeat(64)).unwrap();
        assert!(message_set_reaction(0, &hash, "x").is_err(), "invalid handle");
    }

    /// FIELD_IMAGE as MeshChat and Sideband write it, `{0x06: [str type, bin
    /// data]}`, beside a file attachment; one image, a second call replacing
    /// it; a type with "image/" or not ASCII, or no data, refused.
    #[test]
    fn the_image_setter_writes_what_meshchat_writes() {
        let (handle, arc) = message_handle();
        message_set_image(handle, "jpg", &[1, 2, 3]).unwrap();
        assert_eq!(fields_bytes(&arc), [0x81, 0x06, 0x92, 0xa3, b'j', b'p', b'g', 0xc4, 3, 1, 2, 3]);

        message_add_attachment(handle, "a.txt", &[9]).unwrap();
        message_set_image(handle, "webp", &[4]).unwrap();
        assert_eq!(fields_bytes(&arc), [
            &[0x82, 0x06, 0x92, 0xa4][..], b"webp", &[0xc4, 1, 4],
            &[0x05, 0x91, 0x92, 0xa5], b"a.txt", &[0xc4, 1, 9],
        ].concat(), "replaced in place, the attachment kept");

        let before = fields_bytes(&arc);
        for bad in ["", "image/png", "pñg", "abcdefghijklmnopq", "j g"] {
            assert!(message_set_image(handle, bad, &[1]).is_err(), "{bad:?}");
        }
        assert!(message_set_image(handle, "png", &[]).is_err(), "no data");
        assert!(message_set_image(0, "png", &[1]).is_err(), "invalid handle");
        assert_eq!(fields_bytes(&arc), before, "refusals change nothing");
    }
}

#[cfg(test)]
mod rfed_carrier_tests {
    use super::*;

    fn app_data(items: Vec<Value>) -> Vec<u8> {
        let mut out = Vec::new();
        rmpv::encode::write_value(&mut out, &Value::Array(items)).unwrap();
        out
    }

    /// RFed SPEC §12: a version-2 node appends its propagation terms; a
    /// version-1 node sends three elements and takes no propagation paths.
    #[test]
    fn the_node_announce_says_whether_its_rfed_link_carries_propagation() {
        let v2 = app_data(vec![Value::Binary(b"node".to_vec()), Value::from(8), Value::from(2), Value::from(16), Value::from(256)]);
        assert_eq!(rfed_node_announce(&v2), Some(RfedNodeAnnounce { protocol_version: 2, propagation_stamp_cost: Some(16) }));

        let v2_no_propagation = app_data(vec![Value::Binary(b"node".to_vec()), Value::Nil, Value::from(2), Value::Nil, Value::Nil]);
        assert_eq!(rfed_node_announce(&v2_no_propagation), Some(RfedNodeAnnounce { protocol_version: 2, propagation_stamp_cost: None }));

        let v1 = app_data(vec![Value::Binary(b"old".to_vec()), Value::from(8), Value::from(1)]);
        assert_eq!(rfed_node_announce(&v1), Some(RfedNodeAnnounce { protocol_version: 1, propagation_stamp_cost: None }));

        assert_eq!(rfed_node_announce(b"\xc1"), None);
    }

    /// A node of version 2 is carried; a node that is not loses only a carrier
    /// to itself, never one to another node (an app links to the RFed node it
    /// propagates through and to the nodes its channels live on).
    #[test]
    fn a_sync_for_one_node_never_removes_a_carrier_to_another() {
        let (ours, theirs) = (vec![0x01; 16], vec![0x02; 16]);
        assert_eq!(carrier_change(None, &ours, Some(16)), CarrierChange::Install(16));
        assert_eq!(carrier_change(Some(&theirs), &ours, Some(16)), CarrierChange::Install(16));
        assert_eq!(carrier_change(Some(&ours), &ours, None), CarrierChange::Remove);
        assert_eq!(carrier_change(Some(&ours), &theirs, None), CarrierChange::Keep, "a version-1 channel node");
        assert_eq!(carrier_change(None, &ours, None), CarrierChange::Keep);
    }

    /// Each carrier request goes to the app with a token, off the caller's
    /// thread, and the app's answer reaches the router once.
    #[test]
    fn a_carrier_request_is_answered_by_its_token() {
        let asked: Arc<Mutex<Vec<(u64, String, Vec<u8>)>>> = Arc::new(Mutex::new(Vec::new()));
        let record = asked.clone();
        let carrier = rfed_carrier(vec![0x11; 16], Arc::new(move |token, path: &str, data: &[u8]| {
            record.lock().unwrap().push((token, path.to_string(), data.to_vec()));
        }), 16);
        assert_eq!(carrier.node, vec![0x11; 16]);
        assert_eq!(carrier.upload_path, "/propagation/upload");
        assert_eq!(carrier.get_path, "/propagation/get");
        assert_eq!(carrier.stamp_cost, 16);

        let (tx, rx) = std::sync::mpsc::channel();
        (carrier.request)("/propagation/get", vec![0x92, 0xc0, 0xc0], Box::new(move |response| tx.send(response).unwrap()));
        let started = std::time::Instant::now();
        while asked.lock().unwrap().is_empty() {
            assert!(started.elapsed().as_secs() < 5, "the app was asked");
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        let (token, path, data) = asked.lock().unwrap()[0].clone();
        assert_eq!((path.as_str(), data.as_slice()), ("/propagation/get", [0x92u8, 0xc0, 0xc0].as_slice()));
        assert!(propagation_carrier_complete(token, Some(vec![0xc3])));
        assert_eq!(rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap(), Some(vec![0xc3]));
        assert!(!propagation_carrier_complete(token, None), "answered once");
    }
}
