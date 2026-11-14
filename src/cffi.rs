//! Universal C FFI for the LXMF client.
//!
//! This is the **single, authoritative** C interface for any language bridge
//! (Swift, Kotlin, Python, C#, etc.).  Every function hides protocol internals
//! — ratchets, signing, hash truncation, proofs — so the caller only deals
//! with high-level operations: start, send, sync, shutdown.
//!
//! # Naming convention
//!
//! | Prefix             | Scope                    |
//! |--------------------|--------------------------|
//! | `lxmf_client_*`    | client-handle operations |
//! | `lxmf_message_*`   | message-handle operations|
//! | `lxmf_*`           | library-level helpers    |
//!
//! # Handle convention
//!
//! Opaque `u64` handles.  `0` = error (check [`lxmf_last_error`]).

use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::sync::{Arc, Mutex};

use reticulum_rust::ffi::{destroy_handle, get_handle, store_handle};

use crate::client::{ClientCallbacks, ClientConfig, LxmfClient};
use crate::ffi as lxmf;
use crate::ffi::ReceivedMessage;

// =========================================================================
// Internal helpers
// =========================================================================

/// Wrapper so raw `*mut c_void` can be sent across threads.
/// The C caller is responsible for thread-safety of the pointed-to object.
struct SendPtr(*mut std::ffi::c_void);
unsafe impl Send for SendPtr {}
unsafe impl Sync for SendPtr {}
impl SendPtr {
    fn ptr(&self) -> *mut std::ffi::c_void {
        self.0
    }
}

unsafe fn cstr_to_string(ptr: *const c_char) -> String {
    if ptr.is_null() {
        return String::new();
    }
    CStr::from_ptr(ptr).to_string_lossy().into_owned()
}

fn string_to_cstr(s: &str) -> *mut c_char {
    CString::new(s).unwrap_or_default().into_raw()
}

fn parse_aspect_spec(aspects: &str) -> Vec<&str> {
    aspects
        .split(|c| c == '.' || c == ',')
        .map(str::trim)
        .filter(|segment| !segment.is_empty())
        .collect()
}

fn set_error(msg: impl Into<String>) {
    reticulum_rust::ffi::set_error(msg.into());
}

/// Convenience: lock a client handle or return -1.
macro_rules! with_client {
    ($handle:expr, $name:ident, $body:block) => {{
        let arc: Arc<Mutex<LxmfClient>> = match get_handle($handle) {
            Some(h) => h,
            None => {
                set_error("invalid client handle");
                return -1;
            }
        };
        let $name = arc.lock().unwrap();
        $body
    }};
}

// =========================================================================
// C callback type definitions
// =========================================================================

/// Delivery callback: fired when an inbound message is fully received.
/// `signature_valid` is 1 or 0; `unverified_reason` is 0 when validated,
/// 1 when the source is unknown, 2 when the signature is invalid
/// (DISPLAY_NAMES.md §5.2 treats 1 and 2 differently).
pub type LxmfDeliveryCallback = extern "C" fn(
    context: *mut std::ffi::c_void,
    hash: *const u8,
    hash_len: u32,
    src_hash: *const u8,
    src_len: u32,
    dest_hash: *const u8,
    dest_len: u32,
    title: *const c_char,
    content: *const c_char,
    timestamp: f64,
    signature_valid: i32,
    unverified_reason: i32,
    fields_raw: *const u8,
    fields_len: u32,
);

/// Announce callback: fired when we hear a delivery announce.
pub type LxmfAnnounceCallback = extern "C" fn(
    context: *mut std::ffi::c_void,
    dest_hash: *const u8,
    dest_len: u32,
    display_name: *const c_char,
);

/// Sync-complete callback: fired when propagation sync finishes.
pub type LxmfSyncCompleteCallback = extern "C" fn(
    context: *mut std::ffi::c_void,
    message_count: u32,
);

/// Message-state callback: fired whenever an outbound message changes state.
/// `msg_hash` is a pointer to the 16-byte message hash; `hash_len` is always 16.
/// `state` is one of: 0x02=SENDING, 0x04=SENT (propagated), 0x08=DELIVERED,
///   0xFD=REJECTED, 0xFE=CANCELLED, 0xFF=FAILED.
pub type LxmfMessageStateCallback = extern "C" fn(
    context: *mut std::ffi::c_void,
    msg_hash: *const u8,
    hash_len: u32,
    state: u8,
);

/// APP_LINK status callback: fires whenever an APP_LINK transitions state.
/// `dest_hash` is a pointer to the 16-byte destination hash; `hash_len` is 16.
/// `status` is one of: 0=NONE, 1=PATH_REQUESTED, 2=ESTABLISHING,
///   3=ACTIVE, 4=DISCONNECTED, or the event 5=RECOVERED (the held link was
///   STALE and heard its peer again: it is ACTIVE; 5 is never a state).
pub type LxmfAppLinkStatusCallback = extern "C" fn(
    context: *mut std::ffi::c_void,
    dest_hash: *const u8,
    hash_len: u32,
    status: u8,
);

/// APP_LINK packet callback: fires for DATA received on a persistent APP_LINK.
pub type LxmfAppLinkPacketCallback = extern "C" fn(
    context: *mut std::ffi::c_void,
    bytes: *const u8,
    bytes_len: u32,
);

/// APP_LINK request completion callback (async variant).
///
/// Fires exactly once per `lxmf_app_link_request_async` invocation.
///
/// `status` is one of:
///   * 0 = success — `bytes`/`bytes_len` describe the response payload.
///         The pointer is only valid for the duration of the callback;
///         copy before returning.
///   * 1 = timeout
///   * 2 = failed (peer rejected / link torn down before response)
///   * 3 = error (link not active, invalid args; check `lxmf_last_error`)
pub type LxmfAppLinkRequestCallback = extern "C" fn(
    context: *mut std::ffi::c_void,
    bytes: *const u8,
    bytes_len: u32,
    status: i32,
);

/// APP_LINK DATA send completion callback.
///
/// Fires exactly once per `lxmf_app_link_send_async` invocation.
///
/// `status` is one of:
///   * 0 = delivered (LRPROOF received)
///   * 1 = failed (tier chain exhausted without delivery proof)
pub type LxmfAppLinkSendCallback = extern "C" fn(
    context: *mut std::ffi::c_void,
    status: i32,
);

// =========================================================================
// Library-level
// =========================================================================

/// Get last error message.  Caller must free with [`lxmf_free_string`].
/// Returns NULL if no error is pending.
#[no_mangle]
pub extern "C" fn lxmf_last_error() -> *mut c_char {
    match reticulum_rust::ffi::take_error() {
        Some(msg) => string_to_cstr(&msg),
        None => std::ptr::null_mut(),
    }
}

/// Free a string returned by this library.
#[no_mangle]
pub extern "C" fn lxmf_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        unsafe {
            drop(CString::from_raw(ptr));
        }
    }
}

/// Free a byte buffer returned by this library.
#[no_mangle]
pub extern "C" fn lxmf_free_bytes(ptr: *mut u8, len: u32) {
    if !ptr.is_null() && len > 0 {
        unsafe {
            let _ = Vec::from_raw_parts(ptr, len as usize, len as usize);
        }
    }
}

// =========================================================================
// Client lifecycle
// =========================================================================

/// Start an LXMF client: init transport, load/create identity, create router,
/// register delivery endpoint, enable ratchets.
///
/// Returns a client handle (>0) or 0 on error.
///
/// # Parameters
///
/// - `config_dir`      — Reticulum config directory (contains `config` file)
/// - `storage_path`    — LXMF storage directory
/// - `identity_path`   — Path to identity file
/// - `create_identity` — If non-zero and identity file missing, create one
/// - `display_name`    — the initial Message Display Name (DISPLAY_NAMES.md
///                       §4.1): sent inside messages (key 0 of field 0xD1) by the name
///                       ledger's rule, never announced. Empty = none. Change
///                       it later with `lxmf_client_set_message_display_name`;
///                       the Announce Display Name starts empty and is set
///                       with `lxmf_client_set_announce_display_name`.
/// - `log_level`       — 0–7 or -1 for default
/// - `stamp_cost`      — Stamp cost for delivery endpoint (-1 = none)
#[no_mangle]
pub extern "C" fn lxmf_client_start(
    config_dir: *const c_char,
    storage_path: *const c_char,
    identity_path: *const c_char,
    create_identity: i32,
    display_name: *const c_char,
    log_level: i32,
    stamp_cost: i32,
) -> u64 {
    lxmf_client_start_with_ratchets(
        config_dir,
        storage_path,
        identity_path,
        create_identity,
        display_name,
        log_level,
        stamp_cost,
        std::ptr::null(),
        0,
    )
}

/// `lxmf_client_start` with the delivery ratchets' mirror and freeze in place
/// from the start: before the delivery destination loads its ratchets and
/// before it is registered with Transport, which answers path requests for
/// it (announcing, and so rotating a ratchet) from then on.
///
/// Retichat iOS only (Reticulum-rust PARITY-AUDIT-1.5.2.md A29, a named
/// departure from the reference, off by default):
/// - `ratchets_mirror_dir` — NULL or "" = no mirror. Otherwise a directory
///   (which must exist) that receives, after every write of the delivery
///   ratchet file, the identical file under the same name
///   (`<dest hexhash>.ratchets`). The app passes the directory its
///   Notification Service Extension loads its ratchets from.
/// - `ratchets_frozen` — non-zero: the delivery ratchets are read-only; no
///   ratchet is ever rotated and the ratchet file is never written, not even
///   created. Announces carry the newest ratchet held; decryption reloads the
///   file after a miss. The Notification Service Extension passes 1.
#[no_mangle]
pub extern "C" fn lxmf_client_start_with_ratchets(
    config_dir: *const c_char,
    storage_path: *const c_char,
    identity_path: *const c_char,
    create_identity: i32,
    display_name: *const c_char,
    log_level: i32,
    stamp_cost: i32,
    ratchets_mirror_dir: *const c_char,
    ratchets_frozen: i32,
) -> u64 {
    let mirror_dir = unsafe { cstr_to_string(ratchets_mirror_dir) };
    let config = ClientConfig {
        config_dir: unsafe { cstr_to_string(config_dir) },
        lxmf_storage_path: unsafe { cstr_to_string(storage_path) },
        identity_path: unsafe { cstr_to_string(identity_path) },
        create_identity: create_identity != 0,
        display_name: unsafe { cstr_to_string(display_name) },
        log_level,
        stamp_cost: if stamp_cost < 0 {
            None
        } else {
            Some(stamp_cost as u32)
        },
        ratchets_mirror_dir: if mirror_dir.is_empty() { None } else { Some(mirror_dir) },
        ratchets_frozen: ratchets_frozen != 0,
    };

    match LxmfClient::start(config, ClientCallbacks::default()) {
        Ok(client) => store_handle(Arc::new(Mutex::new(client))),
        Err(e) => {
            set_error(e);
            0
        }
    }
}

/// Retichat iOS only (A29): mirror the delivery ratchet file into `dir`
/// (NULL or "" stops mirroring) on every copy of the delivery destination
/// (the router's, Transport's registered one, the client's handle). Prefer
/// `lxmf_client_start_with_ratchets`, which has it in place before anything
/// can announce. Returns 0 on success, -1 on error.
#[no_mangle]
pub extern "C" fn lxmf_client_set_ratchets_mirror_dir(client: u64, dir: *const c_char) -> i32 {
    let dir = unsafe { cstr_to_string(dir) };
    with_client!(client, c, {
        match c.set_ratchets_mirror_dir(if dir.is_empty() { None } else { Some(dir.as_str()) }) {
            Ok(()) => 0,
            Err(e) => { set_error(e); -1 }
        }
    })
}

/// Retichat iOS Notification Service Extension only (A29): `frozen` non-zero
/// makes the delivery ratchets read-only on every copy of the delivery
/// destination; 0 makes them writable again. Prefer
/// `lxmf_client_start_with_ratchets`, which freezes them before they are
/// loaded and before anything can announce. Returns 0 on success, -1 on error.
#[no_mangle]
pub extern "C" fn lxmf_client_set_ratchets_frozen(client: u64, frozen: i32) -> i32 {
    with_client!(client, c, {
        match c.set_ratchets_frozen(frozen != 0) {
            Ok(()) => 0,
            Err(e) => { set_error(e); -1 }
        }
    })
}

/// Shut down the client: destroy router, identity, and transport.
/// The handle is invalidated after this call.
/// Returns 0 on success, -1 on error.
#[no_mangle]
pub extern "C" fn lxmf_client_shutdown(client: u64) -> i32 {
    let arc: Arc<Mutex<LxmfClient>> = match get_handle(client) {
        Some(h) => h,
        None => {
            set_error("invalid client handle");
            return -1;
        }
    };
    let guard = arc.lock().unwrap();
    match guard.shutdown() {
        Ok(()) => {
            drop(guard);
            destroy_handle(client);
            0
        }
        Err(e) => {
            set_error(e);
            -1
        }
    }
}

// =========================================================================
// Queries
// =========================================================================

/// Get the raw identity handle stored inside the client.
/// Useful for passing to transport-level functions (link_request, etc.).
/// Returns 0 on error.
#[no_mangle]
pub extern "C" fn lxmf_client_identity_handle(client: u64) -> u64 {
    let arc: Arc<Mutex<LxmfClient>> = match get_handle(client) {
        Some(h) => h,
        None => {
            set_error("invalid client handle");
            return 0;
        }
    };
    let c = arc.lock().unwrap();
    c.identity_handle()
}

// =========================================================================
// Callbacks
// =========================================================================

/// Set the delivery callback.  Called on a **background thread** when a
/// message is received.  Returns 0 on success.
#[no_mangle]
pub extern "C" fn lxmf_client_set_delivery_callback(
    client: u64,
    callback: LxmfDeliveryCallback,
    context: *mut std::ffi::c_void,
) -> i32 {
    let arc: Arc<Mutex<LxmfClient>> = match get_handle(client) {
        Some(h) => h,
        None => {
            set_error("invalid client handle");
            return -1;
        }
    };
    let guard = arc.lock().unwrap();

    let ctx = SendPtr(context);
    let adapter = Arc::new(move |msg: ReceivedMessage| {
        let title_c = CString::new(msg.title.as_str()).unwrap_or_default();
        let content_c = CString::new(msg.content.as_str()).unwrap_or_default();
        callback(
            ctx.ptr(),
            msg.hash.as_ptr(),
            msg.hash.len() as u32,
            msg.source_hash.as_ptr(),
            msg.source_hash.len() as u32,
            msg.destination_hash.as_ptr(),
            msg.destination_hash.len() as u32,
            title_c.as_ptr(),
            content_c.as_ptr(),
            msg.timestamp,
            if msg.signature_validated { 1 } else { 0 },
            msg.unverified_reason as i32,
            msg.fields_raw.as_ptr(),
            msg.fields_raw.len() as u32,
        );
    });

    match guard.set_delivery_callback(adapter) {
        Ok(()) => 0,
        Err(e) => {
            set_error(e);
            -1
        }
    }
}

/// Set the announce callback.  Called when a delivery announce is heard.
/// Returns 0 on success.
#[no_mangle]
pub extern "C" fn lxmf_client_set_announce_callback(
    client: u64,
    callback: LxmfAnnounceCallback,
    context: *mut std::ffi::c_void,
) -> i32 {
    let arc: Arc<Mutex<LxmfClient>> = match get_handle(client) {
        Some(h) => h,
        None => {
            set_error("invalid client handle");
            return -1;
        }
    };
    let guard = arc.lock().unwrap();

    let ctx = SendPtr(context);
    let adapter = Arc::new(move |dest_hash: &[u8], display_name: Option<String>| {
        let name_c = display_name
            .as_ref()
            .map(|n| CString::new(n.as_str()).unwrap_or_default());
        let name_ptr = name_c
            .as_ref()
            .map_or(std::ptr::null(), |c| c.as_ptr());
        callback(
            ctx.ptr(),
            dest_hash.as_ptr(),
            dest_hash.len() as u32,
            name_ptr,
        );
    });

    match guard.set_announce_callback(adapter) {
        Ok(()) => 0,
        Err(e) => {
            set_error(e);
            -1
        }
    }
}

/// Set the sync-complete callback.  Fires when propagation sync finishes.
/// `message_count` is 0 when the propagation node had nothing new.
/// Returns 0 on success.
#[no_mangle]
pub extern "C" fn lxmf_client_set_sync_complete_callback(
    client: u64,
    callback: LxmfSyncCompleteCallback,
    context: *mut std::ffi::c_void,
) -> i32 {
    let arc: Arc<Mutex<LxmfClient>> = match get_handle(client) {
        Some(h) => h,
        None => {
            set_error("invalid client handle");
            return -1;
        }
    };
    let guard = arc.lock().unwrap();

    let ctx = SendPtr(context);
    let adapter = Arc::new(move |count: u32| {
        callback(ctx.ptr(), count);
    });

    match guard.set_sync_complete_callback(adapter) {
        Ok(()) => 0,
        Err(e) => {
            set_error(e);
            -1
        }
    }
}

/// Set the message-state callback.  Fires when an outbound message changes
/// delivery state (SENDING, SENT, DELIVERED, REJECTED, CANCELLED, FAILED).
/// Returns 0 on success.
#[no_mangle]
pub extern "C" fn lxmf_client_set_message_state_callback(
    client: u64,
    callback: LxmfMessageStateCallback,
    context: *mut std::ffi::c_void,
) -> i32 {
    let arc: Arc<Mutex<LxmfClient>> = match get_handle(client) {
        Some(h) => h,
        None => {
            set_error("invalid client handle");
            return -1;
        }
    };
    let guard = arc.lock().unwrap();

    let ctx = SendPtr(context);
    let adapter = Arc::new(move |hash: &[u8], state: u8| {
        callback(ctx.ptr(), hash.as_ptr(), hash.len() as u32, state);
    });

    match guard.set_message_state_callback(adapter) {
        Ok(()) => 0,
        Err(e) => {
            set_error(e);
            -1
        }
    }
}

/// A propagation carrier request (`lxmf_client_sync_rfed_carrier`): send
/// `data` (`data_len` bytes, msgpack) as a request on `path` over the app's
/// rfed.link to its RFed node, then answer it with
/// `lxmf_propagation_carrier_complete(token, ...)`. Called on a thread of its
/// own, never under the router's lock; it may block, and must answer once.
pub type LxmfPropagationCarrierCallback = extern "C" fn(
    context: *mut std::ffi::c_void,
    token: u64,
    path: *const c_char,
    data: *const u8,
    data_len: u32,
);

/// Carry the router's LXMF propagation (uploads and the message get) over the
/// app's rfed.link to its RFed node, when that node announces protocol
/// version 2 with a propagation stamp cost (RFed-spec/Link.md, "LXMF
/// propagation on `rfed.link`"); otherwise remove a carrier to that node, and
/// the router links to `lxmf.propagation` as before. The router uses the
/// carrier while that node's `lxmf.propagation` is its outbound propagation
/// node. Call it for the RFed node the app propagates through, when its
/// rfed.link is set up and whenever it comes up. `rfed_link_hash` is the
/// node's rfed.link destination.
///
/// Returns 1 when the router's carrier reaches that node after the call, 0
/// when not, -1 on error.
#[no_mangle]
pub extern "C" fn lxmf_client_sync_rfed_carrier(
    client: u64,
    rfed_link_hash: *const u8,
    hash_len: u32,
    callback: LxmfPropagationCarrierCallback,
    context: *mut std::ffi::c_void,
) -> i32 {
    if rfed_link_hash.is_null() || hash_len == 0 {
        set_error("rfed_link_hash is null or empty");
        return -1;
    }
    let hash = unsafe { std::slice::from_raw_parts(rfed_link_hash, hash_len as usize) }.to_vec();
    let arc: Arc<Mutex<LxmfClient>> = match get_handle(client) {
        Some(h) => h,
        None => {
            set_error("invalid client handle");
            return -1;
        }
    };
    let guard = arc.lock().unwrap();

    let ctx = SendPtr(context);
    let ask: lxmf::CarrierAsk = Arc::new(move |token: u64, path: &str, data: &[u8]| {
        let path = CString::new(path).unwrap_or_default();
        callback(ctx.ptr(), token, path.as_ptr(), data.as_ptr(), data.len() as u32);
    });

    let this_node = reticulum_rust::identity::Identity::recall(&hash)
        .map(|identity| reticulum_rust::destination::Destination::hash_from_name_and_identity("lxmf.propagation", Some(&identity)));
    match guard.sync_rfed_carrier(&hash, ask) {
        Ok(node) => (node.is_some() && node == this_node) as i32,
        Err(e) => {
            set_error(e);
            -1
        }
    }
}

/// The answer to propagation carrier request `token`: the node's response
/// (`response_len` bytes, msgpack), or NULL when the request failed.
/// Returns 0, or -1 when no request is waiting under `token`.
#[no_mangle]
pub extern "C" fn lxmf_propagation_carrier_complete(
    token: u64,
    response: *const u8,
    response_len: u32,
) -> i32 {
    let response = if response.is_null() {
        None
    } else {
        Some(unsafe { std::slice::from_raw_parts(response, response_len as usize) }.to_vec())
    };
    if lxmf::propagation_carrier_complete(token, response) { 0 } else { -1 }
}

/// The protocol version an RFed node announces on `dest_hash` (its rfed.link
/// destination, RFed SPEC §12), from the announce Transport holds; 0 when
/// none is known. From 2 the node takes `/channel/stream/open` with the
/// fourth element and pushes `/channel/delivery` (RFed-spec/Link.md).
#[no_mangle]
pub extern "C" fn lxmf_rfed_node_protocol_version(dest_hash: *const u8, hash_len: u32) -> u32 {
    if dest_hash.is_null() || hash_len == 0 {
        return 0;
    }
    let hash = unsafe { std::slice::from_raw_parts(dest_hash, hash_len as usize) };
    lxmf::recall_rfed_node_announce(hash)
        .map(|announce| announce.protocol_version.min(u32::MAX as u64) as u32)
        .unwrap_or(0)
}

/// Register an APP_LINK status callback on the global registry.
///
/// The callback fires whenever an APP_LINK transitions state.  Multiple
/// callbacks may be registered (each call appends one).  The callback is
/// invoked from the link-actor thread and MUST NOT block — copy any data
/// you need and dispatch off-thread.
///
/// Returns 0 on success, -1 on error (call `lxmf_last_error` for details).
#[no_mangle]
pub extern "C" fn lxmf_app_link_register_status_callback(
    client: u64,
    callback: LxmfAppLinkStatusCallback,
    context: *mut std::ffi::c_void,
) -> i32 {
    let arc: Arc<Mutex<LxmfClient>> = match get_handle(client) {
        Some(h) => h,
        None => {
            set_error("invalid client handle");
            return -1;
        }
    };
    let guard = arc.lock().unwrap();

    let ctx = SendPtr(context);
    let adapter = Arc::new(move |hash: &[u8], status: u8| {
        callback(ctx.ptr(), hash.as_ptr(), hash.len() as u32, status);
    });

    match guard.register_app_link_status_callback(adapter) {
        Ok(()) => 0,
        Err(e) => {
            set_error(e);
            -1
        }
    }
}

/// Register a packet callback for DATA received on a persistent APP_LINK.
///
/// The callback is bound to the tracked persistent link for `dest_hash`. If
/// the link is already ACTIVE, the callback is attached immediately; if the
/// link reconnects later, the callback is reattached on the next ACTIVE
/// transition.
#[no_mangle]
pub extern "C" fn lxmf_app_link_register_packet_callback(
    client: u64,
    dest_hash: *const u8,
    dest_len: u32,
    callback: LxmfAppLinkPacketCallback,
    context: *mut std::ffi::c_void,
) -> i32 {
    if dest_hash.is_null() || dest_len == 0 {
        set_error("dest_hash is null or empty");
        return -1;
    }

    let arc: Arc<Mutex<LxmfClient>> = match get_handle(client) {
        Some(h) => h,
        None => {
            set_error("invalid client handle");
            return -1;
        }
    };
    let mut guard = arc.lock().unwrap();

    let dest = unsafe { std::slice::from_raw_parts(dest_hash, dest_len as usize) };
    let ctx = SendPtr(context);
    let adapter = Arc::new(move |bytes: &[u8]| {
        callback(ctx.ptr(), bytes.as_ptr(), bytes.len() as u32);
    });

    match guard.register_app_link_packet_callback(dest, adapter) {
        Ok(()) => 0,
        Err(e) => {
            set_error(e);
            -1
        }
    }
}

/// Callback for a request the node sends on a held outbound link (rfed.link's
/// `/delivery` and `/lxmf/delivery` pushes, RFed-spec Link.md). Returns true
/// only when the app now holds the blob; the answer goes back as msgpack bool
/// and is the delivery proof. Runs on a link worker thread.
pub type LxmfAppLinkInboundRequestCallback = extern "C" fn(
    context: *mut std::ffi::c_void,
    path: *const c_char,
    data: *const u8,
    data_len: u32,
) -> bool;

/// Set up every held outbound link to `dest_hash` from now on: identify as this
/// client once established (`identify` != 0), and answer the node's requests on
/// each path in `paths_csv` (comma-separated, e.g. "/delivery,/lxmf/delivery")
/// with `callback`. Call before `lxmf_app_link_open_persistent`; a link already
/// open keeps its setup until it re-opens. Returns 0, or -1 on error.
#[no_mangle]
pub extern "C" fn lxmf_app_link_set_outbound_setup(
    client: u64,
    dest_hash: *const u8,
    dest_len: u32,
    identify: i32,
    paths_csv: *const c_char,
    callback: Option<LxmfAppLinkInboundRequestCallback>,
    context: *mut std::ffi::c_void,
) -> i32 {
    if dest_hash.is_null() || dest_len == 0 {
        set_error("dest_hash is null or empty");
        return -1;
    }
    let paths: Vec<String> = if paths_csv.is_null() {
        Vec::new()
    } else {
        match unsafe { CStr::from_ptr(paths_csv) }.to_str() {
            Ok(s) => s.split(',').map(|p| p.trim()).filter(|p| !p.is_empty()).map(String::from).collect(),
            Err(_) => {
                set_error("paths_csv is not UTF-8");
                return -1;
            }
        }
    };
    if !paths.is_empty() && callback.is_none() {
        set_error("paths given without a callback");
        return -1;
    }
    with_client!(client, c, {
        let identify_as = if identify != 0 {
            match get_handle::<reticulum_rust::identity::Identity>(c.identity_handle()) {
                Some(identity) => Some(identity),
                None => {
                    set_error("client identity not available");
                    return -1;
                }
            }
        } else {
            None
        };
        let mut request_handlers: Vec<(String, app_links::OutboundRequestHandler)> = Vec::new();
        if let Some(callback) = callback {
            let ctx = Arc::new(SendPtr(context));
            for path in paths {
                let ctx = ctx.clone();
                let c_path = match CString::new(path.clone()) {
                    Ok(p) => p,
                    Err(_) => {
                        set_error("path contains NUL");
                        return -1;
                    }
                };
                let handler: app_links::OutboundRequestHandler = Arc::new(move |_path: &str, data: &[u8]| {
                    callback(ctx.ptr(), c_path.as_ptr(), data.as_ptr(), data.len() as u32)
                });
                request_handlers.push((path, handler));
            }
        }
        let dest = unsafe { std::slice::from_raw_parts(dest_hash, dest_len as usize) };
        app_links::AppLinks::set_outbound_link_setup(
            dest,
            app_links::OutboundLinkSetup { identify_as, request_handlers },
        );
        0
    })
}

// =========================================================================
// Client queries
// =========================================================================

/// Get the client's 16-byte identity hash.
/// Writes to `out_buf`.  Returns bytes written, or -1 on error.
#[no_mangle]
pub extern "C" fn lxmf_client_identity_hash(
    client: u64,
    out_buf: *mut u8,
    buf_len: u32,
) -> i32 {
    with_client!(client, c, {
        let hash = c.identity_hash();
        if buf_len < hash.len() as u32 {
            set_error("buffer too small");
            return -1;
        }
        unsafe {
            std::ptr::copy_nonoverlapping(hash.as_ptr(), out_buf, hash.len());
        }
        hash.len() as i32
    })
}

/// Get the client's 16-byte LXMF delivery destination hash.
/// Writes to `out_buf`.  Returns bytes written, or -1 on error.
#[no_mangle]
pub extern "C" fn lxmf_client_dest_hash(
    client: u64,
    out_buf: *mut u8,
    buf_len: u32,
) -> i32 {
    with_client!(client, c, {
        let hash = &c.dest_hash;
        if buf_len < hash.len() as u32 {
            set_error("buffer too small");
            return -1;
        }
        unsafe {
            std::ptr::copy_nonoverlapping(hash.as_ptr(), out_buf, hash.len());
        }
        hash.len() as i32
    })
}

// =========================================================================
// Propagation
// =========================================================================

/// Set the outbound propagation node without requesting messages.
/// `node_hash` is the 16-byte propagation node destination hash.
/// Returns 0 on success, -1 on error.
#[no_mangle]
pub extern "C" fn lxmf_client_set_propagation_node(
    client: u64,
    node_hash: *const u8,
    node_len: u32,
) -> i32 {
    with_client!(client, c, {
        let hash = if node_hash.is_null() || node_len == 0 {
            set_error("null node hash");
            return -1;
        } else {
            unsafe { std::slice::from_raw_parts(node_hash, node_len as usize) }
        };
        match c.set_propagation_node(hash) {
            Ok(()) => 0,
            Err(e) => {
                set_error(e);
                -1
            }
        }
    })
}

/// Set a propagation node and request messages.
/// `node_hash` is the 16-byte propagation node destination hash.
/// Returns 0 on success, -1 on error.
#[no_mangle]
pub extern "C" fn lxmf_client_sync(
    client: u64,
    node_hash: *const u8,
    node_len: u32,
) -> i32 {
    with_client!(client, c, {
        let hash = if node_hash.is_null() || node_len == 0 {
            set_error("null node hash");
            return -1;
        } else {
            unsafe { std::slice::from_raw_parts(node_hash, node_len as usize) }
        };
        match c.sync_from_propagation_node(hash) {
            Ok(()) => 0,
            Err(e) => {
                set_error(e);
                -1
            }
        }
    })
}

/// Feed raw propagated `lxmf_data` into the client's normal delivery path.
///
/// Returns:
///   * `1` when the packet was accepted for delivery or duplicate tracking
///   * `0` when the packet was ignored (duplicate, undecipherable, etc.)
///   * `-1` on API error
#[no_mangle]
pub extern "C" fn lxmf_client_ingest_propagated(
    client: u64,
    lxmf_data: *const u8,
    lxmf_len: u32,
) -> i32 {
    with_client!(client, c, {
        let data = if lxmf_data.is_null() || lxmf_len == 0 {
            set_error("null propagated payload");
            return -1;
        } else {
            unsafe { std::slice::from_raw_parts(lxmf_data, lxmf_len as usize) }
        };
        match c.ingest_propagated_lxmf(data) {
            Ok(true) => 1,
            Ok(false) => 0,
            Err(e) => {
                set_error(e);
                -1
            }
        }
    })
}

/// Get the current propagation transfer state byte.
/// Returns state (>=0) or -1 on error.
#[no_mangle]
pub extern "C" fn lxmf_client_propagation_state(client: u64) -> i32 {
    with_client!(client, c, {
        match c.propagation_state() {
            Ok(s) => s as i32,
            Err(e) => {
                set_error(e);
                -1
            }
        }
    })
}

/// Get the current propagation transfer progress (0.0–1.0).
/// Returns progress or -1.0 on error.
#[no_mangle]
pub extern "C" fn lxmf_client_propagation_progress(client: u64) -> f32 {
    let arc: Arc<Mutex<LxmfClient>> = match get_handle(client) {
        Some(h) => h,
        None => {
            set_error("invalid client handle");
            return -1.0;
        }
    };
    let c = arc.lock().unwrap();
    match c.propagation_progress() {
        Ok(p) => p as f32,
        Err(e) => {
            set_error(e);
            -1.0
        }
    }
}

/// Cancel an in-progress propagation transfer.
/// Returns 0 on success, -1 on error.
#[no_mangle]
pub extern "C" fn lxmf_client_cancel_propagation(client: u64) -> i32 {
    with_client!(client, c, {
        match c.cancel_propagation() {
            Ok(()) => 0,
            Err(e) => {
                set_error(e);
                -1
            }
        }
    })
}

// =========================================================================
// Announce
// =========================================================================

/// Announce this client's delivery destination on the network.
/// Returns 0 on success, -1 on error.
#[no_mangle]
pub extern "C" fn lxmf_client_announce(client: u64) -> i32 {
    with_client!(client, c, {
        match c.announce() {
            Ok(()) => 0,
            Err(e) => {
                set_error(e);
                -1
            }
        }
    })
}

/// Opt this client's delivery destination into Transport's auto-announce
/// daemon. After this call, Transport automatically re-announces:
///   * once on every interface false→true `online` transition, and
///   * every `refresh_secs` seconds (pass 0.0 to disable periodic
///     refresh and only re-announce on interface up-edges).
/// Both are held per destination and per interface to one announce per
/// period (`refresh_secs`, or 30 min when 0.0), counted from the last
/// announce there, including the application's own `lxmf_client_announce`,
/// which always goes out.
///
/// Idempotent: calling again with a different `refresh_secs` updates
/// the existing entry without re-announcing. Returns 0 on success.
#[no_mangle]
pub extern "C" fn lxmf_client_publish(client: u64, refresh_secs: f64) -> i32 {
    with_client!(client, c, {
        match c.publish(refresh_secs) {
            Ok(()) => 0,
            Err(e) => { set_error(e); -1 }
        }
    })
}

/// Remove this client's delivery destination from the announce daemon's
/// published set. Does not send a "goodbye" announce; the destination
/// simply stops being auto-announced. Returns 0 on success.
#[no_mangle]
pub extern "C" fn lxmf_client_unpublish(client: u64) -> i32 {
    with_client!(client, c, {
        match c.unpublish() {
            Ok(()) => 0,
            Err(e) => { set_error(e); -1 }
        }
    })
}

/// Watch for announces from a destination hash.
/// Returns 0 on success, -1 on error.
#[no_mangle]
pub extern "C" fn lxmf_client_watch(
    client: u64,
    dest_hash: *const u8,
    dest_len: u32,
) -> i32 {
    with_client!(client, c, {
        let hash = if dest_hash.is_null() || dest_len == 0 {
            set_error("null dest hash");
            return -1;
        } else {
            unsafe { std::slice::from_raw_parts(dest_hash, dest_len as usize) }
        };
        match c.watch_destination(hash) {
            Ok(()) => 0,
            Err(e) => {
                set_error(e);
                -1
            }
        }
    })
}

/// Query the current direct-link status for a peer.
/// Returns: 0 = no link / closed, 1 = pending (establishing), 2 = active.
/// Returns -1 on parameter error.
#[no_mangle]
pub extern "C" fn lxmf_peer_link_status(
    client: u64,
    dest_hash: *const u8,
    dest_len: u32,
) -> i32 {
    with_client!(client, c, {
        let hash = if dest_hash.is_null() || dest_len == 0 {
            set_error("null dest hash");
            return -1;
        } else {
            unsafe { std::slice::from_raw_parts(dest_hash, dest_len as usize) }
        };
        match c.peer_link_status(hash) {
            Ok(s) => s as i32,
            Err(e) => {
                set_error(e);
                -1
            }
        }
    })
}

// =========================================================================
// App links — proactive link establishment for open chat screens
// =========================================================================

/// Open an app link for a destination (e.g. when the user opens a chat screen).
///
/// Watches the destination, requests a path if needed, and establishes a
/// direct link when the path becomes available — all push-driven, no polling.
/// The link is kept alive automatically and exempt from inactivity cleanup.
///
/// `app_name` and `aspects_csv` describe the destination identity that the
/// router must resolve when (re)establishing the link. Examples:
///   `app_name="lxmf"`, `aspects_csv="delivery"` — peer chat link.
///   `app_name="rfed"`, `aspects_csv="channel"` — rfed channel link.
///   `app_name="rfed"`, `aspects_csv="notify"`  — rfed notify link.
/// `aspects_csv` accepts `.`- or `,`-separated aspect segments. Empty string
/// is allowed.
///
/// Returns 0 on success, -1 on error.
#[no_mangle]
pub extern "C" fn lxmf_app_link_open(
    client: u64,
    dest_hash: *const u8,
    dest_len: u32,
    app_name: *const std::os::raw::c_char,
    aspects_csv: *const std::os::raw::c_char,
) -> i32 {
    with_client!(client, c, {
        let hash = if dest_hash.is_null() || dest_len == 0 {
            set_error("null dest hash");
            return -1;
        } else {
            unsafe { std::slice::from_raw_parts(dest_hash, dest_len as usize) }
        };
        let app = if app_name.is_null() {
            set_error("null app_name");
            return -1;
        } else {
            match unsafe { std::ffi::CStr::from_ptr(app_name) }.to_str() {
                Ok(s) => s,
                Err(_) => { set_error("app_name not utf-8"); return -1; }
            }
        };
        let aspects_str = if aspects_csv.is_null() {
            ""
        } else {
            match unsafe { std::ffi::CStr::from_ptr(aspects_csv) }.to_str() {
                Ok(s) => s,
                Err(_) => { set_error("aspects_csv not utf-8"); return -1; }
            }
        };
        let aspects: Vec<&str> = parse_aspect_spec(aspects_str);
        match c.app_link_open(hash, app, &aspects) {
            Ok(()) => 0,
            Err(e) => {
                set_error(e);
                -1
            }
        }
    })
}

/// Open a persistent app link for a destination.
///
/// Same destination registration as [`lxmf_app_link_open`], but once the
/// path-race succeeds AppLinks holds the outbound `LinkHandle` open in its
/// registry so request-style traffic can reuse it directly.
///
/// Returns 0 on success, -1 on error.
#[no_mangle]
pub extern "C" fn lxmf_app_link_open_persistent(
    client: u64,
    dest_hash: *const u8,
    dest_len: u32,
    app_name: *const std::os::raw::c_char,
    aspects_csv: *const std::os::raw::c_char,
) -> i32 {
    with_client!(client, c, {
        let hash = if dest_hash.is_null() || dest_len == 0 {
            set_error("null dest hash");
            return -1;
        } else {
            unsafe { std::slice::from_raw_parts(dest_hash, dest_len as usize) }
        };
        let app = if app_name.is_null() {
            set_error("null app_name");
            return -1;
        } else {
            match unsafe { std::ffi::CStr::from_ptr(app_name) }.to_str() {
                Ok(s) => s,
                Err(_) => { set_error("app_name not utf-8"); return -1; }
            }
        };
        let aspects_str = if aspects_csv.is_null() {
            ""
        } else {
            match unsafe { std::ffi::CStr::from_ptr(aspects_csv) }.to_str() {
                Ok(s) => s,
                Err(_) => { set_error("aspects_csv not utf-8"); return -1; }
            }
        };
        let aspects: Vec<&str> = parse_aspect_spec(aspects_str);
        match c.app_link_open_persistent(hash, app, &aspects) {
            Ok(()) => 0,
            Err(e) => {
                set_error(e);
                -1
            }
        }
    })
}

/// Close an app link (e.g. when the user leaves the chat screen).
///
/// Tears down the direct link and removes the destination from app_links.
/// Returns 0 on success, -1 on error.
#[no_mangle]
pub extern "C" fn lxmf_app_link_close(
    client: u64,
    dest_hash: *const u8,
    dest_len: u32,
) -> i32 {
    with_client!(client, c, {
        let hash = if dest_hash.is_null() || dest_len == 0 {
            set_error("null dest hash");
            return -1;
        } else {
            unsafe { std::slice::from_raw_parts(dest_hash, dest_len as usize) }
        };
        match c.app_link_close(hash) {
            Ok(()) => 0,
            Err(e) => {
                set_error(e);
                -1
            }
        }
    })
}

/// Query the status of an app link.
///
/// Returns: 0 = not tracked, 1 = path requested, 2 = link establishing,
///          3 = link active, 4 = disconnected (reconnects on next announce).
/// Returns -1 on parameter error.
#[no_mangle]
pub extern "C" fn lxmf_app_link_status(
    client: u64,
    dest_hash: *const u8,
    dest_len: u32,
) -> i32 {
    with_client!(client, c, {
        let hash = if dest_hash.is_null() || dest_len == 0 {
            set_error("null dest hash");
            return -1;
        } else {
            unsafe { std::slice::from_raw_parts(dest_hash, dest_len as usize) }
        };
        match c.app_link_status(hash) {
            Ok(s) => s as i32,
            Err(e) => {
                set_error(e);
                -1
            }
        }
    })
}

/// Explicit deterministic re-open trigger for an existing app-link.
///
/// Invalidates the cached liveness winner for `dest_hash` and runs one fresh
/// AppLinks re-open cycle. This is intended for host-driven nudges when the
/// app has a concrete reason to refresh a persistent link now.
///
/// Returns 0 on success, -1 on error.
#[no_mangle]
pub extern "C" fn lxmf_app_link_reopen(
    client: u64,
    dest_hash: *const u8,
    dest_len: u32,
) -> i32 {
    with_client!(client, c, {
        let hash = if dest_hash.is_null() || dest_len == 0 {
            set_error("null dest hash");
            return -1;
        } else {
            unsafe { std::slice::from_raw_parts(dest_hash, dest_len as usize) }
        };
        match c.app_link_reopen(hash) {
            Ok(()) => 0,
            Err(e) => {
                set_error(e);
                -1
            }
        }
    })
}

/// Non-blocking plain DATA send via an ephemeral app-link.
///
/// Registers the destination spec for `app_name`/`aspects_csv`, then lets
/// AppLinks own the establish/send/close lifecycle. `callback` fires exactly
/// once on LRPROOF delivery or terminal failure.
///
/// Returns 0 on success (callback will fire), -1 on immediate error
/// (invalid args; callback will NOT fire — check `lxmf_last_error`).
#[no_mangle]
pub extern "C" fn lxmf_app_link_send_async(
    client: u64,
    dest_hash: *const u8,
    dest_len: u32,
    app_name: *const c_char,
    aspects_csv: *const c_char,
    payload: *const u8,
    payload_len: u32,
    callback: LxmfAppLinkSendCallback,
    context: *mut std::ffi::c_void,
) -> i32 {
    use std::sync::atomic::{AtomicBool, Ordering};

    with_client!(client, c, {
        let hash = if dest_hash.is_null() || dest_len == 0 {
            set_error("null dest hash");
            return -1;
        } else {
            unsafe { std::slice::from_raw_parts(dest_hash, dest_len as usize) }
        };
        let app = if app_name.is_null() {
            set_error("null app_name");
            return -1;
        } else {
            match unsafe { std::ffi::CStr::from_ptr(app_name) }.to_str() {
                Ok(s) => s,
                Err(_) => {
                    set_error("app_name not utf-8");
                    return -1;
                }
            }
        };
        let aspects_str = if aspects_csv.is_null() {
            ""
        } else {
            match unsafe { std::ffi::CStr::from_ptr(aspects_csv) }.to_str() {
                Ok(s) => s,
                Err(_) => {
                    set_error("aspects_csv not utf-8");
                    return -1;
                }
            }
        };
        let aspects: Vec<&str> = parse_aspect_spec(aspects_str);
        let payload_vec = if payload.is_null() || payload_len == 0 {
            Vec::new()
        } else {
            unsafe { std::slice::from_raw_parts(payload, payload_len as usize) }.to_vec()
        };

        let fired = Arc::new(AtomicBool::new(false));
        let ctx_ok = context as usize;
        let fired_ok = fired.clone();
        let on_delivered: Arc<dyn Fn() + Send + Sync + 'static> = Arc::new(move || {
            if !fired_ok.swap(true, Ordering::SeqCst) {
                callback(ctx_ok as *mut std::ffi::c_void, 0);
            }
        });

        let ctx_fail = context as usize;
        let fired_fail = fired;
        let on_failed: Arc<dyn Fn() + Send + Sync + 'static> = Arc::new(move || {
            if !fired_fail.swap(true, Ordering::SeqCst) {
                callback(ctx_fail as *mut std::ffi::c_void, 1);
            }
        });

        match c.app_link_send(hash, app, &aspects, payload_vec, on_delivered, on_failed) {
            Ok(()) => 0,
            Err(e) => {
                set_error(e);
                -1
            }
        }
    })
}

/// Send a blocking request on an existing app-link.
///
/// Looks up the LinkHandle for `dest_hash` from the router's `outbound_links`
/// table (or `inbound_links`), checks that the link is `STATE_ACTIVE`,
/// then issues `path` with `payload` and waits up to `timeout_secs` for a
/// response.
///
/// This is the multiplexing equivalent of `retichat_link_request`: instead
/// of opening a new outbound link per request, it reuses an existing active
/// app-link handle, typically one established with
/// `lxmf_app_link_open_persistent`.
///
/// For outbound request flows, callers SHOULD call
/// `lxmf_app_link_open_persistent` first and wait for the link to be
/// `APP_LINK_ACTIVE` (status == 3) before calling this.
///
/// Returns a pointer to the response bytes (caller must free with
/// `lxmf_free_bytes`), or NULL on error / timeout / no link / link not
/// active (check `lxmf_last_error`).
///
/// This call is **blocking** — Swift must invoke it from a background thread.
#[no_mangle]
pub extern "C" fn lxmf_app_link_request(
    client: u64,
    dest_hash: *const u8,
    dest_len: u32,
    path: *const c_char,
    payload: *const u8,
    payload_len: u32,
    timeout_secs: f64,
    out_len: *mut u32,
) -> *mut u8 {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex as StdMutex;
    use std::time::{Duration, Instant};

    // Validate args.
    let hash = if dest_hash.is_null() || dest_len == 0 {
        set_error("null dest hash");
        return std::ptr::null_mut();
    } else {
        unsafe { std::slice::from_raw_parts(dest_hash, dest_len as usize) }
    };
    let path_str = if path.is_null() {
        set_error("null path");
        return std::ptr::null_mut();
    } else {
        unsafe {
            match std::ffi::CStr::from_ptr(path).to_str() {
                Ok(s) => s.to_owned(),
                Err(_) => {
                    set_error("path is not valid UTF-8");
                    return std::ptr::null_mut();
                }
            }
        }
    };
    let payload_slice: &[u8] = if payload.is_null() || payload_len == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(payload, payload_len as usize) }
    };

    // Briefly lock the client to clone the LinkHandle, then drop the lock so
    // the request/wait does not block other router operations.
    let arc: Arc<Mutex<LxmfClient>> = match get_handle(client) {
        Some(h) => h,
        None => {
            set_error("invalid client handle");
            return std::ptr::null_mut();
        }
    };
    let link_handle = {
        let guard = arc.lock().unwrap();
        match guard.app_link_get_handle(hash) {
            Ok(Some(h)) => h,
            Ok(None) => {
                set_error(
                    "no app-link handle to destination — use lxmf_app_link_open_persistent or wait for an inbound link"
                );
                return std::ptr::null_mut();
            }
            Err(e) => {
                set_error(e);
                return std::ptr::null_mut();
            }
        }
    };

    // Verify the link is active before issuing the request.
    let status = link_handle.status();
    if status != reticulum_rust::link::STATE_ACTIVE {
        set_error(format!(
            "app-link not active (status={}) — wait for APP_LINK_ACTIVE before requesting",
            status
        ));
        return std::ptr::null_mut();
    }

    // Set up callbacks to capture the response.
    let response_data: Arc<StdMutex<Option<Vec<u8>>>> = Arc::new(StdMutex::new(None));
    let request_done = Arc::new(AtomicBool::new(false));
    let request_failed = Arc::new(AtomicBool::new(false));

    let resp_ok = Arc::clone(&response_data);
    let done_ok = Arc::clone(&request_done);
    let response_cb: Arc<dyn Fn(reticulum_rust::link::RequestReceipt) + Send + Sync> =
        Arc::new(move |receipt: reticulum_rust::link::RequestReceipt| {
            if let Some(ref data) = receipt.response {
                if let Ok(mut r) = resp_ok.lock() {
                    *r = Some(data.clone());
                }
            }
            done_ok.store(true, Ordering::SeqCst);
        });

    let done_fail = Arc::clone(&request_done);
    let failed_flag = Arc::clone(&request_failed);
    let failed_cb: Arc<dyn Fn(reticulum_rust::link::RequestReceipt) + Send + Sync> =
        Arc::new(move |_receipt| {
            failed_flag.store(true, Ordering::SeqCst);
            done_fail.store(true, Ordering::SeqCst);
        });

    if let Err(e) = link_handle.request(
        path_str,
        payload_slice.to_vec(),
        Some(response_cb),
        Some(failed_cb),
        None,
    ) {
        set_error(format!("link.request failed: {:?}", e));
        return std::ptr::null_mut();
    }

    // Wait for completion or timeout.
    let deadline = Instant::now() + Duration::from_secs_f64(timeout_secs);
    while !request_done.load(Ordering::SeqCst) {
        if Instant::now() >= deadline {
            set_error("app-link request timed out");
            return std::ptr::null_mut();
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    // Collect response.
    let result = match response_data.lock() {
        Ok(mut g) => g.take(),
        Err(_) => {
            set_error("response lock poisoned");
            return std::ptr::null_mut();
        }
    };

    match result {
        Some(bytes) => {
            let len = bytes.len() as u32;
            let boxed = bytes.into_boxed_slice();
            let raw = Box::into_raw(boxed);
            if !out_len.is_null() {
                unsafe { *out_len = len; }
            }
            raw as *mut u8
        }
        None => {
            if request_failed.load(Ordering::SeqCst) {
                set_error("app-link request failed (no response)");
            } else {
                set_error("app-link request completed without response");
            }
            std::ptr::null_mut()
        }
    }
}

/// Non-blocking variant of `lxmf_app_link_request`.
///
/// Issues a request on the existing app-link to `dest_hash` and fires
/// `callback(context, bytes, bytes_len, status)` exactly once when the
/// response arrives, the request fails, or `timeout_secs` elapses.
/// A `timeout_secs` of 0 or less sets no deadline of the caller's: the
/// request is decided by its own events alone, the answer, its own
/// RTT-scaled failure or the link closing (a slow route's request,
/// `ConnectionStateManager.appLinkSend`).
///
/// Returns 0 on success (callback will fire), -1 on immediate error
/// (invalid args, no link, link not active — callback will NOT fire;
/// check `lxmf_last_error`).
///
/// This is the preferred entry point for Swift/Kotlin callers that want
/// to await the response from a structured-concurrency context without
/// parking a cooperative-pool thread on a synchronous mpmc receive.
/// See DESIGN_PRINCIPLES.md §1: synchronous blocking from cooperative
/// threads is a priority-inversion hazard.
#[no_mangle]
pub extern "C" fn lxmf_app_link_request_async(
    client: u64,
    dest_hash: *const u8,
    dest_len: u32,
    path: *const c_char,
    payload: *const u8,
    payload_len: u32,
    timeout_secs: f64,
    callback: LxmfAppLinkRequestCallback,
    context: *mut std::ffi::c_void,
) -> i32 {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    let hash = if dest_hash.is_null() || dest_len == 0 {
        set_error("null dest hash");
        return -1;
    } else {
        unsafe { std::slice::from_raw_parts(dest_hash, dest_len as usize) }
    };
    let path_str = if path.is_null() {
        set_error("null path");
        return -1;
    } else {
        unsafe {
            match std::ffi::CStr::from_ptr(path).to_str() {
                Ok(s) => s.to_owned(),
                Err(_) => {
                    set_error("path is not valid UTF-8");
                    return -1;
                }
            }
        }
    };
    let payload_vec: Vec<u8> = if payload.is_null() || payload_len == 0 {
        Vec::new()
    } else {
        unsafe { std::slice::from_raw_parts(payload, payload_len as usize) }.to_vec()
    };

    let arc: Arc<Mutex<LxmfClient>> = match get_handle(client) {
        Some(h) => h,
        None => {
            set_error("invalid client handle");
            return -1;
        }
    };
    let link_handle = {
        let guard = arc.lock().unwrap();
        match guard.app_link_get_handle(hash) {
            Ok(Some(h)) => h,
            Ok(None) => {
                set_error(
                    "no app-link handle to destination — use lxmf_app_link_open_persistent or wait for an inbound link"
                );
                return -1;
            }
            Err(e) => {
                set_error(e);
                return -1;
            }
        }
    };
    if link_handle.status() != reticulum_rust::link::STATE_ACTIVE {
        set_error(format!(
            "app-link not active (status={}) — wait for APP_LINK_ACTIVE before requesting",
            link_handle.status()
        ));
        return -1;
    }

    // The C callback context is opaque to us; wrap it in a Send/Sync
    // newtype so we can move it into the request callbacks AND a timeout
    // thread without the compiler complaining about raw-pointer Send.
    // We hand it out behind Arc so the closure captures the whole wrapper
    // (whose auto traits we control), not the bare *mut c_void field —
    // disjoint-capture would otherwise pick up only `ctx.0` and fail
    // Send/Sync inference.
    struct CtxPtr(*mut std::ffi::c_void);
    unsafe impl Send for CtxPtr {}
    unsafe impl Sync for CtxPtr {}
    let ctx = Arc::new(CtxPtr(context));
    let cb = callback;

    // Single-fire latch: the request might complete twice (response then
    // failed, or failed then timeout) and the host callback must fire
    // exactly once.
    let fired = Arc::new(AtomicBool::new(false));

    let fired_ok = fired.clone();
    let ctx_ok = ctx.clone();
    let response_cb: Arc<dyn Fn(reticulum_rust::link::RequestReceipt) + Send + Sync> =
        Arc::new(move |receipt: reticulum_rust::link::RequestReceipt| {
            if fired_ok.swap(true, Ordering::SeqCst) {
                return;
            }
            match receipt.response {
                Some(ref data) => cb(ctx_ok.0, data.as_ptr(), data.len() as u32, 0),
                None => cb(ctx_ok.0, std::ptr::null(), 0, 2),
            }
        });

    let fired_fail = fired.clone();
    let ctx_fail = ctx.clone();
    let link_for_fail = link_handle.clone();
    let failed_cb: Arc<dyn Fn(reticulum_rust::link::RequestReceipt) + Send + Sync> =
        Arc::new(move |_receipt| {
            // The link's own failure, not the caller's deadline below: the
            // next request opens a fresh link (LXMRouter.message_get_failed).
            app_links::AppLinks::request_failed(&link_for_fail);
            if fired_fail.swap(true, Ordering::SeqCst) {
                return;
            }
            cb(ctx_fail.0, std::ptr::null(), 0, 2);
        });

    // Spawn the synchronous `link_handle.request(...)` onto a worker
    // thread so this FFI never blocks the caller. `LinkHandle::request`
    // does an actor RPC (oneshot recv) to ack that the request packet
    // was queued — fast in steady state, but on a busy/slow link it can
    // park for hundreds of ms. If the caller is at User-interactive QoS
    // (e.g. Swift main actor) and the link actor is at Default QoS, the
    // wait becomes a priority inversion (Thread Performance Checker
    // flagged this in production logs).
    // // NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §1
    //
    // The host callback is fired on whichever thread the response/failed
    // callback runs on (the link actor); spawning here only off-loads
    // the *send* path, not the response path.
    let fired_send_err = fired.clone();
    let ctx_send_err = ctx.clone();
    let link_for_send = link_handle.clone();
    std::thread::spawn(move || {
        if let Err(e) = link_for_send.request(
            path_str,
            payload_vec,
            Some(response_cb),
            Some(failed_cb),
            None,
        ) {
            // Send failed before the request was queued — fire the
            // callback with status=2 (failed) so the caller resumes.
            // Single-fire latch shared with response/failed/timeout.
            if !fired_send_err.swap(true, Ordering::SeqCst) {
                cb(ctx_send_err.0, std::ptr::null(), 0, 2);
            }
            // Also stash the error for diagnostics — note: set_error
            // uses thread-local storage so it's only visible to a
            // subsequent call from this same worker, not the caller.
            // The status=2 callback is the authoritative signal.
            set_error(format!("link.request failed: {:?}", e));
        }
    });

    // Detached timeout watcher, only for a caller with a deadline — fires
    // the callback with status=1 if the request hasn't completed by then.
    // The single-fire latch makes this safe to race with response/failed
    // callbacks.
    if timeout_secs > 0.0 {
        let fired_to = fired.clone();
        let ctx_to = ctx.clone();
        let to_secs = timeout_secs;
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs_f64(to_secs));
            if !fired_to.swap(true, Ordering::SeqCst) {
                cb(ctx_to.0, std::ptr::null(), 0, 1);
            }
        });
    }

    0
}

/// How fast the route to `dest_hash` is, from the round trip its link
/// measured as it came up (`AppLinks::route_speed`): 0 = not measured yet,
/// 1 = fast, 2 = slow (over a second).  Returns -1 on parameter error.
#[no_mangle]
pub extern "C" fn lxmf_app_link_route_speed(dest_hash: *const u8, dest_len: u32) -> i32 {
    if dest_hash.is_null() || dest_len == 0 {
        set_error("null dest hash");
        return -1;
    }
    let hash = unsafe { std::slice::from_raw_parts(dest_hash, dest_len as usize) };
    app_links::AppLinks::route_speed(hash) as i32
}

/// Register an app-link reconnect handler for a non-LXMF destination aspect.
///
/// Call this once per extra aspect during startup so the LXMF router
/// re-establishes app-links to those destinations on announce.
///
/// # Arguments
/// * `client`         – handle returned by `lxmf_client_start`.
/// * `aspect_filter`  – NUL-terminated ASCII string of the full aspect name,
///   e.g. `"rfed.delivery"`, `"rfed.channel.subscribe"`,
///   `"rfed.notify.register"`. Legacy parent aspects `"rfed.channel"` and
///   `"rfed.notify"` are still accepted during the soft-cut transition
///   (REFACTOR.md 2026-05-17).
///
/// Returns 0 on success, -1 on error (call `lxmf_last_error` for details).
#[no_mangle]
pub extern "C" fn lxmf_app_link_register_reconnect(
    client: u64,
    aspect_filter: *const c_char,
) -> i32 {
    with_client!(client, c, {
        let aspect = if aspect_filter.is_null() {
            set_error("null aspect_filter");
            return -1;
        } else {
            unsafe {
                match std::ffi::CStr::from_ptr(aspect_filter).to_str() {
                    Ok(s) => s.to_owned(),
                    Err(_) => {
                        set_error("aspect_filter is not valid UTF-8");
                        return -1;
                    }
                }
            }
        };
        match lxmf::router_register_app_link_reconnect_handler(c.router_handle, &aspect) {
            Ok(()) => 0,
            Err(e) => {
                set_error(e);
                -1
            }
        }
    })
}

/// Notify the router that the host's network reachability state has
/// changed (interface up/down, Wi-Fi ↔ cellular, etc.).
///
/// Triggers ONE fresh app-link establishment attempt for every registered
/// app-link that is not currently active or establishing. The router does
/// not retry on its own — call this from a network-state observer.
///
/// Returns 0 on success, -1 on error.
#[no_mangle]
pub extern "C" fn lxmf_app_link_network_changed(client: u64) -> i32 {
    with_client!(client, c, {
        match lxmf::router_app_link_network_changed(c.router_handle) {
            Ok(()) => 0,
            Err(e) => {
                set_error(e);
                -1
            }
        }
    })
}

/// Set the host lifecycle policy on the global app-link registry.
///
/// `policy`:
///   * `0` = Foreground (default; full triggers active)
///   * `1` = Background (hold links; suppress network-change retries and
///     post-ACTIVE auto-retries; announces still establish)
///   * `2` = Suspended (tear down all tracked links; suppress all triggers)
///
/// Returns 0 on success, -1 on error (invalid client handle or unknown policy).
#[no_mangle]
pub extern "C" fn lxmf_app_link_set_policy(client: u64, policy: u8) -> i32 {
    with_client!(client, c, {
        match lxmf::router_app_link_set_policy(c.router_handle, policy) {
            Ok(()) => 0,
            Err(e) => {
                set_error(e);
                -1
            }
        }
    })
}

/// Read the current host lifecycle policy. Returns the encoding documented
/// for `lxmf_app_link_set_policy`, or `0xFF` on error.
#[no_mangle]
pub extern "C" fn lxmf_app_link_policy(client: u64) -> u8 {
    let arc: Arc<Mutex<LxmfClient>> = match get_handle(client) {
        Some(h) => h,
        None => {
            set_error("invalid client handle");
            return 0xFF;
        }
    };
    let c = arc.lock().unwrap();
    match lxmf::router_app_link_policy(c.router_handle) {
        Ok(p) => p,
        Err(e) => {
            set_error(e);
            0xFF
        }
    }
}

/// Look up the Announce Display Name last heard from a destination hash
/// (DISPLAY_NAMES.md §5.1 `announceName`).
///
/// Reads the announce app-data stored in the Reticulum Identity table when
/// the announce was received and returns its name cleaned with the announce
/// rules (§3: "Anonymous Peer" is no name). Returns the number of bytes
/// written to `out_buf` (including the NUL terminator), or 0 if the announce
/// has no name or `out_buf` is too small.
///
/// The returned string is always NUL-terminated. A buffer of
/// `LXMF_DISPLAY_NAME_BUF_LEN` bytes holds every name; a smaller one loses
/// the longest names (0 cannot tell "too small" from "no name").
#[no_mangle]
pub extern "C" fn lxmf_client_recall_display_name(
    _client: u64,
    dest_hash: *const u8,
    dest_len: u32,
    out_buf: *mut c_char,
    buf_len: u32,
) -> i32 {
    let hash = if dest_hash.is_null() || dest_len == 0 {
        return 0;
    } else {
        unsafe { std::slice::from_raw_parts(dest_hash, dest_len as usize) }
    };

    let app_data = reticulum_rust::identity::Identity::recall_app_data(hash);
    let name = crate::display_name::announce_name_from_app_data(app_data.as_deref());

    match name {
        Some(n) if !n.is_empty() => {
            match CString::new(n.as_str()) {
                Ok(cstr) => {
                    let bytes = cstr.as_bytes_with_nul();
                    if out_buf.is_null() || (buf_len as usize) < bytes.len() {
                        return 0;
                    }
                    unsafe {
                        std::ptr::copy_nonoverlapping(
                            bytes.as_ptr() as *const c_char,
                            out_buf,
                            bytes.len(),
                        );
                    }
                    bytes.len() as i32
                }
                Err(_) => 0,
            }
        }
        _ => 0,
    }
}

// =========================================================================
// Display names (DISPLAY_NAMES.md)
// =========================================================================

/// Buffer size, NUL included, that holds any cleaned display name
/// (`MAX_NAME_BYTES` + 1). Mirrored as `LXMF_DISPLAY_NAME_BUF_LEN` in
/// CRetichatFFI.h.
pub const LXMF_DISPLAY_NAME_BUF_LEN: u32 = crate::display_name::MAX_NAME_BYTES as u32 + 1;

/// A C string argument as UTF-8: NULL or "" is `Ok(None)`; bytes that are
/// not UTF-8 are an error (§3 rule 1 would clean them to no name, which a
/// setter must not do silently).
unsafe fn optional_utf8(ptr: *const c_char) -> Result<Option<String>, String> {
    if ptr.is_null() {
        return Ok(None);
    }
    let bytes = CStr::from_ptr(ptr).to_bytes();
    if bytes.is_empty() {
        return Ok(None);
    }
    std::str::from_utf8(bytes)
        .map(|s| Some(s.to_string()))
        .map_err(|_| "display name is not valid UTF-8".to_string())
}

fn set_client_name(
    client: u64,
    name: *const c_char,
    set: fn(u64, Option<&str>) -> Result<Option<String>, String>,
) -> i32 {
    let arc: Arc<Mutex<LxmfClient>> = match get_handle(client) {
        Some(h) => h,
        None => {
            set_error("invalid client handle");
            return -1;
        }
    };
    let name = match unsafe { optional_utf8(name) } {
        Ok(name) => name,
        Err(e) => {
            set_error(e);
            return -1;
        }
    };
    let router_handle = arc.lock().unwrap().router_handle;
    match set(router_handle, name.as_deref()) {
        Ok(_) => 0,
        Err(e) => {
            set_error(e);
            -1
        }
    }
}

/// Set the Message Display Name (DISPLAY_NAMES.md §4.1) at runtime: the name
/// the router adds (key 0 of the Retichat field 0xD1) to outbound messages
/// by the name-ledger rule.
/// NULL or "" clears it; the name is cleaned (§3). Takes effect for the next
/// message, with no restart. Returns 0 on success, -1 on error.
#[no_mangle]
pub extern "C" fn lxmf_client_set_message_display_name(client: u64, name: *const c_char) -> i32 {
    set_client_name(client, name, lxmf::router_set_message_display_name)
}

/// Set the Announce Display Name (DISPLAY_NAMES.md §2.2) at runtime: the
/// PUBLIC name in this client's lxmf.delivery announce. NULL or "" (the
/// default) announces nil. Cleaned with the announce rules (§3; "Anonymous
/// Peer" is none). The next announce carries it. Returns 0 / -1.
#[no_mangle]
pub extern "C" fn lxmf_client_set_announce_display_name(client: u64, name: *const c_char) -> i32 {
    set_client_name(client, name, lxmf::router_set_announce_display_name)
}

/// Clean a display name exactly as the router does (DISPLAY_NAMES.md §3), for
/// the settings screens: `announce` non-zero applies the announce rule too
/// ("Anonymous Peer" is no name). Returns a NUL-terminated UTF-8 string (free
/// with `lxmf_free_string`), or NULL when the input cleans to no name. This
/// never fails; NULL always means "no name".
#[no_mangle]
pub extern "C" fn lxmf_display_name_clean(raw: *const u8, raw_len: u32, announce: i32) -> *mut c_char {
    let bytes: &[u8] = if raw.is_null() || raw_len == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(raw, raw_len as usize) }
    };
    let cleaned = if announce != 0 {
        crate::display_name::clean_announce(bytes)
    } else {
        crate::display_name::clean(bytes)
    };
    match cleaned {
        // A cleaned name holds no NUL (rule 3 removes C0 controls).
        Some(name) => string_to_cstr(&name),
        None => std::ptr::null_mut(),
    }
}

/// Decode the name entry, key 0 of the Retichat field 0xD1 (DISPLAY_NAMES.md
/// §2.1, §3; a 0xD1 that is not a map is absent), from the msgpack fields
/// buffer a delivery callback hands over (`fields_raw`). Returns a heap
/// buffer (free with `lxmf_free_bytes`), always at least 3 bytes:
///
/// ```text
/// [0]      name_state  0 = absent, 1 = clear, 2 = name
/// [1..3]   name_len    u16 BE (0 unless state is 2)
/// [3..]    name        cleaned UTF-8
/// ```
///
/// Whether to accept it depends on the message's signature (§5.2); that is
/// the caller's rule. Returns NULL only if `out_len` is NULL.
#[no_mangle]
pub extern "C" fn lxmf_display_name_decode(fields_raw: *const u8, fields_len: u32, out_len: *mut u32) -> *mut u8 {
    if out_len.is_null() {
        set_error("out_len is NULL");
        return std::ptr::null_mut();
    }
    let bytes: &[u8] = if fields_raw.is_null() || fields_len == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(fields_raw, fields_len as usize) }
    };
    let trailer = crate::display_name::decode_fields_bytes(bytes).to_trailer();
    let len = trailer.len() as u32;
    let mut boxed = trailer.into_boxed_slice();
    let ptr = boxed.as_mut_ptr();
    std::mem::forget(boxed);
    unsafe { *out_len = len; }
    ptr
}

// =========================================================================
// Outbound messages
// =========================================================================

/// Create a new outbound message.
///
/// The client's identity is used for signing and source addressing.
/// The caller only supplies the recipient, content, and delivery method.
///
/// `method`: 1 = opportunistic, 2 = direct, 3 = propagated.
///
/// Returns a message handle (>0) or 0 on error.
/// Optionally decorate with [`lxmf_message_add_field`] /
/// [`lxmf_message_add_attachment`] before sending.
#[no_mangle]
pub extern "C" fn lxmf_message_new(
    client: u64,
    dest_hash: *const u8,
    dest_len: u32,
    content: *const c_char,
    title: *const c_char,
    method: u8,
) -> u64 {
    let arc: Arc<Mutex<LxmfClient>> = match get_handle(client) {
        Some(h) => h,
        None => {
            set_error("invalid client handle");
            return 0;
        }
    };
    let c = arc.lock().unwrap();

    let dh = if dest_hash.is_null() || dest_len == 0 {
        set_error("null dest hash");
        return 0;
    } else {
        unsafe { std::slice::from_raw_parts(dest_hash, dest_len as usize) }
    };
    let ct = unsafe { cstr_to_string(content) };
    let ti = unsafe { cstr_to_string(title) };

    match c.create_message(dh, &ct, &ti, method) {
        Ok(h) => h,
        Err(e) => {
            set_error(e);
            0
        }
    }
}

/// Add a string-valued field to a message.
/// `key` is an LXMF field ID (e.g. 0xA0 for group ID). 0xD1, the Retichat
/// field, is refused: set its entries with `lxmf_message_set_retichat_*`.
/// Returns 0 on success, -1 on error.
#[no_mangle]
pub extern "C" fn lxmf_message_add_field(
    msg: u64,
    key: u8,
    value: *const c_char,
) -> i32 {
    let v = unsafe { cstr_to_string(value) };
    match lxmf::message_add_field_string(msg, key, &v) {
        Ok(()) => 0,
        Err(e) => {
            set_error(e);
            -1
        }
    }
}

/// Add a boolean-valued field to a message. 0xD1 is refused, as above.
/// Returns 0 on success, -1 on error.
#[no_mangle]
pub extern "C" fn lxmf_message_add_field_bool(msg: u64, key: u8, value: i32) -> i32 {
    match lxmf::message_add_field_bool(msg, key, value != 0) {
        Ok(()) => 0,
        Err(e) => {
            set_error(e);
            -1
        }
    }
}

/// Set a string entry of the Retichat field 0xD1 (DISPLAY_NAMES.md §10):
/// the message's fields get `{0xD1: {key: value}}`, merged with the entries
/// already there (ascending key order; one byte per key on the wire).
/// `key` must be 1..=127: key 0 is the display name, which only the router
/// writes. Of the defined keys (§10 table) only 8 is not a string.
/// `value` must be non-NULL UTF-8.
/// Returns 0 on success, -1 on error (`lxmf_last_error`), changing nothing.
#[no_mangle]
pub extern "C" fn lxmf_message_set_retichat_string(msg: u64, key: i32, value: *const c_char) -> i32 {
    if value.is_null() {
        set_error("value is NULL");
        return -1;
    }
    let value = match unsafe { CStr::from_ptr(value) }.to_str() {
        Ok(v) => v,
        Err(_) => {
            set_error("value is not UTF-8");
            return -1;
        }
    };
    match lxmf::message_set_retichat_string(msg, key as i64, value) {
        Ok(()) => 0,
        Err(e) => {
            set_error(e);
            -1
        }
    }
}

/// Set a bool entry of the Retichat field 0xD1 (§10), as
/// `lxmf_message_set_retichat_string`; of the defined keys only 8
/// (RF_GROUP_RELAY_DONE) is a bool. `value` non-zero is true.
/// Returns 0 on success, -1 on error (`lxmf_last_error`), changing nothing.
#[no_mangle]
pub extern "C" fn lxmf_message_set_retichat_bool(msg: u64, key: i32, value: i32) -> i32 {
    match lxmf::message_set_retichat_bool(msg, key as i64, value != 0) {
        Ok(()) => 0,
        Err(e) => {
            set_error(e);
            -1
        }
    }
}

/// Make a message a reaction (upstream FIELD_REACTION 0x40,
/// REACTIONS-DESIGN.md): `to` is `to_len` bytes, the target's 32-byte LXMF
/// hash or, in a Group, its 16-byte post id; `content` is non-NULL UTF-8,
/// empty to remove a reaction, at most 64 bytes.
/// Returns 0 on success, -1 on error (`lxmf_last_error`), changing nothing.
#[no_mangle]
pub extern "C" fn lxmf_message_set_reaction(
    msg: u64,
    to: *const u8,
    to_len: u32,
    content: *const c_char,
) -> i32 {
    if to.is_null() || content.is_null() {
        set_error("to or content is NULL");
        return -1;
    }
    let to = unsafe { std::slice::from_raw_parts(to, to_len as usize) };
    let content = match unsafe { CStr::from_ptr(content) }.to_str() {
        Ok(c) => c,
        Err(_) => {
            set_error("content is not UTF-8");
            return -1;
        }
    };
    match lxmf::message_set_reaction(msg, to, content) {
        Ok(()) => 0,
        Err(e) => {
            set_error(e);
            -1
        }
    }
}

/// Set a message's FIELD_IMAGE (0x06) to `[image_type, data]`, how MeshChat
/// and Sideband send a picture (lxmf::message_set_image: the type 1 to 16
/// ASCII letters or digits, such as "jpg", the data not empty; one image).
/// Returns 0 on success, -1 on error (lxmf_last_error says why).
#[no_mangle]
pub extern "C" fn lxmf_message_set_image(
    msg: u64,
    image_type: *const c_char,
    data: *const u8,
    data_len: u32,
) -> i32 {
    if image_type.is_null() || data.is_null() {
        set_error("image_type or data is NULL");
        return -1;
    }
    let image_type = match unsafe { CStr::from_ptr(image_type) }.to_str() {
        Ok(t) => t,
        Err(_) => {
            set_error("image_type is not UTF-8");
            return -1;
        }
    };
    let data = unsafe { std::slice::from_raw_parts(data, data_len as usize) };
    match lxmf::message_set_image(msg, image_type, data) {
        Ok(()) => 0,
        Err(e) => {
            set_error(e);
            -1
        }
    }
}

/// Add a file attachment to a message.
/// Returns 0 on success, -1 on error.
#[no_mangle]
pub extern "C" fn lxmf_message_add_attachment(
    msg: u64,
    filename: *const c_char,
    data: *const u8,
    data_len: u32,
) -> i32 {
    let f = unsafe { cstr_to_string(filename) };
    let d = if data.is_null() || data_len == 0 {
        Vec::new()
    } else {
        unsafe { std::slice::from_raw_parts(data, data_len as usize).to_vec() }
    };
    match lxmf::message_add_attachment(msg, &f, &d) {
        Ok(()) => 0,
        Err(e) => {
            set_error(e);
            -1
        }
    }
}

/// Clone a message as a fresh PROPAGATED message.
/// Returns a new handle, or 0 on error.
#[no_mangle]
pub extern "C" fn lxmf_message_clone_propagated(msg: u64) -> u64 {
    match lxmf::message_clone_propagated(msg) {
        Ok(handle) => handle,
        Err(e) => {
            set_error(e);
            0
        }
    }
}

/// Submit a message for delivery.
/// Returns 0 on success, -1 on error.
#[no_mangle]
pub extern "C" fn lxmf_message_send(client: u64, msg: u64) -> i32 {
    with_client!(client, c, {
        match c.send_message(msg) {
            Ok(()) => 0,
            Err(e) => {
                set_error(e);
                -1
            }
        }
    })
}

/// Submit a message via the top-level `AppLinks::send` pipeline.
///
/// Same as [`lxmf_message_send`] but routes through
/// `reticulum_rust::AppLinks::send` so the iface-race + 2 s liveness
/// cache pick the best interface before LXMF dispatches. No client/router
/// handle is needed — the global router registered by `lxmf_router_create`
/// is used automatically.
///
/// Returns 0 on success, -1 on error (see `lxmf_last_error()`).
#[no_mangle]
pub extern "C" fn lxmf_message_send_via_app_links(msg: u64) -> i32 {
    match lxmf::message_send_via_app_links(msg) {
        Ok(()) => 0,
        Err(e) => {
            set_error(e);
            -1
        }
    }
}

/// Forget the cached liveness winner for the given destination hash so
/// the next `lxmf_message_send_via_app_links` re-races interfaces.
///
/// `dest_hash` must point to a `dest_len`-byte hash (typically 16). Hosts
/// call this on known network-state changes (iOS WiFi→cellular, Android
/// connectivity flips) where the cached iface may have gone offline.
///
/// Returns 0 on success, -1 if `dest_hash` is null.
#[no_mangle]
pub extern "C" fn lxmf_app_links_invalidate_liveness(
    dest_hash: *const u8,
    dest_len: u32,
) -> i32 {
    if dest_hash.is_null() || dest_len == 0 {
        set_error("null or empty dest_hash".to_string());
        return -1;
    }
    let slice = unsafe { std::slice::from_raw_parts(dest_hash, dest_len as usize) };
    lxmf::app_links_invalidate_liveness(slice);
    0
}

/// Get message delivery state.
/// Returns state byte (>=0) or -1 on error.
#[no_mangle]
pub extern "C" fn lxmf_message_state(msg: u64) -> i32 {
    match lxmf::message_get_state(msg) {
        Ok(s) => s as i32,
        Err(e) => {
            set_error(e);
            -1
        }
    }
}

/// Get message transfer progress (0.0–1.0).
#[no_mangle]
pub extern "C" fn lxmf_message_progress(msg: u64) -> f32 {
    match lxmf::message_get_progress(msg) {
        Ok(p) => p,
        Err(e) => {
            set_error(e);
            -1.0
        }
    }
}

/// Get message hash.  Writes to `out_buf`.
/// Returns bytes written, or -1 on error.
#[no_mangle]
pub extern "C" fn lxmf_message_hash(msg: u64, out_buf: *mut u8, buf_len: u32) -> i32 {
    match lxmf::message_get_hash(msg) {
        Ok(h) => {
            if buf_len < h.len() as u32 {
                set_error("buffer too small");
                return -1;
            }
            unsafe {
                std::ptr::copy_nonoverlapping(h.as_ptr(), out_buf, h.len());
            }
            h.len() as i32
        }
        Err(e) => {
            set_error(e);
            -1
        }
    }
}

/// Destroy a message handle.
/// Returns 0 on success, -1 on error.
#[no_mangle]
pub extern "C" fn lxmf_message_destroy(msg: u64) -> i32 {
    if destroy_handle(msg) {
        0
    } else {
        set_error("invalid message handle");
        -1
    }
}

// =========================================================================
// Utility
// =========================================================================

/// Process outbound message queue (retries, link management).
/// Returns 0 on success, -1 on error.
#[no_mangle]
pub extern "C" fn lxmf_client_process_outbound(client: u64) -> i32 {
    with_client!(client, c, {
        match c.process_outbound() {
            Ok(()) => 0,
            Err(e) => {
                set_error(e);
                -1
            }
        }
    })
}

/// Persist path table and cached data to disk.
#[no_mangle]
pub extern "C" fn lxmf_client_persist(client: u64) {
    let arc: Arc<Mutex<LxmfClient>> = match get_handle(client) {
        Some(h) => h,
        None => return,
    };
    let c = arc.lock().unwrap();
    c.persist();
}

#[cfg(test)]
mod display_name_buffer_tests {
    use super::*;
    use reticulum_rust::identity::Identity;
    use rmpv::Value;

    /// The longest valid name is 64 four-byte scalars: 256 bytes plus the
    /// NUL. A caller that sizes its buffer by `LXMF_DISPLAY_NAME_BUF_LEN`
    /// gets it back; the 256-byte buffer iOS used reported "no name".
    #[test]
    fn the_longest_announce_name_fits_the_documented_buffer() {
        let longest = "\u{1F600}".repeat(crate::display_name::MAX_SCALARS);
        assert_eq!(longest.len(), crate::display_name::MAX_NAME_BYTES);
        assert_eq!(crate::display_name::clean(longest.as_bytes()).as_deref(), Some(longest.as_str()), "§3 keeps all 64");

        let identity = Identity::new(true);
        let public_key = identity.get_public_key().unwrap();
        let hash = crate::channel::lxmf_delivery_hash_for_public_key(&public_key).unwrap();
        let mut app_data = Vec::new();
        rmpv::encode::write_value(&mut app_data, &Value::Array(vec![Value::Binary(longest.as_bytes().to_vec()), Value::Nil])).unwrap();
        Identity::remember_destination(&hash, &public_key, Some(app_data)).unwrap();

        let recall = |buf_len: u32| {
            let mut buf = vec![0 as c_char; buf_len as usize];
            let written = lxmf_client_recall_display_name(0, hash.as_ptr(), hash.len() as u32, buf.as_mut_ptr(), buf_len);
            (written, buf)
        };
        let (written, buf) = recall(LXMF_DISPLAY_NAME_BUF_LEN);
        assert_eq!(written as u32, LXMF_DISPLAY_NAME_BUF_LEN);
        assert_eq!(unsafe { CStr::from_ptr(buf.as_ptr()) }.to_str().unwrap(), longest);
        assert_eq!(recall(256).0, 0, "one byte short loses the name");
    }
}

#[cfg(test)]
mod retichat_field_export_tests {
    use super::*;
    use reticulum_rust::destination::{Destination, DestinationType};
    use reticulum_rust::identity::Identity;

    fn message_handle() -> (u64, Arc<Mutex<crate::LXMessage>>) {
        let dest = |inbound: bool| {
            let identity = Some(Identity::new(true));
            let aspects = vec!["delivery".to_string()];
            if inbound {
                Destination::new_inbound(identity, DestinationType::Single, "lxmf".into(), aspects).unwrap()
            } else {
                Destination::new_outbound(identity, DestinationType::Single, "lxmf".into(), aspects).unwrap()
            }
        };
        let msg = crate::LXMessage::new(
            Some(dest(false)), Some(dest(true)), Some(b"hi".to_vec()), Some(Vec::new()), None,
            Some(crate::LXMessage::DIRECT), None, None, None, false,
        )
        .unwrap();
        let arc = Arc::new(Mutex::new(msg));
        (store_handle(arc.clone()), arc)
    }

    fn last_error() -> String {
        let ptr = lxmf_last_error();
        assert!(!ptr.is_null(), "an error was set");
        let text = unsafe { CStr::from_ptr(ptr) }.to_string_lossy().into_owned();
        lxmf_free_string(ptr);
        text
    }

    #[test]
    fn set_retichat_exports() {
        let (handle, arc) = message_handle();
        let g = CString::new("g").unwrap();
        assert_eq!(lxmf_message_set_retichat_string(handle, 1, g.as_ptr()), 0);
        assert_eq!(lxmf_message_set_retichat_bool(handle, 8, 1), 0);
        let fields = arc.lock().unwrap().fields.clone();
        let mut bytes = Vec::new();
        rmpv::encode::write_value(&mut bytes, &fields).unwrap();
        assert_eq!(bytes, vec![0x81, 0xcc, 0xd1, 0x82, 0x01, 0xa1, b'g', 0x08, 0xc3]);

        assert_eq!(lxmf_message_set_retichat_string(handle, 0, g.as_ptr()), -1);
        assert!(last_error().contains("key 0"));
        assert_eq!(lxmf_message_set_retichat_bool(handle, 0, 1), -1);
        assert_eq!(lxmf_message_set_retichat_string(handle, 128, g.as_ptr()), -1);
        assert!(last_error().contains("1..=127"));
        assert_eq!(lxmf_message_set_retichat_string(handle, 3, std::ptr::null()), -1);
        assert!(last_error().contains("NULL"));
        let bad = [0xffu8, 0];
        assert_eq!(lxmf_message_set_retichat_string(handle, 3, bad.as_ptr() as *const c_char), -1);
        assert!(last_error().contains("UTF-8"));
        assert_eq!(lxmf_message_add_field(handle, 0xD1, g.as_ptr()), -1, "the generic setter refuses 0xD1");
        let mut after = Vec::new();
        rmpv::encode::write_value(&mut after, &arc.lock().unwrap().fields).unwrap();
        assert_eq!(after, bytes, "no refused call changed the message");
    }
}
