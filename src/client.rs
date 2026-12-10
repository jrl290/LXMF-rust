//! High-level LXMF client, composed on top of [`ReticulumClient`].
//!
//! `LxmfClient` adds the LXMF protocol layer (router, delivery endpoint,
//! ratchets, propagation sync, messaging) to a running Reticulum transport
//! instance.  Consumers supply a [`ClientConfig`] and optional callbacks.

use std::sync::Arc;

use reticulum_rust::client::{ReticulumClient, ReticulumConfig};

use crate::ffi as lxmf;
use crate::ffi::ReceivedMessage;

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Everything needed to stand up an LXMF client.
pub struct ClientConfig {
    /// Path to the Reticulum config directory (contains the `config` file).
    pub config_dir: String,

    /// Path to the LXMF storage directory.
    /// **Note**: `LXMRouter` internally appends `/lxmf` to this path.
    pub lxmf_storage_path: String,

    /// Path to the identity file.  If it doesn't exist and
    /// `create_identity` is `true`, a new identity will be generated.
    pub identity_path: String,

    /// Create a new identity if the file doesn't exist.
    pub create_identity: bool,

    /// The initial Message Display Name (DISPLAY_NAMES.md §4.1): sent inside
    /// messages, never announced. Empty = none. The Announce Display Name
    /// starts empty; see `LxmfClient::set_announce_display_name`.
    pub display_name: String,

    /// Log level (0–7, or -1 for default).
    pub log_level: i32,

    /// Stamp cost for the delivery endpoint (`None` = no stamps).
    pub stamp_cost: Option<f64>,

    /// Retichat iOS app only (Reticulum-rust PARITY-AUDIT-1.5.2.md A29, a
    /// named departure, off = `None`): a directory that receives the
    /// identical delivery ratchet file after every write of it, applied
    /// before the delivery destination can announce. See
    /// `LXMRouter::set_ratchets_mirror_dir`.
    pub ratchets_mirror_dir: Option<String>,

    /// Retichat iOS Notification Service Extension only (A29, off = `false`):
    /// the delivery ratchets are read-only, from before `enable_ratchets` and
    /// before the delivery destination can announce. See
    /// `LXMRouter::set_ratchets_frozen`.
    pub ratchets_frozen: bool,
}

// ---------------------------------------------------------------------------
// Callbacks
// ---------------------------------------------------------------------------

/// Optional callbacks a consumer wires up *before* calling `start()`.
#[derive(Default)]
pub struct ClientCallbacks {
    pub on_delivery: Option<Arc<dyn Fn(ReceivedMessage) + Send + Sync>>,
    pub on_announce: Option<Arc<dyn Fn(&[u8], Option<String>) + Send + Sync>>,
    pub on_sync_complete: Option<Arc<dyn Fn(u32) + Send + Sync>>,
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

/// A running LXMF client.
///
/// Owns a [`ReticulumClient`] (transport + identity) and adds LXMF-specific
/// protocol state (router, delivery destination, ratchets).
pub struct LxmfClient {
    /// The underlying Reticulum transport client.
    pub rns: ReticulumClient,

    pub router_handle: u64,
    pub dest_handle: u64,

    /// The 16-byte LXMF delivery destination hash.
    pub dest_hash: Vec<u8>,
}

impl LxmfClient {
    /// Stand up the full Reticulum + LXMF stack.
    pub fn start(
        config: ClientConfig,
        callbacks: ClientCallbacks,
    ) -> Result<Self, String> {
        // 1–2. Init transport + identity via ReticulumClient
        let rns_config = ReticulumConfig {
            config_dir: config.config_dir,
            identity_path: config.identity_path,
            create_identity: config.create_identity,
            log_level: config.log_level,
        };
        let rns_client = ReticulumClient::start(rns_config)?;

        let dest_hash = rns_client.destination_hash("lxmf", &["delivery"])?;

        // 3. Create router + register delivery endpoint
        let router_handle = lxmf::router_create(
            rns_client.identity_handle,
            &config.lxmf_storage_path,
        )?;

        // Before the delivery destination exists: it is created, loads its
        // ratchets and is registered with Transport (which can announce it
        // from then on) with these already in place.
        if config.ratchets_frozen {
            lxmf::router_set_ratchets_frozen(router_handle, true)?;
        }
        if let Some(dir) = config.ratchets_mirror_dir.as_deref() {
            lxmf::router_set_ratchets_mirror_dir(router_handle, Some(dir))?;
        }

        let display = if config.display_name.is_empty() {
            None
        } else {
            Some(config.display_name.as_str())
        };
        let dest_handle = lxmf::router_register_delivery(
            router_handle,
            rns_client.identity_handle,
            display,
            config.stamp_cost,
        )?;

        // 4. Wire callbacks
        if let Some(cb) = callbacks.on_delivery {
            lxmf::router_set_delivery_callback(router_handle, cb)?;
        }
        if let Some(cb) = callbacks.on_announce {
            lxmf::router_set_announce_callback(router_handle, cb)?;
        }
        if let Some(cb) = callbacks.on_sync_complete {
            lxmf::router_set_sync_complete_callback(router_handle, cb)?;
        }

        Ok(LxmfClient {
            rns: rns_client,
            router_handle,
            dest_handle,
            dest_hash,
        })
    }

    /// Retichat iOS only (A29): mirror the delivery ratchet file into `dir`
    /// (`None` stops), on every copy of the delivery destination: the
    /// router's, Transport's registered one and this client's handle. Prefer
    /// `ClientConfig::ratchets_mirror_dir`, in place before anything can
    /// announce; set here, a rotation already under way is not mirrored.
    pub fn set_ratchets_mirror_dir(&self, dir: Option<&str>) -> Result<(), String> {
        lxmf::router_set_ratchets_mirror_dir(self.router_handle, dir)?;
        let mirror = dir.map(|d| crate::lxm_router::ratchets_mirror_file(d, &self.dest_hash));
        reticulum_rust::ffi::with_handle_mut(self.dest_handle, |d: &mut reticulum_rust::destination::Destination| {
            d.set_ratchets_mirror_path(mirror)
        })
        .ok_or_else(|| "invalid delivery destination handle".to_string())
    }

    /// Retichat iOS Notification Service Extension only (A29): make the
    /// delivery ratchets read-only (or writable again), on every copy of the
    /// delivery destination. Prefer `ClientConfig::ratchets_frozen`, in place
    /// before `enable_ratchets` and before anything can announce.
    pub fn set_ratchets_frozen(&self, frozen: bool) -> Result<(), String> {
        lxmf::router_set_ratchets_frozen(self.router_handle, frozen)?;
        reticulum_rust::ffi::with_handle_mut(self.dest_handle, |d: &mut reticulum_rust::destination::Destination| {
            d.set_ratchets_frozen(frozen)
        })
        .ok_or_else(|| "invalid delivery destination handle".to_string())
    }

    /// DISPLAY_NAMES.md §4.1: change the Message Display Name at runtime.
    /// Returns the cleaned name that will be sent (`None` for none).
    pub fn set_message_display_name(&self, name: Option<&str>) -> Result<Option<String>, String> {
        lxmf::router_set_message_display_name(self.router_handle, name)
    }

    /// DISPLAY_NAMES.md §2.2: change the Announce Display Name at runtime;
    /// the next announce carries it. Returns the cleaned name (`None` for none).
    pub fn set_announce_display_name(&self, name: Option<&str>) -> Result<Option<String>, String> {
        lxmf::router_set_announce_display_name(self.router_handle, name)
    }

    /// LXMF 1.3.2: set fractional inbound delivery stamp cost (`f64`, None clears).
    pub fn set_inbound_stamp_cost(&self, stamp_cost: Option<f64>) -> Result<bool, String> {
        lxmf::router_set_inbound_stamp_cost(self.router_handle, &self.dest_hash, stamp_cost)
    }

    /// LXMF 1.3.2: set RNS 1.6.2 destination stamp value (`f64`) on the delivery destination.
    pub fn set_delivery_stamp_value(&self, stamp_value: f64) -> Result<bool, String> {
        lxmf::router_set_delivery_stamp_value(self.router_handle, &self.dest_hash, stamp_value)
    }

    /// Convenience: the 16-byte identity hash (delegated to ReticulumClient).
    pub fn identity_hash(&self) -> &[u8] {
        &self.rns.identity_hash
    }

    /// Convenience: the identity handle (delegated to ReticulumClient).
    pub fn identity_handle(&self) -> u64 {
        self.rns.identity_handle
    }

    // -------------------------------------------------------------------
    // Propagation
    // -------------------------------------------------------------------

    pub fn set_propagation_node(
        &self,
        node_hash: &[u8],
    ) -> Result<(), String> {
        lxmf::router_set_propagation_node(self.router_handle, node_hash)
    }

    pub fn sync_from_propagation_node(
        &self,
        node_hash: &[u8],
    ) -> Result<(), String> {
        lxmf::router_set_propagation_node(self.router_handle, node_hash)?;
        lxmf::router_request_messages(self.router_handle, self.rns.identity_handle)
    }

    pub fn ingest_propagated_lxmf(&self, lxmf_data: &[u8]) -> Result<bool, String> {
        lxmf::router_ingest_propagated_lxmf(self.router_handle, lxmf_data)
    }

    pub fn propagation_state(&self) -> Result<u8, String> {
        lxmf::router_get_propagation_state(self.router_handle)
    }

    pub fn propagation_progress(&self) -> Result<f64, String> {
        lxmf::router_get_propagation_progress(self.router_handle)
    }

    pub fn cancel_propagation(&self) -> Result<(), String> {
        lxmf::router_cancel_propagation(self.router_handle)
    }

    pub fn peer_link_status(&self, dest_hash: &[u8]) -> Result<u8, String> {
        lxmf::router_peer_link_status(self.router_handle, dest_hash)
    }

    // -------------------------------------------------------------------
    // App links
    // -------------------------------------------------------------------

    pub fn app_link_open(
        &self,
        dest_hash: &[u8],
        app_name: &str,
        aspects: &[&str],
    ) -> Result<(), String> {
        lxmf::router_app_link_open(self.router_handle, dest_hash, app_name, aspects)
    }

    pub fn app_link_open_persistent(
        &self,
        dest_hash: &[u8],
        app_name: &str,
        aspects: &[&str],
    ) -> Result<(), String> {
        lxmf::router_app_link_open_persistent(self.router_handle, dest_hash, app_name, aspects)
    }

    pub fn app_link_close(&self, dest_hash: &[u8]) -> Result<(), String> {
        lxmf::router_app_link_close(self.router_handle, dest_hash)
    }

    pub fn app_link_status(&self, dest_hash: &[u8]) -> Result<u8, String> {
        lxmf::router_app_link_status(self.router_handle, dest_hash)
    }

    /// Get the LinkHandle for an active app-link, if available.
    /// Used to send requests on an existing app-link instead of opening
    /// a fresh link per request.
    pub fn app_link_get_handle(&self, dest_hash: &[u8])
        -> Result<Option<reticulum_rust::link::LinkHandle>, String>
    {
        lxmf::router_app_link_get_handle(self.router_handle, dest_hash)
    }

    pub fn app_link_reopen(&self, dest_hash: &[u8]) -> Result<(), String> {
        lxmf::router_app_link_reopen(self.router_handle, dest_hash)
    }

    pub fn register_app_link_packet_callback(
        &self,
        dest_hash: &[u8],
        cb: Arc<dyn Fn(&[u8]) + Send + Sync>,
    ) -> Result<(), String> {
        lxmf::router_register_app_link_packet_callback(self.router_handle, dest_hash, cb)
    }

    pub fn app_link_send(
        &self,
        dest_hash: &[u8],
        app_name: &str,
        aspects: &[&str],
        payload: Vec<u8>,
        on_delivered: Arc<dyn Fn() + Send + Sync + 'static>,
        on_failed: Arc<dyn Fn() + Send + Sync + 'static>,
    ) -> Result<(), String> {
        lxmf::router_app_link_send(
            self.router_handle,
            dest_hash,
            app_name,
            aspects,
            payload,
            on_delivered,
            on_failed,
        )
    }

    /// Notify the router that the host's network reachability state has
    /// changed (interface up/down, Wi-Fi ↔ cellular, etc.). Triggers one
    /// fresh app-link establishment attempt for every registered link not
    /// currently active or establishing. Safe to call repeatedly.
    pub fn app_link_network_changed(&self) -> Result<(), String> {
        lxmf::router_app_link_network_changed(self.router_handle)
    }

    // -------------------------------------------------------------------
    // Announce
    // -------------------------------------------------------------------

    pub fn announce(&self) -> Result<(), String> {
        lxmf::router_announce(self.router_handle, &self.dest_hash)
    }

    /// Opt this client's delivery destination into Transport's announce
    /// daemon: re-announced every `refresh_secs` seconds on every online
    /// interface and once when an interface comes online, both held per
    /// interface to that period (30 min without one). The application's
    /// own announces are never held (Reticulum-rust PARITY-AUDIT B22).
    pub fn publish(&self, refresh_secs: f64) -> Result<(), String> {
        // The router's announce app_data (name and stamp cost), which it keeps
        // current in the published entry when either changes.
        lxmf::router_publish_destination(self.router_handle, &self.dest_hash, refresh_secs)
    }

    /// Remove this client's delivery destination from the announce
    /// daemon's published set.
    pub fn unpublish(&self) -> Result<(), String> {
        reticulum_rust::ffi::transport_unpublish_destination(&self.dest_hash);
        Ok(())
    }

    pub fn watch_destination(&self, dest_hash: &[u8]) -> Result<(), String> {
        lxmf::router_watch_destination(self.router_handle, dest_hash)
    }

    // -------------------------------------------------------------------
    // Outbound messages
    // -------------------------------------------------------------------

    pub fn process_outbound(&self) -> Result<(), String> {
        lxmf::router_process_outbound(self.router_handle)
    }

    // -------------------------------------------------------------------
    // Callbacks (set after start)
    // -------------------------------------------------------------------

    pub fn set_delivery_callback(
        &self,
        cb: Arc<dyn Fn(ReceivedMessage) + Send + Sync>,
    ) -> Result<(), String> {
        lxmf::router_set_delivery_callback(self.router_handle, cb)
    }

    pub fn set_announce_callback(
        &self,
        cb: Arc<dyn Fn(&[u8], Option<String>) + Send + Sync>,
    ) -> Result<(), String> {
        lxmf::router_set_announce_callback(self.router_handle, cb)
    }

    pub fn set_sync_complete_callback(
        &self,
        cb: Arc<dyn Fn(u32) + Send + Sync>,
    ) -> Result<(), String> {
        lxmf::router_set_sync_complete_callback(self.router_handle, cb)
    }

    pub fn set_message_state_callback(
        &self,
        cb: Arc<dyn Fn(&[u8], u8) + Send + Sync>,
    ) -> Result<(), String> {
        lxmf::router_set_message_state_callback(self.router_handle, cb)
    }

    /// Set, or with `None` remove, the router's propagation carrier
    /// (`LXMRouter::set_propagation_carrier`). Returns the node it reaches.
    pub fn set_propagation_carrier(
        &self,
        carrier: Option<crate::lxm_router::PropagationCarrier>,
    ) -> Result<Option<Vec<u8>>, String> {
        lxmf::router_set_propagation_carrier(self.router_handle, carrier)
    }

    /// Register a callback fired whenever an APP_LINK transitions status.
    /// The callback is `(dest_hash, status)` where status is one of
    /// `APP_LINK_NONE` (0), `APP_LINK_PATH_REQUESTED` (1),
    /// `APP_LINK_ESTABLISHING` (2), `APP_LINK_ACTIVE` (3),
    /// `APP_LINK_DISCONNECTED` (4), or the event `APP_LINK_RECOVERED` (5): the
    /// held link was STALE and heard its peer again; it is ACTIVE, and 5 is
    /// never a state `status` returns.  Multiple callbacks may be registered.
    pub fn register_app_link_status_callback(
        &self,
        cb: Arc<dyn Fn(&[u8], u8) + Send + Sync>,
    ) -> Result<(), String> {
        // Adapt the (hash, status, _link) registry callback to (hash, status).
        let cb_outer = cb.clone();
        let adapter: app_links::AppLinkStatusCallback =
            std::sync::Arc::new(move |hash: &[u8], status: u8, _link| {
                cb_outer(hash, status);
            });
        lxmf::router_register_app_link_status_callback(self.router_handle, adapter)
    }

    // -------------------------------------------------------------------
    // Messages
    // -------------------------------------------------------------------

    pub fn create_message(
        &self,
        dest_hash: &[u8],
        content: &str,
        title: &str,
        method: u8,
    ) -> Result<u64, String> {
        lxmf::message_create(
            dest_hash,
            &self.dest_hash,
            content,
            title,
            method,
            self.rns.identity_handle,
        )
    }

    pub fn send_message(&self, msg_handle: u64) -> Result<(), String> {
        lxmf::message_send(self.router_handle, msg_handle)
    }

    // -------------------------------------------------------------------
    // Lifetime
    // -------------------------------------------------------------------

    /// Persist path table and cached data to disk.
    pub fn persist(&self) {
        self.rns.persist();
    }

    /// Shut down: destroy router, then delegate identity + transport to ReticulumClient.
    pub fn shutdown(&self) -> Result<(), String> {
        lxmf::router_destroy(self.router_handle)?;
        // The app-link registry outlives the Reticulum instance; drop it so a
        // client started later in this process inherits no dead links.
        app_links::AppLinks::close_all();
        self.rns.shutdown()
    }
}
