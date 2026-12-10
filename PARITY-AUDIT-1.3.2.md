# Bit-for-Bit Parity Audit: `WickedBravus/LXMF-rust` (`0.9.4`) -> Upstream `markqvist/LXMF` `v1.3.2`

**Audit Scope**
- **Rust Baseline Audited:** `https://github.com/WickedBravus/LXMF-rust`, commit `128e657` (*"Round a fractional propagation flexibility down"*), reporting `src/version.rs = "0.9.4"`
- **Authoritative Upstream Reference:** `https://github.com/markqvist/LXMF`, tag `1.3.2` (commit `15ca16f`, paired with `markqvist/Reticulum` `v1.6.2` / `WickedBravus/Reticulum-rust` branch `rns-1.6.2` commit `5e754c6`)
- **Mode:** Audit only (no source edits made to `LXMF-rust` or outer RetiGate `/src`)

---

## 1. Executive Verdict

**`WickedBravus/LXMF-rust` (`128e657`) is currently NOT wire-compatible with stock upstream `LXMF 1.3.2` on RNS `1.6.2` networks.**

Although commit `128e657` patched a partial workaround so `LXMF-rust` does not crash when decoding fractional stamp costs in `LXMF 1.3.2` announces, there are **5 P0 wire-breaking gaps** and **7 P1 behavioral/reliability gaps** between `LXMF-rust` (`0.9.4` baseline) and `markqvist/LXMF 1.3.2`:

1. **Non-expanded universal stamps (`cabeb74` / `fbcb642`) are completely missing:** `LXMF-rust` only generates and validates **legacy expanded workblocks** (`3000` / `1000` / `25` HKDF rounds). Any stock `LXMF 1.3.2` peer sending a stamped delivery message, propagated message, or peering key using `1.3.2`'s default non-expanded workblock (`expand_rounds = 0`) is **rejected as invalid** by `LXMF-rust`. Conversely, `LXMF-rust` generating legacy expanded stamps to meet `1.3.2`'s new `22.5` / `23.2` costs burns orders of magnitude more CPU/battery than intended.
2. **Propagation Node announces are rejected by all `LXMF 1.3.2` peers (`3dd621c`):** `1.3.2` made `PN_META_IMPL_NAME (0xFE)` and `PN_META_VERSION (0x00)` mandatory in PN announce metadata (`data[6]`). `LXMF-rust`'s `get_propagation_node_announce_metadata()` emits neither.
3. **Fractional `f64` stamp costs & transitional announce arrays (`6e898e6`) are missing:** `LXMF-rust` stores all stamp costs and values as `u32` integers, ignores element `3` of `1.3.2` delivery announces and element `7` of `1.3.2` PN announces, and rounds fractional costs up (`22.5 -> 23`, `23.2 -> 24`), causing up to **1.4x–1.74x unnecessary stamp PoW** on mobile devices while emitting pre-`1.3.x` announce layouts.
4. **RNS `1.6.2` link costs (`a0793f6`) & delivery destination stamp value (`442dda3`) are not wired:** `LXMF 1.3.2` sets `DELIVERY_LINK_COST = 3.25` and `PROPAGATION_LINK_COST = 3.25` on its `RNS.Destination`s and allows configuring destination stamp value on `register_delivery_identity`. `LXMF-rust` does neither.
5. **Propagated `RNS.Resource` transfers omit `app_flag = True` (`6e898e6`), and opportunistic max payload still has the 8-byte `7789e0b` bug (`3fc60af`).**

---

## 2. Priority Gap Matrix (Wire, Protocol, Storage, Tooling, FFI)

| ID | Sev | Area | Upstream `LXMF 1.3.2` (Commit & File) | Current `LXMF-rust` (`128e657`) | Interop / Runtime Impact |
|---|---|---|---|---|---|
| **G1** | **P0** | Universal Non-Expanded Workblocks & `RNS.Stamps` Delegation | `98e09bb`, `fbcb642`, `cabeb74` (`LXStamper.py`, `LXMessage.py`): Delegates entirely to `RNS.Stamps`. Default `WORKBLOCK_EXPAND_ROUNDS = 0`, `_PN = 0`, `_PEERING = 0`. Validates **non-expanded first** (`no_expand=True`), then falls back transitionally to legacy rounds (`3000` / `1000` / `25`). | `src/lx_stamper.rs`, `src/lx_message.rs:622,665,686`, `src/lxm_peer.rs:348`: Calls `reticulum_rust::lxstamper` with legacy expanded rounds (`3000`, `1000`, `25`) **only**. Zero non-expanded generation or validation. | **HARD WIRE FAILURE:** Rejects all `LXMF 1.3.2` default stamped messages, PN stamps, and peering keys; outbound legacy stamping against `22.5`/`23.2` costs is ~1000x slower than spec on iOS/Pi 4. |
| **G2** | **P0** | PN Announce Mandatory Metadata (`0xFE`, `0x00`) | `c3ff2d6`, `3dd621c`, `15ca16f` (`LXMF.py`, `LXMRouter.py`, `LXMPeer.py`, `lxmd.py`): Defines `PN_META_IMPL_NAME = 0xFE` (`"lxmd"`) and `PN_META_VERSION = 0x00` (`"1.3.2"`). `pn_announce_data_is_valid` **requires both** keys in `data[6]`. | `src/lxmf.rs`: Missing `PN_META_IMPL_NAME`. `src/lxm_router.rs:790`: `get_propagation_node_announce_metadata()` only emits `PN_META_NAME (0x01)`. `pn_announce_data_is_valid()` does not enforce `0xFE`/`0x00`. | **HARD WIRE FAILURE (PN):** Upstream `LXMF 1.3.2` nodes silently drop all PN announces from `LXMF-rust`'s `lxmd`. |
| **G3** | **P0** | Fractional `f64` Stamp Costs, Quantization & Transitional Announce Format | `6e898e6`, `cabeb74` (`LXMF.py`, `Handlers.py`, `LXMRouter.py`, `LXMessage.py`, `LXMPeer.py`): All costs & values are `f64` via `RNS.Stamps.quantize_cost()`, capped at `STAMP_COST_CAP = 100.0`. Defaults: `PROPAGATION_COST = 22.5`, `PEERING_COST = 23.2`, `MAX_PEERING_COST = 31.5`, `PROPAGATION_COST_MIN = 13.0`, `PROPAGATION_COST_FLEX = 3.0`. Delivery announce: `[name, ceil(cost), [SF_COMPRESSION], cost]`. PN announce: 8 elements with `data[5] = [ceil..]` and `data[7] = [float..]`. Readers prefer `data[3]` (delivery) and `data[7]` (PN). | `src/lxm_router.rs:344-348,733,801`, `src/lxmf.rs:190,218`, `src/handlers.rs`: Uses `u32` integers everywhere; old defaults (`16`, `18`, `26`); `get_announce_app_data()` emits only 2 elements `[name, cost]`; `get_propagation_node_app_data()` emits 7 elements; readers ignore `data[3]` (delivery) and `data[7]` (PN), rounding `data[5]` up/down via `ceil`/`floor`. | **Wire + Battery/CPU Penalty:** Over-stamps fractional targets (`22.5 -> 23`, `23.2 -> 24`); cannot announce fractional costs or `SF_COMPRESSION`; `get_outbound_propagation_cost` reads `data[5]` instead of exact `data[7]`. |
| **G4** | **P0** | RNS `1.6.2` Link Costs (`3.25`) & Delivery Stamp Value | `a0793f6`, `442dda3` (`LXMRouter.py`): `DELIVERY_LINK_COST = 3.25`, `PROPAGATION_LINK_COST = 3.25`; sets `set_link_cost()` on delivery & propagation `RNS.Destination`s; `register_delivery_identity(..., stamp_value=None)` calls `delivery_destination.set_value(stamp_value)`. | `src/lxm_router.rs:3598,849`: Neither `set_link_cost` nor `set_value` is called on delivery or propagation destinations. | Under RNS `1.6.2`, delivery & propagation destinations do not advertise the standard `3.25` LR stamp cost and cannot override destination stamp value at registration. |
| **G5** | **P0** | Propagated `RNS.Resource` `app_flag = True` | `6e898e6` (`LXMessage.py`): `RNS.Resource(self.propagation_packed, self.__delivery_destination, app_flag=True, ...)` | `src/lx_message.rs:1446`: Calls `Resource::new_internal(...)` without setting `app_flag = true`. | Resource advertisement flags differ on propagated uploads vs upstream `1.3.2`. |
| **G6** | **P1** | Opportunistic `ENCRYPTED_PACKET_MDU` 8-Byte Bug | `3fc60af` (`LXMessage.py:67`): `ENCRYPTED_PACKET_MDU = RNS.Packet.ENCRYPTED_MDU` (`383` -> max opportunistic content `287` bytes). | `src/lx_message.rs:217`: `ENCRYPTED_PACKET_MDU = packet::ENCRYPTED_MDU + Self::TIMESTAMP_SIZE` (`+8` byte regression from old `7789e0b`). | Opportunistic messages sized `288–295` bytes exceed single-packet RNS encrypted MDU instead of upgrading to direct link. |
| **G7** | **P1** | `clean_links()` Tearing Down Pending Links & `LINK_MAX_INACTIVITY` | `ff483c7` (`LXMRouter.py:45,1064`): `LINK_MAX_INACTIVITY = 20 * 60` (`1200s`), and only cleans links where `link.status >= RNS.Link.ACTIVE`. | `src/lxm_router.rs:329,2634`: `LINK_MAX_INACTIVITY = 10.0 * 60.0` and tears down links without checking `status() == STATE_ACTIVE`. | Slow-path / LoRa / high-latency pending links can be torn down prematurely before handshake completes; active links close 2x sooner than upstream. |
| **G8** | **P1** | Standard Fields (`0x30`, `0x31`, `0x41`, `0x42`) | `764758d` (`LXMF.py`): Adds `FIELD_REPLY_TO = 0x30`, `FIELD_REPLY_QUOTE = 0x31`, `FIELD_COMMENT = 0x41` (`COMMENT_FOR = 0x00`), `FIELD_CONTINUATION = 0x42` (`CONTINUATION_OF = 0x00`). | `src/lxmf.rs`: Has `FIELD_REACTION (0x40)`, missing `0x30`, `0x31`, `0x41`, `0x42` constants. | Missing standard reply/quote/comment/continuation constants for cross-client interop (Sideband, MeshChat, Ratspeak). |
| **G9** | **P1** | Blackholed Identity Auto-Drop & Display Name Sanitization | `2ac2b10`, `83fbe80`, `2b09146` (`LXMRouter.py`, `LXMF.py`): Automatically drops inbound LXMs from blackholed identities; `display_name_from_app_data` strips `\x00` and trims whitespace. | `src/lxm_router.rs`: No blackholed identity check on inbound LXMs. `src/lxmf.rs:94`: `display_name_from_app_data` does not strip `\x00` / `.trim()` (only RetiChat's `display_name.rs` does). | Blackholed senders are not filtered at the LXMF layer; non-RetiChat callers of `lxmf::display_name_from_app_data` can see embedded NULs. |
| **G10** | **P1** | PN Announce Outbound Trigger, `autopeer_maxdepth` & Medium-Aware Outbound Timeouts | `a8505ea`, `beac6bc`, `acaa9e3`, `5745f85`, `2059784` (`Handlers.py`, `LXMRouter.py`, `LXMessage.py`, `LXMPeer.py`): Triggers outbound delivery when outbound PN announces while messages are `awaiting_path`; enforces `hops_to <= autopeer_maxdepth` (and unpeers if exceeded); adds medium-aware timeouts (`SLOW_INTERFACE_BITRATE = 2000`, `AIRTIME_AWARE_MTU_TIME = 0.5`), outbound queue hold, and `retain_on_propagation_success`. | `src/handlers.rs:90`: `propagation_announce_handler` returns immediately if `!router.propagation_node` (so client nodes NEVER trigger outbound propagated sends when their outbound PN announces!), and omits `hops_to <= autopeer_maxdepth` check. No medium-aware timeouts or outbound hold. | Mobile/client propagated messages stuck `awaiting_path` wait for full retry timer instead of sending immediately on PN announce; PN nodes autopeer beyond `autopeer_maxdepth`. |
| **G11** | **P1** | Inbound Message Resource Tracking / Cancellation & PN Sync Hardening | `d909619`, `ca02fa5`, `241b29c`, `4a93697`, `982c9fc`, `548be10`, `c939e25`, `40dcd7d`, `8ded002`, `d845503`: Tracks incoming message resources with cancel API; sequential PN stamp validation (`SEQUENTIAL_VALIDATION = True`, `STATIC_SEQUENTIAL = False`), `max_inbound_syncs`, transient ID processing locks, minimum accepted stamp cost offer filter, early sync complete, failed PN peer path-resolution backoff, configurable peer throttle, throttled stamp cost persists. | Missing in `src/lxm_router.rs`, `src/lxm_peer.rs`, and `src/bin/lxmd.rs`. | Affects `lxmd` propagation node stability/DoS resilience on low-resource Pi 4 hardware; mobile clients cannot cancel slow incoming large attachment transfers cleanly. |
| **G12** | **P2** | SQLite Storage Backend (`LXMF/Storage.py`) & `lxmd` Stats/Config | `c7a902f`, `ca02fa5`, `15ca16f`: Replaces flat file / msgpack tables with WAL-mode `LXMFStore` SQLite DB (`PRAGMA journal_mode=WAL`, `journal_size_limit=8MB`, incremental vacuum) for message metadata, tickets, stamp costs, and peers; `lxmd` exposes peer version/impl in stats + new config keys (`stamp_cost`, `sequential_pn_stamp_validation`, `static_peers_bypass_sequential`, `max_inbound_syncs`, `peering_cost = 23.2`, `propagation_stamp_cost_target = 22.5`, `remote_peering_cost_max = 31.5`). | `LXMF-rust` already links `rusqlite = { version = "0.31", features = ["bundled"] }` for `name_ledger.rs`, but `LXMRouter` still uses legacy flat-file/msgpack persistence and `src/bin/lxmd.rs` still exposes old `0.9.x` integer config defaults. | Upgrading `LXMRouter` storage to WAL SQLite (reusing the already-linked `rusqlite`) prevents flat-file races (`5be161c`, `575fb7d`) and aligns with Raspberry Pi 4 SD-card durability. |

---

## 3. Wire-Format Deep Dive (Exact Byte-Level Requirements for `1.3.2`)

### 3.1 Universal Stamp Workblock & Transitional Validation (`LXStamper.py`)
In upstream `LXMF 1.3.2`, **all stamp primitives delegate directly to `RNS.Stamps`** (`reticulum_rust::stamps` in our upgraded `rns-1.6.2` fork!):
- **Stamp length:** `STAMP_SIZE = 32` bytes (`Identity::HASHLENGTH / 8`).
- **Generation (all 3 types — delivery, PN propagation, peering key):**
  - `expand_rounds = 0` (`no_expand = true`) -> uses `RNS.Stamps` universal non-expanded workblock (`material = message_id` / `transient_id` / `peering_id`, **zero** HKDF expansion rounds!).
  - Target cost is **`f64`** quantized via `quantize_cost()`, validated via `RNS.Stamps.stamp_value(workblock, stamp) >= target_cost` (fractional leading-zero-bits + sub-bit mantissa score `0.0..100.0`).
- **Validation (transitional dual-mode in `1.3.2`):**
  1. Check **non-expanded universal workblock first** (`no_expand = true`). If valid, accept and return `stamp_value(workblock_ne, stamp) as f64`.
  2. Otherwise, fall back to **legacy expanded HKDF workblock**:
     - Delivery message stamp: `WORKBLOCK_EXPAND_ROUNDS_LEGACY = 3000`
     - PN propagation stamp: `WORKBLOCK_EXPAND_ROUNDS_PN_LEGACY = 1000`
     - Peering key stamp: `WORKBLOCK_EXPAND_ROUNDS_PEERING_LEGACY = 25`
  3. Tickets remain unchanged: `stamp == truncated_hash(ticket || message_id)` -> `stamp_value = COST_TICKET (0x100 = 256.0)`.

### 3.2 Delivery Announce `app_data` (`lxmf.delivery`)
Upstream `LXMF 1.3.2` msgpack list layout (`LXMRouter.py:1066`):
```text
[
  0: display_name (bin UTF-8 or nil),
  1: ceil(stamp_cost) (int or nil),          # Transitional integer for pre-1.3 clients
  2: [SF_COMPRESSION (0x00), ...],           # Supported functionality list (keep SF_RFED_DISTRO = 0xD0 for distro addresses!)
  3: stamp_cost (float f64 quantized or nil) # Exact fractional stamp cost (1.3.x readers prefer index 3!)
]
```
*Note for RetiChat / RFed preservation:* `LXMF-rust` has an intentional privacy rule (`DISPLAY_NAMES.md §2.2`): index `0` carries ONLY `announce_display_name` (default `nil`, never `message_display_name`), and distro addresses append `SF_RFED_DISTRO = 0xD0` into index `2`. Both preserve 100% compatibility with upstream `1.3.2` when emitting the 4-element array!

### 3.3 Propagation Node Announce `app_data` (`lxmf.propagation`)
Upstream `LXMF 1.3.2` msgpack list layout (`LXMRouter.py:341`):
```text
[
  0: false,                                                    # Legacy PN flag
  1: int(unix_timestamp),                                      # Node timebase
  2: bool(propagation_node && !from_static_only),              # Active state
  3: int(propagation_per_transfer_limit),                      # KB per transfer
  4: int(propagation_per_sync_limit),                          # KB per sync
  5: [ceil(prop_cost), ceil(prop_flex), ceil(peering_cost)],   # Transitional ints
  6: {                                                         # Metadata map (0xFE & 0x00 MANDATORY!)
       0xFE (PN_META_IMPL_NAME): "lxmd",                       # (or "lxmf-rust")
       0x00 (PN_META_VERSION):   "1.3.2",
       0x01 (PN_META_NAME):      b"<node_name>" (optional)
     },
  7: [prop_cost_f64, prop_flex_f64, peering_cost_f64]          # Exact fractional costs (preferred by 1.3.x!)
]
```
*(Note: RNS `1.6.2` then transparently appends the 18-byte network destination stamp extension `0xC1 || flags || 14-byte stamp || 2-byte lr_cost` on the wire and strips it before delivering `app_data` to `LXMF` handlers.)*

---

## 4. Compatibility with Our `Reticulum-rust` (`rns-1.6.2`) & `Retichat-ios`

### 4.1 Integration with `WickedBravus/Reticulum-rust` (`rns-1.6.2`)
- **Good news on compile compatibility:** Our `rns-1.6.2` upgrade preserved all legacy `reticulum_rust::lxstamper` exports and handle-based `reticulum_rust::ffi` APIs, while adding `reticulum_rust::stamps` (zero-allocation stack-buffer universal stamper + `WorkerBudgetGuard` concurrency cap) and `Destination::set_link_cost()` / `Destination::set_value()`.
- **External sibling dependency note:** `LXMF-rust/Cargo.toml` also depends on `app_links = { path = "../app-links" }` (from `jrl290`/RetiChat workspace) for persistent app-link management. When we proceed to upgrade `LXMF-rust`, we will either import `app-links` alongside it or confirm its exact repo URL.
- **One minor `Reticulum-rust` hook to verify during upgrade:** Ensure `Resource::new_internal` in `Reticulum-rust` accepts `app_flag: bool` (matching Python `RNS.Resource(..., app_flag=True)` from `6e898e6`), and verify `Transport::is_blackholed(&identity_hash)` is exposed for `G9`.

### 4.2 Impact on `Retichat-ios` (`src/cffi.rs` — 65 `extern "C"` Exports)
- **Zero breaking changes required to existing Swift/C FFI:** All 65 `extern "C"` functions in `LXMF-rust/src/cffi.rs` (including `lxmf_client_start_with_ratchets`, `lxmf_client_set_ratchets_mirror_dir`, `lxmf_client_set_ratchets_frozen`, `lxmf_app_link_*`, `lxmf_display_name_*`, `FIELD_RETICHAT = 0xD1`, `distro.rs`, `channel.rs`, `name_ledger.rs`) can remain **100% ABI-compatible**.
- **Recommended additive C FFI hooks (non-breaking):**
  - `lxmf_client_set_stamp_cost_f64(client: u64, cost: f64) -> i32` (for fractional delivery stamp cost)
  - `lxmf_client_set_delivery_stamp_value(client: u64, value: f64) -> i32` (for `442dda3` destination stamp value)
  - `lxmf_client_cancel_inbound_resource(client: u64, transient_hash: *const u8, len: u32) -> i32` (for `d909619`)
- **Huge iOS Win from `1.3.2` Upgrade:** Switching `LXMF-rust` from `3000`-round expanded workblocks to `1.3.2` non-expanded universal workblocks backed by `Reticulum-rust`'s zero-alloc stack stamper + `WorkerBudgetGuard` eliminates massive CPU spikes, battery drain, and Jetsam memory pressure on iPhone & iOS NSE!

---

## 5. Recommended Upgrade Sequence (When Ready to Implement)

1. **Phase A (P0 Wire Compatibility — ~1 PR):**
   - Switch `src/lx_stamper.rs` to delegate to `reticulum_rust::stamps` (non-expanded generation by default + transitional dual validation: universal first, then legacy `3000`/`1000`/`25` rounds).
   - Migrate all stamp costs, flexibilities, peering costs, and `stamp_value` fields from `u32` -> `f64` (quantized via `reticulum_rust::stamps::quantize_cost`, capped at `100.0`), updating defaults (`PROPAGATION_COST = 22.5`, `PEERING_COST = 23.2`, `MAX_PEERING_COST = 31.5`).
   - Update `get_announce_app_data()` to emit the 4-element `1.3.2` format (preserving `DISPLAY_NAMES.md §2.2` and `SF_RFED_DISTRO`), and `get_propagation_node_app_data()` + `get_propagation_node_announce_metadata()` to emit `PN_META_IMPL_NAME (0xFE)`, `PN_META_VERSION (0x00)`, and element `7` fractional costs; enforce `0xFE`/`0x00` in `pn_announce_data_is_valid()`.
   - Wire `DELIVERY_LINK_COST = 3.25`, `PROPAGATION_LINK_COST = 3.25`, `register_delivery_identity(..., stamp_value)`, and `Resource` `app_flag = true`.
   - Fix `ENCRYPTED_PACKET_MDU` (`3fc60af`) and `clean_links()` (`ff483c7`, `LINK_MAX_INACTIVITY = 20*60`, active-only check).
2. **Phase B (P1 Interop & Reliability):**
   - Add `FIELD_REPLY_TO`, `FIELD_REPLY_QUOTE`, `FIELD_COMMENT`, `FIELD_CONTINUATION`, blackholed identity drop, PN announce outbound trigger (`a8505ea`), `autopeer_maxdepth` enforcement, medium-aware timeouts, and inbound resource cancellation.
3. **Phase C (P2 Storage, `lxmd`, & Live Python `LXMF 1.3.2` Interop Tests):**
   - Migrate `LXMRouter` persistence to WAL SQLite (`Storage.py` parity), update `src/bin/lxmd.rs` config/stats (`15ca16f`, `ca02fa5`), and run live wire interop tests against stock Python `rns==1.6.2` + `lxmf==1.3.2` (`lxmd` + `LXMRouter` direct, opportunistic, propagated, and peering sync).

---

## 6. Implementation & Verification Summary (`lxmf-1.3.2` Branch)

All P0 and P1 wire, cryptographic, announce, routing, and security parity items audited above have been implemented on branch `lxmf-1.3.2` (on top of `WickedBravus/Reticulum-rust` `rns-1.6.2` commit `d8129e6`) with **zero compiler/clippy warnings** and **100% C FFI ABI preservation** across all 65 existing `extern "C"` exports in `src/cffi.rs`.

### Completed Parity Upgrades
- **Universal Non-Expanded Stamper (`src/lx_stamper.rs`, `src/lx_message.rs`):**
  - Delegated all stamp generation, workblock construction, and scoring to `reticulum_rust::stamps` (`WORKBLOCK_EXPAND_ROUNDS = 0`, `_PN = 0`, `_PEERING = 0`, quantized `f64` scores `0.0..100.0`, bounded worker pool respecting `RNS::stamps::get_max_workers()`).
  - Zero-allocation universal non-expanded validation checked first with seamless fallback to legacy expanded workblocks (`3000` / `1000` / `25` rounds) in `LXMessage::validate_stamp`, `validate_pn_stamp`, and `validate_peering_key`.
- **Fractional Stamp Costs & 1.3.2 Defaults (`src/lxm_router.rs`, `src/lxm_peer.rs`, `src/handlers.rs`, `src/client.rs`, `src/ffi.rs`, `src/cffi.rs`, `src/bin/*`):**
  - Migrated all delivery, propagation, flexibility, and peering stamp costs/values to `f64` with `1.3.2` defaults (`VERSION = "1.3.2"`, `PROPAGATION_COST = 22.5`, `PROPAGATION_COST_MIN = 13.0`, `PROPAGATION_COST_FLEX = 3.0`, `PEERING_COST = 23.2`, `MAX_PEERING_COST = 31.5`, `DELIVERY_LINK_COST = 3.25`, `PROPAGATION_LINK_COST = 3.25`, `LINK_MAX_INACTIVITY = 1200.0`, `COST_TICKET = 256.0`, `SEQUENTIAL_VALIDATION = true`, `MAX_INBOUND_SYNCS = 3`).
  - Wired `set_link_cost(3.25)` on both delivery and propagation destinations and added `register_delivery_identity_with_stamp_value(..., stamp_value)` (`442dda3`).
  - Added non-breaking C FFI hooks `lxmf_client_set_stamp_cost_f64` and `lxmf_client_set_delivery_stamp_value`.
- **Announce Wire Format & Metadata (`src/lxmf.rs`, `src/lxm_router.rs`, `src/handlers.rs`):**
  - Delivery announces emit 4-element `[name, ceil(cost)|nil, [SF_COMPRESSION], cost_f64|nil]` (preserving `DISPLAY_NAMES.md §2.2` privacy and `SF_RFED_DISTRO = 0xD0`), and `display_name_from_app_data` strips `\0` + trims whitespace.
  - Propagation node announces emit 8-element format with mandatory metadata `PN_META_IMPL_NAME (0xFE) = "lxmd"` and `PN_META_VERSION (0x00) = "1.3.2"`, integer-rounded element `5`, and exact fractional element `7`; `pn_announce_data_is_valid` enforces `0xFE` and `0x00`.
  - `compile_stats()` includes `"impl"` and `"version"` on peer entries (`15ca16f`).
- **New 1.3.2 Fields, Security, & Bug Fixes (`src/lxmf.rs`, `src/lx_message.rs`, `src/lxm_router.rs`, `src/lxm_peer.rs`, `src/handlers.rs`):**
  - Added `FIELD_REPLY_TO (0x30)`, `FIELD_REPLY_QUOTE (0x31)`, `FIELD_COMMENT (0x41)` / `COMMENT_FOR (0x00)`, `FIELD_CONTINUATION (0x42)` / `CONTINUATION_OF (0x00)`, `PN_META_IMPL_NAME (0xFE)`.
  - Fixed `LXMessage::ENCRYPTED_PACKET_MDU = packet::ENCRYPTED_MDU` (removed `+ TIMESTAMP_SIZE` overflow bug, `3fc60af`).
  - Wired `Resource::new_internal_with_app_flag(..., self.method == Self::PROPAGATED, ...)` and `from_static_only && !advertisement.app_flag_set()` (`6e898e6`).
  - Added blackholed sender identity drop via `Transport::is_blackholed()` in `lxmf_delivery()`.
  - Fixed `clean_links()` to only close `STATE_ACTIVE` links (`ff483c7`), early sync completion when `unhandled_ids.is_empty()` (`982c9fc`), PN announce wake-up for pure clients (`a8505ea`), and `autopeer_maxdepth` hop-limit enforcement.
  - Patched upstream duplicate `DIRECT && SENT` branch in `process_outbound()`, guarded `LXMRouter::announce()` against overwriting Transport's live ratchets when RNS 1.6.2 timebase-defers a same-second announce, and removed unused `uuid` dependency from `Cargo.toml`.

### Verification Results
- `cargo clippy --no-default-features --all-targets -- -D warnings`: **0 warnings, 0 errors**.
- `cargo build --release --no-default-features --bins`: **0 warnings, 0 errors** (`lxmd`, `lxmf_send`, `lxmf_recv`, `decrypt_test`, `rmp_format_test`).
- `cargo test --release --no-default-features`: **227 / 227 passed** (`192` lib unit tests + `30` existing cross-client vector tests + `5` new `tests/lxmf_132_parity.rs` tests):
  - Deterministic Python `lxmf==1.3.2` oracle verified exact `f64` parity on bidirectional universal non-expanded & legacy expanded stamps, 4-element delivery & 8-element PN announces, and `LXMessage` pack/unpack with `1.3.2` fields.
  - Live TCP wire interop against stock Python `RNS 1.6.2` + `LXMF 1.3.2` verified all 5 exchanges end-to-end: Rust -> Python opportunistic (`method=1`), Rust -> Python direct over `3.25` LR-stamped link (`method=2`), Python -> Rust direct reply, Rust -> Python PN local propagated delivery (`method=3`, `app_flag=true`, non-expanded PN stamp), and Rust -> Python PN offline third-party messagestore storage (`prop_count >= 1`).
