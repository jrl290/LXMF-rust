use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use reticulum_rust::transport::{AnnounceCallback, AnnounceHandler, Transport};
use rmpv::Value;

use crate::display_name::announce_name_from_app_data;
use crate::lx_message::LXMessage;
use crate::lxmf::{
	float_from_value, pn_announce_data_is_valid, stamp_cost_from_app_data, APP_NAME,
};
use crate::lxm_router::LXMRouter;

fn now() -> f64 {
	SystemTime::now()
		.duration_since(UNIX_EPOCH)
		.map(|d| d.as_secs_f64())
		.unwrap_or(0.0)
}

pub fn delivery_announce_handler(router: Arc<Mutex<LXMRouter>>) -> AnnounceHandler {
	let callback: AnnounceCallback = Arc::new(move |destination_hash, _identity, app_data, _announce_hash, _is_path_response| {
		if let Ok(mut router) = router.lock() {
			// DISPLAY_NAMES.md §5.1: the contact's announceName — cleaned, with
			// "Anonymous Peer" as none. None also when the announce has no name.
			let display_name = announce_name_from_app_data(Some(app_data));
			// Always notify external listener (e.g. iOS) about every LXMF
			// delivery announce so peerLastSeen is populated for deliveryMethod()
			// regardless of whether the destination is in our watched set.
			if let Some(ref cb) = router.announce_callback {
				cb(destination_hash, display_name.clone());
			}
			// Fast path: skip heavy processing for destinations we don't care about.
			// Only update stamp cost and trigger outbound if watched OR has pending.
			let is_watched = router.watched_destinations.contains(destination_hash);
			let has_pending = if !is_watched {
				router.pending_outbound.iter().any(|msg| {
					msg.lock().ok().map(|lxm| lxm.destination_hash == destination_hash).unwrap_or(false)
				})
			} else {
				false
			};
			if !is_watched && !has_pending {
				return;
			}
			let stamp_cost = stamp_cost_from_app_data(Some(app_data))
				.filter(|value| value.is_finite() && *value >= 0.0);
			router.update_stamp_cost(destination_hash, stamp_cost);
			let mut should_trigger = false;
			for message in router.pending_outbound.iter() {
				if let Ok(mut lxm) = message.lock() {
					if lxm.destination_hash == destination_hash
						&& (lxm.method == LXMessage::DIRECT || lxm.method == LXMessage::OPPORTUNISTIC)
					{
						lxm.next_delivery_attempt = Some(now());
						should_trigger = true;
					}
				}
			}
			if should_trigger {
				router.process_outbound();
			}
		}
	});

	AnnounceHandler {
		aspect_filter: Some(format!("{}.delivery", APP_NAME)),
		receive_path_responses: true,
		callback,
	}
}

pub fn propagation_announce_handler(router: Arc<Mutex<LXMRouter>>) -> AnnounceHandler {
	let callback: AnnounceCallback = Arc::new(move |destination_hash, _identity, app_data, _announce_hash, is_path_response| {
		if let Ok(mut router) = router.lock() {
			if !pn_announce_data_is_valid(app_data) {
				return;
			}

			// LXMF 1.3.2 (a8505ea): when our configured outbound propagation node
			// announces, wake any pending propagated messages waiting for its path
			// even if this router is a pure client (`!router.propagation_node`).
			if router.outbound_propagation_node.as_deref() == Some(destination_hash) {
				let mut should_trigger = false;
				for message in router.pending_outbound.iter() {
					if let Ok(mut lxm) = message.lock() {
						if lxm.method == LXMessage::PROPAGATED {
							lxm.next_delivery_attempt = Some(now());
							should_trigger = true;
						}
					}
				}
				if should_trigger {
					router.process_outbound();
				}
			}

			if !router.propagation_node {
				return;
			}

			let config = match rmpv::decode::read_value(&mut std::io::Cursor::new(app_data)) {
				Ok(Value::Array(items)) => items,
				_ => return,
			};
			if config.len() < 7 {
				return;
			}

			let node_timebase = config[1].as_i64().unwrap_or(0);
			let propagation_enabled = config[2].as_bool().unwrap_or(false);
			let transfer_limit = config[3].as_i64().unwrap_or(0);
			let sync_limit = config[4].as_i64().unwrap_or(0);

			// LXMF 1.3.2: prefer element 7 (exact fractional costs) when present,
			// falling back to element 5 (transitional integer/float costs).
			let costs_arr = match config.get(7) {
				Some(Value::Array(frac)) if frac.len() >= 3 => Some(frac),
				_ => match &config[5] {
					Value::Array(costs) if costs.len() >= 3 => Some(costs),
					_ => None,
				},
			};
			let (stamp_cost, stamp_flex, peering_cost) = match costs_arr {
				Some(costs) => (
					float_from_value(&costs[0]).unwrap_or(0.0).max(0.0),
					float_from_value(&costs[1]).unwrap_or(0.0).max(0.0),
					float_from_value(&costs[2]).unwrap_or(0.0).max(0.0),
				),
				None => (0.0, 0.0, 0.0),
			};

			let metadata_value = config[6].clone();
			let mut metadata = Vec::new();
			let _ = rmpv::encode::write_value(&mut metadata, &metadata_value);

			if router.static_peers.contains(&destination_hash.to_vec()) {
				if !is_path_response
					|| router
						.peers
						.get(destination_hash)
						.and_then(|peer| peer.lock().ok().map(|p| p.last_heard == 0.0))
						.unwrap_or(true)
				{
					router.peer(
						destination_hash.to_vec(),
						node_timebase as f64,
						transfer_limit as f64,
						if sync_limit > 0 { Some(sync_limit as f64) } else { None },
						stamp_cost,
						stamp_flex,
						peering_cost,
						metadata,
					);
				}
			} else if router.autopeer && !is_path_response {
				if propagation_enabled {
					let hops = Transport::hops_to(destination_hash);
					if hops <= router.autopeer_maxdepth {
						router.peer(
							destination_hash.to_vec(),
							node_timebase as f64,
							transfer_limit as f64,
							if sync_limit > 0 { Some(sync_limit as f64) } else { None },
							stamp_cost,
							stamp_flex,
							peering_cost,
							metadata,
						);
					} else if router.peers.contains_key(destination_hash) {
						router.unpeer(destination_hash.to_vec(), Some(node_timebase as f64));
					}
				} else {
					router.unpeer(destination_hash.to_vec(), Some(node_timebase as f64));
				}
			}
		}
	});

	AnnounceHandler {
		aspect_filter: Some(format!("{}.propagation", APP_NAME)),
		receive_path_responses: true,
		callback,
	}
}

/// Create an announce handler that re-establishes an app-link for a specific
/// destination aspect whenever an announce (or path-response) arrives.
pub fn app_link_reconnect_handler(
	router: Arc<Mutex<LXMRouter>>,
	aspect_filter: String,
) -> AnnounceHandler {
	let callback: AnnounceCallback = Arc::new(move |destination_hash, _identity, _app_data, _announce_hash, _is_path_response| {
		let should_reconnect = {
			use app_links::AppLinks;
			AppLinks::contains(destination_hash)
				&& AppLinks::status(destination_hash) == LXMRouter::APP_LINK_DISCONNECTED
		};
		if !should_reconnect {
			return;
		}
		let router_for_thread = router.clone();
		let dest = destination_hash.to_vec();
		std::thread::spawn(move || {
			if let Ok(mut router) = router_for_thread.lock() {
				router.app_link_announce_received(&dest);
			}
		});
	});

	AnnounceHandler {
		aspect_filter: Some(aspect_filter),
		receive_path_responses: true,
		callback,
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::lxmf::announce_cost_tests::propagation_announce;
	use reticulum_rust::identity::Identity;

	struct TempDir(std::path::PathBuf);
	impl Drop for TempDir {
		fn drop(&mut self) {
			let _ = std::fs::remove_dir_all(&self.0);
		}
	}

	#[test]
	fn a_node_is_peered_at_exact_132_fractional_costs() {
		let tmp = TempDir(std::env::temp_dir().join(format!("lxmf-handlers-costs-{}", std::process::id())));
		let router = LXMRouter::new(
			Some(Identity::new(true)),
			tmp.0.to_string_lossy().into_owned(),
			Some(true),
			Some(255), // allow unknown hop count in unit test without transport path
			None,
			None,
			None,
			false,
			false,
			Vec::new(),
			None,
			false,
			0,
			0.0,
			0.0,
			0.0,
			LXMRouter::MAX_PEERING_COST,
			None,
		)
		.expect("router");
		router.lock().unwrap().propagation_node = true;

		let handler = propagation_announce_handler(router.clone());
		let node = vec![0x5A; 16];
		let app_data = propagation_announce(vec![Value::from(23), Value::from(9), Value::from(24)]);
		(handler.callback)(&node, &Identity::new(true), &app_data, None, false);

		let r = router.lock().unwrap();
		let peer = r.peers.get(&node).expect("peered").lock().unwrap();
		assert_eq!(peer.propagation_stamp_cost, Some(22.5));
		assert_eq!(peer.propagation_stamp_cost_flexibility, Some(8.3));
		assert_eq!(peer.peering_cost, Some(23.2));
		assert_eq!(peer.peer_impl_name().as_deref(), Some("lxmd"));
		assert_eq!(peer.peer_version().as_deref(), Some("1.3.2"));
	}
}
