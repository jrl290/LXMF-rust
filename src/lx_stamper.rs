//! LXMF 1.3.2 stamp generation and transitional dual-mode validation.
//!
//! All stamp primitives delegate directly to `reticulum_rust::stamps` (RNS 1.6.2
//! universal workblock format, fractional `f64` scoring, stack-only hashing, and
//! global `WorkerBudgetGuard` concurrency cap).
//!
//! Generation defaults to non-expanded universal workblocks (`expand_rounds = 0`),
//! while validation checks the non-expanded universal workblock first (zero-alloc)
//! and falls back to legacy HKDF-expanded workblocks (`3000` / `1000` / `25` rounds)
//! for transitional compatibility with pre-1.3 peers.

use std::thread;

use reticulum_rust::host_os;
use reticulum_rust::identity;
pub use reticulum_rust::stamps::{
    cancel_work, quantize_cost, stamp_valid, stamp_value, stamp_workblock,
};

use crate::lx_message::LXMessage;

/// LXMF stamp size in bytes (32 bytes = `Identity::HASHLENGTH / 8`).
pub const STAMP_SIZE: usize = 32;

/// LXMF 1.3.2 default workblock expansion rounds (0 = universal non-expanded).
pub const WORKBLOCK_EXPAND_ROUNDS: usize = 0;
pub const WORKBLOCK_EXPAND_ROUNDS_PN: usize = 0;
pub const WORKBLOCK_EXPAND_ROUNDS_PEERING: usize = 0;

/// Legacy pre-1.3 workblock expansion rounds retained for transitional validation.
pub const WORKBLOCK_EXPAND_ROUNDS_LEGACY: usize = 3000;
pub const WORKBLOCK_EXPAND_ROUNDS_PN_LEGACY: usize = 1000;
pub const WORKBLOCK_EXPAND_ROUNDS_PEERING_LEGACY: usize = 25;

pub const PN_VALIDATION_POOL_MIN_SIZE: usize = 256;

/// Generate a 32-byte LXMF stamp meeting `stamp_cost` (fractional `f64`).
///
/// Uses `expand_rounds = 0` (universal non-expanded workblock) by default,
/// backed by `reticulum_rust::stamps::generate_stamp_with_options`.
pub fn generate_stamp(
    message_id: &[u8],
    stamp_cost: impl Into<f64>,
    expand_rounds: usize,
) -> (Option<Vec<u8>>, f64) {
    let stamp_cost: f64 = stamp_cost.into();
    match reticulum_rust::stamps::generate_stamp_with_options(
        message_id,
        stamp_cost,
        expand_rounds,
        STAMP_SIZE,
        None,
        None,
        Some(message_id),
    ) {
        Some((stamp, value, _rounds)) => (Some(stamp), value),
        None => (None, 0.0),
    }
}

/// Validate a peering key against `peering_id` and `target_cost`.
///
/// Checks the universal non-expanded workblock first (zero-alloc), then falls
/// back to the legacy 25-round expanded workblock.
pub fn validate_peering_key(peering_id: &[u8], peering_key: &[u8], target_cost: f64) -> bool {
    if stamp_valid(peering_key, target_cost, peering_id) {
        return true;
    }
    let legacy_wb = stamp_workblock(peering_id, WORKBLOCK_EXPAND_ROUNDS_PEERING_LEGACY);
    stamp_valid(peering_key, target_cost, &legacy_wb)
}

/// Validate a single propagation node transient blob (`lxm_data || stamp`).
///
/// Checks the universal non-expanded workblock first (zero-alloc), then falls
/// back to the legacy 1000-round expanded workblock.
/// Returns `Some((transient_id, lxm_data, stamp_value_f64, stamp))`.
pub fn validate_pn_stamp(
    transient_data: &[u8],
    target_cost: impl Into<f64>,
) -> Option<(Vec<u8>, Vec<u8>, f64, Vec<u8>)> {
    let target_cost: f64 = target_cost.into();
    if transient_data.len() <= LXMessage::LXMF_OVERHEAD + STAMP_SIZE {
        return None;
    }
    let (lxm_data, stamp) = transient_data.split_at(transient_data.len() - STAMP_SIZE);
    let transient_id = identity::full_hash(lxm_data);

    // Transitory mechanism: check universal non-expanded workblock first (zero-alloc)
    if stamp_valid(stamp, target_cost, &transient_id) {
        let value = stamp_value(&transient_id, stamp);
        return Some((transient_id, lxm_data.to_vec(), value, stamp.to_vec()));
    }

    // Legacy 1000-round expanded workblock fallback
    let workblock = stamp_workblock(&transient_id, WORKBLOCK_EXPAND_ROUNDS_PN_LEGACY);
    if !stamp_valid(stamp, target_cost, &workblock) {
        return None;
    }
    let value = stamp_value(&workblock, stamp);
    Some((transient_id, lxm_data.to_vec(), value, stamp.to_vec()))
}

pub fn validate_pn_stamps_job_simple(
    transient_list: &[Vec<u8>],
    target_cost: f64,
) -> Vec<(Vec<u8>, Vec<u8>, f64, Vec<u8>)> {
    let mut validated = Vec::new();
    for transient in transient_list {
        if let Some(entry) = validate_pn_stamp(transient, target_cost) {
            validated.push(entry);
        }
    }
    validated
}

pub fn validate_pn_stamps_job_multip(
    transient_list: &[Vec<u8>],
    target_cost: f64,
) -> Vec<(Vec<u8>, Vec<u8>, f64, Vec<u8>)> {
    let hw = thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
    let cap = reticulum_rust::stamps::get_max_workers().unwrap_or(hw);
    let workers = hw.min(cap).max(1);
    let chunk_size = (transient_list.len() / workers).max(1);
    let mut handles = Vec::new();
    for chunk in transient_list.chunks(chunk_size) {
        let chunk_vec = chunk.to_vec();
        handles.push(thread::spawn(move || {
            validate_pn_stamps_job_simple(&chunk_vec, target_cost)
        }));
    }
    let mut validated = Vec::new();
    for handle in handles {
        if let Ok(entries) = handle.join() {
            validated.extend(entries);
        }
    }
    validated
}

pub fn validate_pn_stamps(
    transient_list: &[Vec<u8>],
    target_cost: f64,
) -> Vec<(Vec<u8>, Vec<u8>, f64, Vec<u8>)> {
    let non_mp_platform = host_os() == "android";
    if transient_list.len() <= PN_VALIDATION_POOL_MIN_SIZE || non_mp_platform {
        validate_pn_stamps_job_simple(transient_list, target_cost)
    } else {
        validate_pn_stamps_job_multip(transient_list, target_cost)
    }
}
