//! SQLite StateStore (`state.db`, upstream LXMF 1.3.2 schema) and PeerStore
//! (`peers.db`, incremental WAL SQLite) parity & bidirectional Python LXMF 1.3.2
//! cross-compatibility tests.

use lxmf_rust::lxm_router::AvailableTickets;
use lxmf_rust::peer_store::PeerStore;
use lxmf_rust::state_store::StateStore;
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn unique_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "lxmf_sqlite_{}_{}_{}",
        label,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn state_store_legacy_migration_and_culling() {
    let dir = unique_temp_dir("state_unit");

    // Seed legacy MsgPack files in upstream LXMF format
    let mut legacy_delivered: HashMap<serde_bytes::ByteBuf, f64> = HashMap::new();
    legacy_delivered.insert(serde_bytes::ByteBuf::from(vec![0x11; 32]), 1000.0);
    legacy_delivered.insert(serde_bytes::ByteBuf::from(vec![0x12; 32]), 2000.0);
    fs::write(
        dir.join("local_deliveries"),
        rmp_serde::to_vec(&legacy_delivered).unwrap(),
    )
    .unwrap();

    let mut legacy_processed: HashMap<serde_bytes::ByteBuf, f64> = HashMap::new();
    legacy_processed.insert(serde_bytes::ByteBuf::from(vec![0x21; 32]), 1500.0);
    fs::write(
        dir.join("locally_processed"),
        rmp_serde::to_vec(&legacy_processed).unwrap(),
    )
    .unwrap();

    let mut legacy_costs: HashMap<serde_bytes::ByteBuf, (f64, u32)> = HashMap::new();
    legacy_costs.insert(serde_bytes::ByteBuf::from(vec![0x31; 16]), (1234.5, 16));
    fs::write(
        dir.join("outbound_stamp_costs"),
        rmp_serde::to_vec(&legacy_costs).unwrap(),
    )
    .unwrap();

    let mut store = StateStore::open(dir.join("state.db")).expect("open StateStore");
    let migrated = store.import_legacy_files(&dir);
    assert!(migrated >= 4, "expected >=4 migrated rows, got {migrated}");

    // Legacy files renamed to .imported so they are not re-imported on next boot
    assert!(!dir.join("local_deliveries").exists());
    assert!(dir.join("local_deliveries.imported").exists());
    assert!(dir.join("locally_processed.imported").exists());
    assert!(dir.join("outbound_stamp_costs.imported").exists());

    // Verify migrated contents
    let delivered = store.load_delivered_transient_ids();
    assert_eq!(delivered.len(), 2);
    assert_eq!(delivered.get(&vec![0x11; 32]), Some(&1000.0));
    let processed = store.load_processed_transient_ids();
    assert_eq!(processed.get(&vec![0x21; 32]), Some(&1500.0));
    assert_eq!(store.get_outbound_stamp_cost(&[0x31; 16]), Some(16.0));

    // Verify ticket persistence & culling
    let dest = vec![0xAA; 16];
    let ticket_old = vec![0x01; 16];
    let ticket_new = vec![0x02; 16];
    assert!(store.remember_outbound_ticket(&dest, 500.0, &ticket_old));
    assert!(store.store_inbound_ticket(&dest, &ticket_old, 500.0));
    assert!(store.store_inbound_ticket(&dest, &ticket_new, 5000.0));
    assert!(store.mark_last_ticket_delivery(&dest, 4000.0));

    let loaded_tickets: AvailableTickets = store.load_available_tickets();
    assert_eq!(loaded_tickets.outbound.len(), 1);
    assert_eq!(loaded_tickets.inbound.get(&dest).unwrap().len(), 2);
    assert_eq!(loaded_tickets.last_deliveries.get(&dest), Some(&4000.0));

    // Cull expired entries
    assert_eq!(store.cull_delivered(1500.0), 1);
    assert_eq!(store.cull_tickets_outbound(1000.0), 1);
    assert_eq!(store.cull_tickets_inbound(1000.0), 1);
    store.incremental_vacuum();

    assert_eq!(store.load_delivered_transient_ids().len(), 1);
    let after_tickets = store.load_available_tickets();
    assert!(after_tickets.outbound.is_empty());
    assert_eq!(after_tickets.inbound.get(&dest).unwrap().len(), 1);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn state_store_bidirectional_python_lxmf_132_interop() {
    let python = if PathBuf::from("/tmp/work-162/venv/bin/python").is_file() {
        "/tmp/work-162/venv/bin/python".to_string()
    } else {
        "python3".to_string()
    };

    let probe = Command::new(&python)
        .args([
            "-c",
            "import LXMF.Storage; assert hasattr(LXMF.Storage, 'LXMFStore')",
        ])
        .output();
    let Ok(out) = probe else {
        eprintln!("skipping Python LXMFStore interop: python not found");
        return;
    };
    if !out.status.success() {
        eprintln!("skipping Python LXMFStore interop: LXMF 1.3.2 not installed in {python}");
        return;
    }

    let dir = unique_temp_dir("py_state_interop");
    let db_path = dir.join("state.db");

    // Step 1: Rust writes across all 6 tables of state.db (future expiry > 2026)
    {
        let store = StateStore::open(db_path.clone()).expect("open");
        assert!(store.update_stamp_cost(&[0x10; 16], 1700000000.0, Some(18.0)));
        assert!(store.mark_locally_delivered(&[0x20; 32], 1700000001.0));
        assert!(store.mark_locally_processed(&[0x30; 32], 1700000002.0));
        assert!(store.remember_outbound_ticket(&[0x40; 16], 2500000000.0, &[0x50; 16]));
        assert!(store.store_inbound_ticket(&[0x40; 16], &[0x60; 16], 2500000005.0));
        assert!(store.mark_last_ticket_delivery(&[0x40; 16], 1700000010.0));
    }

    // Step 2: Python LXMF 1.3.2 LXMFStore opens the EXACT same state.db,
    // verifies all 6 Rust-written tables, and writes Python rows to all 6 tables.
    let py_script = r#"
import sys
from LXMF.Storage import LXMFStore

db_path = sys.argv[1]
store = LXMFStore(db_path)

# Verify Rust rows across all 6 tables
assert store.get_outbound_stamp_cost(bytes([0x10]*16)) == 18
assert store.has_delivered(bytes([0x20]*32)) is True
assert store.conditionally_claim_processed(bytes([0x30]*32), 1700000099.0) is False
assert store.get_outbound_ticket(bytes([0x40]*16)) == bytes([0x50]*16)
assert store.get_inbound_tickets(bytes([0x40]*16)) == [bytes([0x60]*16)]
assert store.get_last_ticket_delivery(bytes([0x40]*16)) == 1700000010.0

# Write Python rows across all 6 tables
assert store.update_stamp_cost(bytes([0xA1]*16), 21)
assert store.mark_locally_delivered(bytes([0xA2]*32), 1700000101.0)
assert store.unconditionally_mark_processed(bytes([0xA3]*32), 1700000102.0)
assert store.remember_ticket(bytes([0xA4]*16), [2600000000.0, bytes([0xA5]*16)])
assert store.store_inbound_ticket(bytes([0xA4]*16), bytes([0xA6]*16), 2600000009.0)
assert store.mark_last_ticket_delivery(bytes([0xA4]*16), 1700000110.0)
store.close()
print("PY_LXMF_STORE_OK")
"#;

    let py_run = Command::new(&python)
        .args(["-c", py_script, db_path.to_str().unwrap()])
        .output()
        .expect("run python");
    assert!(
        py_run.status.success(),
        "Python LXMFStore interop failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&py_run.stdout),
        String::from_utf8_lossy(&py_run.stderr)
    );
    assert!(String::from_utf8_lossy(&py_run.stdout).contains("PY_LXMF_STORE_OK"));

    // Step 3: Rust reopens state.db and verifies all Python-written rows
    let store = StateStore::open(db_path).expect("reopen after python");
    assert_eq!(store.get_outbound_stamp_cost(&[0xA1; 16]), Some(21.0));
    assert_eq!(
        store.load_delivered_transient_ids().get(&vec![0xA2; 32]),
        Some(&1700000101.0)
    );
    assert_eq!(
        store.load_processed_transient_ids().get(&vec![0xA3; 32]),
        Some(&1700000102.0)
    );
    let tickets = store.load_available_tickets();
    let py_out = tickets
        .outbound
        .get(&vec![0xA4; 16])
        .expect("py outbound ticket");
    assert_eq!(py_out.expires, 2600000000.0);
    assert_eq!(py_out.ticket, vec![0xA5; 16]);
    let py_in = tickets
        .inbound
        .get(&vec![0xA4; 16])
        .and_then(|m| m.get(&vec![0xA6; 16]))
        .expect("py inbound ticket");
    assert_eq!(py_in.expires, 2600000009.0);
    assert_eq!(
        tickets.last_deliveries.get(&vec![0xA4; 16]),
        Some(&1700000110.0)
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn peer_store_incremental_snapshot_and_indexed_prune() {
    let dir = unique_temp_dir("peer_unit");
    let db_path = dir.join("peers.db");

    let peer_a = vec![0x0A; 16];
    let peer_b = vec![0x0B; 16];
    let tid_shared = vec![0xFE; 32];
    let tid_only_a = vec![0xFD; 32];

    {
        let mut ps = PeerStore::open(db_path.clone()).expect("open PeerStore");
        ps.save_peer_snapshot(
            &peer_a,
            b"peer-a-metadata-rmp",
            1700000000.0,
            &[tid_shared.clone(), tid_only_a.clone()],
            &[],
        ).expect("save_peer_snapshot");
        ps.save_peer_snapshot(
            &peer_b,
            b"peer-b-metadata-rmp",
            1700000005.0,
            &[],
            std::slice::from_ref(&tid_shared),
        ).expect("save_peer_snapshot");

        // Indexed O(log N) prune removes tid_shared from BOTH peers at once
        let pruned = ps.prune_transient_id(&tid_shared);
        assert_eq!(pruned, 2);
        ps.incremental_vacuum();
    }

    let mut reopened = PeerStore::open(db_path).expect("reopen PeerStore");
    let all = reopened.load_all();
    assert_eq!(all.len(), 2);
    let rec_a = all.iter().find(|p| p.destination_hash == peer_a).unwrap();
    let rec_b = all.iter().find(|p| p.destination_hash == peer_b).unwrap();
    assert_eq!(rec_a.record, b"peer-a-metadata-rmp");
    assert_eq!(rec_a.handled_ids, vec![tid_only_a]);
    assert!(rec_a.unhandled_ids.is_empty());
    assert!(rec_b.handled_ids.is_empty());
    assert!(rec_b.unhandled_ids.is_empty());

    // Removing peer_a deletes its metadata and cascades/cleans its message rows
    assert!(reopened.remove_peer(&peer_a));
    assert_eq!(reopened.load_all().len(), 1);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn peer_store_skips_unchanged_snapshot_writes() {
    let dir = unique_temp_dir("peer_dirty");
    let mut ps = PeerStore::open(dir.join("peers.db")).expect("open");
    let peer = [0x55; 16];
    let tid = vec![0x77; 32];

    assert!(ps
        .save_peer_snapshot_if_changed(&peer, b"rec-v1", 100.0, std::slice::from_ref(&tid), &[])
        .expect("first write"));
    assert!(
        !ps.save_peer_snapshot_if_changed(&peer, b"rec-v1", 200.0, std::slice::from_ref(&tid), &[])
            .expect("unchanged skipped"),
        "unchanged peer snapshot must be skipped to preserve flash/SD longevity"
    );
    assert!(
        ps.save_peer_snapshot_if_changed(&peer, b"rec-v2", 300.0, std::slice::from_ref(&tid), &[])
            .expect("changed record writes"),
        "modified peer record must write"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn split_resource_advertised_size_dos_cap() {
    use lxmf_rust::lxm_router::LXMRouter;
    use reticulum_rust::resource::{Resource, ResourceAdvertisement};

    let make_adv = |d: u64, t: u64, i: u64, l: u64| ResourceAdvertisement {
        t,
        d,
        n: 1,
        h: vec![0; 16],
        r: vec![0; 4],
        o: vec![0; 16],
        i,
        l,
        q: None,
        f: 0,
        m: Vec::new(),
        e: false,
        c: false,
        s: l > 1,
        u: false,
        p: false,
        x: false,
        a: false,
        link: None,
    };

    let limit_1mb = 1_000_000.0;
    let limit_2_5mb = 2_500_000.0;

    assert!(LXMRouter::resource_advertised_size_within_limit(
        &make_adv(500_000, 500_000, 1, 1),
        limit_1mb
    ));
    assert!(!LXMRouter::resource_advertised_size_within_limit(
        &make_adv(100, 1_500_000, 1, 1),
        limit_1mb
    ));
    assert!(!LXMRouter::resource_advertised_size_within_limit(
        &make_adv(100, 100, 1, 0),
        limit_1mb
    ));
    assert!(!LXMRouter::resource_advertised_size_within_limit(
        &make_adv(100, 100, 5, 2),
        limit_2_5mb
    ));
    let max_seg = Resource::MAX_EFFICIENT_SIZE as u64;
    assert!(LXMRouter::resource_advertised_size_within_limit(
        &make_adv(max_seg, max_seg, 1, 2),
        limit_2_5mb
    ));
    assert!(LXMRouter::resource_advertised_size_within_limit(
        &make_adv(200_000, 200_000, 2, 2),
        limit_2_5mb
    ));
    assert!(!LXMRouter::resource_advertised_size_within_limit(
        &make_adv(900_000, 900_000, 1, 500),
        limit_2_5mb
    ));
}

#[test]
fn enable_propagation_lazy_index_and_stale_tmp_cleanup() {
    use lxmf_rust::lxm_router::LXMRouter;
    use reticulum_rust::identity::Identity;

    let dir = unique_temp_dir("lazy_idx");
    let store_dir = dir.join("lxmf").join("messagestore");
    fs::create_dir_all(&store_dir).unwrap();

    let tid = [0xABu8; 32];
    let tid_hex: String = tid.iter().map(|b| format!("{:02x}", b)).collect();
    let dest = [0xCDu8; 16];
    let mut body = dest.to_vec();
    body.extend_from_slice(&vec![0xEF; 4096]);
    fs::write(store_dir.join(format!("{tid_hex}_1700000000_16")), &body).unwrap();

    let stale_tmp = store_dir.join(format!("{tid_hex}_1700000001_16.tmp.9999"));
    fs::write(&stale_tmp, b"partial-torn-write").unwrap();

    let router = LXMRouter::new(
        Some(Identity::new(true)),
        dir.to_string_lossy().into_owned(),
        None,
        None,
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
        0.0,
        None,
    )
    .expect("router");
    let mut r = router.lock().unwrap();
    r.enable_propagation().expect("enable_propagation");

    assert!(!stale_tmp.exists(), "stale .tmp file must be cleaned on boot");
    let entry = r
        .propagation_entries
        .get(tid.as_slice())
        .expect("indexed entry");
    assert_eq!(entry.destination_hash, dest.to_vec());
    assert_eq!(entry.size, body.len());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wire_msgpack_depth_guard_blocks_deep_nesting_without_stack_overflow() {
    use lxmf_rust::lxm_router::LXMRouter;

    // 5,000 nested 1-element MsgPack arrays + nil: must return false iteratively
    // without touching recursion or overflowing the stack.
    let mut deep = vec![0x91u8; 5000];
    deep.push(0xc0);
    assert!(!LXMRouter::wire_msgpack_within_depth(&deep, 64));

    // 10 nested arrays -> well within 64-container cap -> allowed
    let mut shallow = vec![0x91u8; 10];
    shallow.push(0xc0);
    assert!(LXMRouter::wire_msgpack_within_depth(&shallow, 64));
}
