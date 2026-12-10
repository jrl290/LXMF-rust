//! Comprehensive LXMF 1.3.2 bit-for-bit parity, anti-regression, Python oracle,
//! and live wire interop test suite (against stock Python RNS 1.6.2 + LXMF 1.3.2).

use std::io::Write;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use lxmf_rust::lx_message::LXMessage;
use lxmf_rust::lx_stamper::{
    generate_stamp, stamp_valid, stamp_value, stamp_workblock, validate_peering_key,
    validate_pn_stamp, WORKBLOCK_EXPAND_ROUNDS, WORKBLOCK_EXPAND_ROUNDS_LEGACY,
    WORKBLOCK_EXPAND_ROUNDS_PEERING, WORKBLOCK_EXPAND_ROUNDS_PEERING_LEGACY,
    WORKBLOCK_EXPAND_ROUNDS_PN, WORKBLOCK_EXPAND_ROUNDS_PN_LEGACY,
};
use lxmf_rust::lxm_router::LXMRouter;
use lxmf_rust::lxmf::{
    display_name_from_app_data, pn_announce_data_is_valid, pn_name_from_app_data,
    pn_stamp_cost_from_app_data, stamp_cost_from_app_data, COMMENT_FOR, CONTINUATION_OF,
    FIELD_COMMENT, FIELD_CONTINUATION, FIELD_REPLY_QUOTE, FIELD_REPLY_TO, PN_META_IMPL_NAME,
    PN_META_NAME, PN_META_VERSION,
};
use lxmf_rust::version::VERSION;
use reticulum_rust::destination::{Destination, DestinationType};
use reticulum_rust::identity::Identity;
use reticulum_rust::packet;
use reticulum_rust::reticulum::Reticulum;
use reticulum_rust::transport::Transport;
use rmpv::Value;

fn python_bin() -> String {
    let venv_py = "/tmp/work-162/venv/bin/python";
    if std::path::Path::new(venv_py).exists() {
        venv_py.to_string()
    } else {
        "python3".to_string()
    }
}

fn run_python_json(script: &str, input_json: &str) -> serde_json::Value {
    let mut child = Command::new(python_bin())
        .arg("-c")
        .arg(script)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn python3");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(input_json.as_bytes())
        .expect("write python stdin");
    let out = child.wait_with_output().expect("wait python3");
    assert!(
        out.status.success(),
        "python oracle failed (status {:?}):\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout_str = String::from_utf8_lossy(&out.stdout);
    let last_line = stdout_str.lines().rev().find(|l| l.trim_start().starts_with("{")).unwrap_or(&stdout_str);
    serde_json::from_str(last_line).expect("parse python json output")
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn from_hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let mut rng_bytes = [0u8; 6];
        let mut p = std::env::temp_dir();
        let now_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        for (i, b) in rng_bytes.iter_mut().enumerate() {
            *b = ((now_ns >> (i * 8)) & 0xFF) as u8;
        }
        p.push(format!("{}-{}-{}", prefix, std::process::id(), to_hex(&rng_bytes)));
        std::fs::create_dir_all(&p).expect("create temp dir");
        Self(p)
    }
    fn path_str(&self) -> String {
        self.0.to_string_lossy().into_owned()
    }
}
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_tcp_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().unwrap().port()
}

#[test]
fn constants_and_fields_match_lxmf_132() {
    assert_eq!(VERSION, "1.3.2");

    // Stamper workblock expansion rounds (1.3.2 universal non-expanded + legacy fallback)
    assert_eq!(WORKBLOCK_EXPAND_ROUNDS, 0);
    assert_eq!(WORKBLOCK_EXPAND_ROUNDS_PN, 0);
    assert_eq!(WORKBLOCK_EXPAND_ROUNDS_PEERING, 0);
    assert_eq!(WORKBLOCK_EXPAND_ROUNDS_LEGACY, 3000);
    assert_eq!(WORKBLOCK_EXPAND_ROUNDS_PN_LEGACY, 1000);
    assert_eq!(WORKBLOCK_EXPAND_ROUNDS_PEERING_LEGACY, 25);

    // Anti-regression: ENCRYPTED_PACKET_MDU must equal packet::ENCRYPTED_MDU (not + TIMESTAMP_SIZE)
    assert_eq!(LXMessage::ENCRYPTED_PACKET_MDU, packet::ENCRYPTED_MDU);
    assert_eq!(LXMessage::COST_TICKET, 256.0);

    // LXMF 1.3.2 router constants
    assert_eq!(LXMRouter::LINK_MAX_INACTIVITY, 20.0 * 60.0);
    assert_eq!(LXMRouter::SLOW_INTERFACE_BITRATE, 2000);
    assert_eq!(LXMRouter::AIRTIME_AWARE_MTU_TIME, 0.5);
    assert_eq!(LXMRouter::DELIVERY_LINK_COST, 3.25);
    assert_eq!(LXMRouter::PROPAGATION_LINK_COST, 3.25);
    assert_eq!(LXMRouter::PROPAGATION_COST, 22.5);
    assert_eq!(LXMRouter::PROPAGATION_COST_MIN, 13.0);
    assert_eq!(LXMRouter::PROPAGATION_COST_FLEX, 3.0);
    assert_eq!(LXMRouter::PEERING_COST, 23.2);
    assert_eq!(LXMRouter::MAX_PEERING_COST, 31.5);
    const { assert!(LXMRouter::SEQUENTIAL_VALIDATION); }
    const { assert!(!LXMRouter::STATIC_SEQUENTIAL); }
    assert_eq!(LXMRouter::MAX_INBOUND_SYNCS, 3);

    // New 1.3.2 field constants and PN metadata keys
    assert_eq!(FIELD_REPLY_TO, 0x30);
    assert_eq!(FIELD_REPLY_QUOTE, 0x31);
    assert_eq!(FIELD_COMMENT, 0x41);
    assert_eq!(COMMENT_FOR, 0x00);
    assert_eq!(FIELD_CONTINUATION, 0x42);
    assert_eq!(CONTINUATION_OF, 0x00);
    assert_eq!(PN_META_IMPL_NAME, 0xFE);
    assert_eq!(PN_META_VERSION, 0x00);
    assert_eq!(PN_META_NAME, 0x01);
}

#[test]
fn python_oracle_stamps_and_legacy_fallback() {
    // 1. Rust generates 1.3.2 universal non-expanded stamps (delivery, PN, peering)
    let msg_id = reticulum_rust::identity::full_hash(b"lxmf-132-delivery-test-id");
    let (rust_deliv_stamp, rust_deliv_val) =
        generate_stamp(&msg_id, 8.5, WORKBLOCK_EXPAND_ROUNDS);
    let rust_deliv_stamp = rust_deliv_stamp.expect("delivery stamp bytes");
    assert!(rust_deliv_val >= 8.5);
    assert!(stamp_valid(&rust_deliv_stamp, 8.5, &msg_id));

    let mut lxm_data = b"0123456789abcdef0123456789abcdef_payload_for_pn_stamp_test".to_vec();
    lxm_data.resize(128, 0x5A);
    let transient_id = reticulum_rust::identity::full_hash(&lxm_data);
    let (rust_pn_stamp, rust_pn_val) =
        generate_stamp(&transient_id, 9.25, WORKBLOCK_EXPAND_ROUNDS_PN);
    let rust_pn_stamp = rust_pn_stamp.expect("pn stamp bytes");
    assert!(rust_pn_val >= 9.25);
    let mut rust_pn_blob = lxm_data.clone();
    rust_pn_blob.extend_from_slice(&rust_pn_stamp);

    let peering_id = b"peer_a_hash_16b_peer_b_hash_16b_".to_vec();
    let (rust_peer_key, rust_peer_val) =
        generate_stamp(&peering_id, 8.75, WORKBLOCK_EXPAND_ROUNDS_PEERING);
    let rust_peer_key = rust_peer_key.expect("peering key bytes");
    assert!(rust_peer_val >= 8.75);

    let payload = serde_json::json!({
        "msg_id": to_hex(&msg_id),
        "rust_deliv_stamp": to_hex(&rust_deliv_stamp),
        "rust_pn_blob": to_hex(&rust_pn_blob),
        "peering_id": to_hex(&peering_id),
        "rust_peer_key": to_hex(&rust_peer_key),
        "lxm_data": to_hex(&lxm_data),
    });

    let py_script = r#"
import sys, json
import LXMF
from LXMF import LXStamper

inp = json.loads(sys.stdin.read())
msg_id = bytes.fromhex(inp["msg_id"])
rust_deliv = bytes.fromhex(inp["rust_deliv_stamp"])
rust_pn_blob = bytes.fromhex(inp["rust_pn_blob"])
peering_id = bytes.fromhex(inp["peering_id"])
rust_peer_key = bytes.fromhex(inp["rust_peer_key"])
lxm_data = bytes.fromhex(inp["lxm_data"])

# Validate Rust 1.3.2 stamps in Python LXMF 1.3.2
wb_deliv = LXStamper.stamp_workblock(msg_id, expand_rounds=0)
assert LXStamper.stamp_valid(rust_deliv, 8.5, wb_deliv), "Python rejected Rust delivery stamp"
py_deliv_val = LXStamper.stamp_value(wb_deliv, rust_deliv)

tid, data_out, py_pn_val, stamp_out = LXStamper.validate_pn_stamp(rust_pn_blob, 9.25)
assert tid is not None, "Python rejected Rust PN stamp"

assert LXStamper.validate_peering_key(peering_id, rust_peer_key, 8.75), "Python rejected Rust peering key"
py_peer_val = LXStamper.stamp_value(LXStamper.stamp_workblock(peering_id, expand_rounds=0), rust_peer_key)

# Generate Python 1.3.2 (non-expanded) AND legacy (expanded) stamps for Rust to verify
py_new_deliv, py_new_deliv_val = LXStamper.generate_stamp(msg_id, 8.5, expand_rounds=0)
py_leg_deliv, py_leg_deliv_val = LXStamper.generate_stamp(msg_id, 6.0, expand_rounds=LXStamper.WORKBLOCK_EXPAND_ROUNDS_LEGACY)

tid2 = LXMF.RNS.Identity.full_hash(lxm_data)
py_new_pn, py_new_pn_val = LXStamper.generate_stamp(tid2, 8.25, expand_rounds=0)
py_leg_pn, py_leg_pn_val = LXStamper.generate_stamp(tid2, 6.0, expand_rounds=LXStamper.WORKBLOCK_EXPAND_ROUNDS_PN_LEGACY)

py_new_peer, py_new_peer_val = LXStamper.generate_stamp(peering_id, 8.5, expand_rounds=0)
py_leg_peer, py_leg_peer_val = LXStamper.generate_stamp(peering_id, 6.0, expand_rounds=LXStamper.WORKBLOCK_EXPAND_ROUNDS_PEERING_LEGACY)

print(json.dumps({
    "py_deliv_val": py_deliv_val,
    "py_pn_val": py_pn_val,
    "py_peer_val": py_peer_val,
    "py_new_deliv": py_new_deliv.hex(),
    "py_new_deliv_val": py_new_deliv_val,
    "py_leg_deliv": py_leg_deliv.hex(),
    "py_leg_deliv_val": py_leg_deliv_val,
    "py_new_pn": py_new_pn.hex(),
    "py_new_pn_val": py_new_pn_val,
    "py_leg_pn": py_leg_pn.hex(),
    "py_leg_pn_val": py_leg_pn_val,
    "py_new_peer": py_new_peer.hex(),
    "py_new_peer_val": py_new_peer_val,
    "py_leg_peer": py_leg_peer.hex(),
    "py_leg_peer_val": py_leg_peer_val,
}))
"#;

    let res = run_python_json(py_script, &payload.to_string());

    // Exact fractional score parity between Rust and Python 1.3.2
    assert!((res["py_deliv_val"].as_f64().unwrap() - rust_deliv_val).abs() < 1e-9);
    assert!((res["py_pn_val"].as_f64().unwrap() - rust_pn_val).abs() < 1e-9);
    assert!((res["py_peer_val"].as_f64().unwrap() - rust_peer_val).abs() < 1e-9);

    // Rust validates Python 1.3.2 non-expanded stamps
    let py_new_deliv = from_hex(res["py_new_deliv"].as_str().unwrap());
    assert!(stamp_valid(&py_new_deliv, 8.5, &msg_id));
    assert!((stamp_value(&msg_id, &py_new_deliv) - res["py_new_deliv_val"].as_f64().unwrap()).abs() < 1e-9);

    let mut py_new_pn_blob = lxm_data.clone();
    py_new_pn_blob.extend_from_slice(&from_hex(res["py_new_pn"].as_str().unwrap()));
    let (_, _, val, _) = validate_pn_stamp(&py_new_pn_blob, 8.25).expect("rust validate py 1.3.2 pn stamp");
    assert!((val - res["py_new_pn_val"].as_f64().unwrap()).abs() < 1e-9);

    let py_new_peer = from_hex(res["py_new_peer"].as_str().unwrap());
    assert!(validate_peering_key(&peering_id, &py_new_peer, 8.5));

    // Rust validates Python LEGACY expanded stamps (3000 / 1000 / 25 rounds)
    let py_leg_deliv = from_hex(res["py_leg_deliv"].as_str().unwrap());
    let leg_wb = stamp_workblock(&msg_id, WORKBLOCK_EXPAND_ROUNDS_LEGACY);
    assert!(stamp_valid(&py_leg_deliv, 6.0, &leg_wb));
    assert!((stamp_value(&leg_wb, &py_leg_deliv) - res["py_leg_deliv_val"].as_f64().unwrap()).abs() < 1e-9);

    let mut py_leg_pn_blob = lxm_data.clone();
    py_leg_pn_blob.extend_from_slice(&from_hex(res["py_leg_pn"].as_str().unwrap()));
    let (_, _, leg_pn_val, _) =
        validate_pn_stamp(&py_leg_pn_blob, 6.0).expect("rust validate py legacy pn stamp");
    assert!((leg_pn_val - res["py_leg_pn_val"].as_f64().unwrap()).abs() < 1e-9);

    let py_leg_peer = from_hex(res["py_leg_peer"].as_str().unwrap());
    assert!(validate_peering_key(&peering_id, &py_leg_peer, 6.0));
}

#[test]
fn python_oracle_announces_and_message_wire_format() {
    let tmp = TempDirGuard::new("lxmf-132-oracle");
    let router_arc = LXMRouter::new(
        Some(Identity::new(true)),
        tmp.path_str(),
        None,
        None,
        None,
        None,
        None,
        true,
        false,
        Vec::new(),
        None,
        false,
        4,
        22.5,
        3.0,
        23.2,
        31.5,
        Some("RelayPi".to_string()),
    )
    .expect("create router");

    let (deliv_app_data, pn_app_data, deliv_dest, src_id) = {
        let mut r = router_arc.lock().unwrap();
        assert_eq!(r.propagation_destination.get_link_cost(), 3.25);
        let id = Identity::new(true);
        let dest = r
            .register_delivery_identity_with_stamp_value(id.clone(), None, Some(8.5), Some(27.5))
            .expect("register delivery");
        assert_eq!(dest.get_link_cost(), 3.25);
        assert_eq!(dest.target_value(), 27.5);
        r.set_announce_display_name(Some("  Alice\0  "));
        let deliv_data = r.get_announce_app_data(&dest.hash).expect("deliv app_data");
        r.enable_propagation().expect("enable propagation");
        let pn_data = r.get_propagation_node_app_data();
        (deliv_data, pn_data, dest, id)
    };

    // Rust self-checks
    assert_eq!(display_name_from_app_data(Some(&deliv_app_data)).as_deref(), Some("Alice"));
    assert_eq!(stamp_cost_from_app_data(Some(&deliv_app_data)), Some(8.5));
    assert!(pn_announce_data_is_valid(&pn_app_data));
    assert_eq!(pn_stamp_cost_from_app_data(Some(&pn_app_data)), Some(22.5));
    assert_eq!(pn_name_from_app_data(Some(&pn_app_data)).as_deref(), Some("RelayPi"));

    // Reject PN announce missing PN_META_IMPL_NAME (0xFE) or PN_META_VERSION (0x00)
    let mut missing_impl = Vec::new();
    rmpv::encode::write_value(
        &mut missing_impl,
        &Value::Array(vec![
            Value::Boolean(false),
            Value::from(1_700_000_000i64),
            Value::Boolean(true),
            Value::from(256),
            Value::from(10240),
            Value::Array(vec![Value::from(23), Value::from(3), Value::from(24)]),
            Value::Map(vec![(Value::from(PN_META_VERSION), Value::from("1.3.2"))]),
        ]),
    )
    .unwrap();
    assert!(!pn_announce_data_is_valid(&missing_impl));

    let mut missing_ver = Vec::new();
    rmpv::encode::write_value(
        &mut missing_ver,
        &Value::Array(vec![
            Value::Boolean(false),
            Value::from(1_700_000_000i64),
            Value::Boolean(true),
            Value::from(256),
            Value::from(10240),
            Value::Array(vec![Value::from(23), Value::from(3), Value::from(24)]),
            Value::Map(vec![(Value::from(PN_META_IMPL_NAME), Value::from("lxmd"))]),
        ]),
    )
    .unwrap();
    assert!(!pn_announce_data_is_valid(&missing_ver));

    // Pack a Rust LXMessage with 1.3.2 fields and 1.3.2 non-expanded stamp (cost 8.5)
    let dst_id = Identity::new(true);
    let dst_dest = Destination::new_outbound(
        Some(dst_id.clone()),
        DestinationType::Single,
        "lxmf".to_string(),
        vec!["delivery".to_string()],
    )
    .expect("dst dest");
    let fields = vec![
        (Value::from(FIELD_REPLY_TO), Value::Binary(vec![0xAA; 32])),
        (
            Value::from(FIELD_COMMENT),
            Value::Map(vec![(Value::from(COMMENT_FOR), Value::Binary(vec![0xBB; 32]))]),
        ),
        (
            Value::from(FIELD_CONTINUATION),
            Value::Map(vec![(Value::from(CONTINUATION_OF), Value::Binary(vec![0xCC; 32]))]),
        ),
    ];
    let mut msg = LXMessage::new(
        Some(dst_dest),
        Some(deliv_dest.clone()),
        Some(b"hello from lxmf-rust 1.3.2".to_vec()),
        Some(b"Parity Title".to_vec()),
        Some(Value::Map(fields)),
        Some(LXMessage::DIRECT),
        None,
        None,
        Some(8.5),
        false,
    )
    .expect("create LXMessage");
    msg.defer_stamp = false;
    msg.pack(false).expect("pack LXMessage");
    let rust_packed = msg.packed.clone().expect("packed bytes");
    let rust_msg_hash = msg.hash.clone().expect("msg hash");
    let rust_stamp_val = msg.stamp_value.expect("stamp_value");
    assert!(rust_stamp_val >= 8.5);

    let inp = serde_json::json!({
        "deliv_app_data": to_hex(&deliv_app_data),
        "pn_app_data": to_hex(&pn_app_data),
        "missing_impl": to_hex(&missing_impl),
        "missing_ver": to_hex(&missing_ver),
        "rust_packed": to_hex(&rust_packed),
        "src_prv": to_hex(&src_id.get_private_key().unwrap()),
        "dst_prv": to_hex(&dst_id.get_private_key().unwrap()),
    });

    let py_script = r#"
import sys, json
import RNS, LXMF
from RNS.vendor import umsgpack

inp = json.loads(sys.stdin.read())
deliv_data = bytes.fromhex(inp["deliv_app_data"])
pn_data = bytes.fromhex(inp["pn_app_data"])
missing_impl = bytes.fromhex(inp["missing_impl"])
missing_ver = bytes.fromhex(inp["missing_ver"])
rust_packed = bytes.fromhex(inp["rust_packed"])

# 1. Decode Rust announce app_data in Python LXMF 1.3.2
assert LXMF.display_name_from_app_data(deliv_data) == "Alice"
assert abs(LXMF.stamp_cost_from_app_data(deliv_data) - 8.5) < 1e-9
assert LXMF.compression_support_from_app_data(deliv_data) is True

assert LXMF.pn_announce_data_is_valid(pn_data) is True
assert abs(LXMF.pn_stamp_cost_from_app_data(pn_data) - 22.5) < 1e-9
assert LXMF.pn_name_from_app_data(pn_data) == "RelayPi"
unpacked_pn = umsgpack.unpackb(pn_data)
assert unpacked_pn[6][LXMF.PN_META_IMPL_NAME] == "lxmd"
assert unpacked_pn[6][LXMF.PN_META_VERSION] == "1.3.2"

assert LXMF.pn_announce_data_is_valid(missing_impl) is False
assert LXMF.pn_announce_data_is_valid(missing_ver) is False

# 2. Unpack & validate Rust LXMessage in Python LXMF 1.3.2
src_id = RNS.Identity(create_keys=False)
src_id.load_private_key(bytes.fromhex(inp["src_prv"]))
dst_id = RNS.Identity(create_keys=False)
dst_id.load_private_key(bytes.fromhex(inp["dst_prv"]))

# Register source identity pubkey so signature verifies
src_dest = RNS.Destination(src_id, RNS.Destination.OUT, RNS.Destination.SINGLE, "lxmf", "delivery")
dst_dest = RNS.Destination(dst_id, RNS.Destination.OUT, RNS.Destination.SINGLE, "lxmf", "delivery")
RNS.Identity.remember(b"\x00"*32, src_dest.hash, src_id.get_public_key(), None)

py_msg = LXMF.LXMessage.unpack_from_bytes(rust_packed)
assert py_msg.title == b"Parity Title"
assert py_msg.content == b"hello from lxmf-rust 1.3.2"
assert py_msg.signature_validated is True
assert py_msg.validate_stamp(8.5) is True
assert py_msg.fields[LXMF.FIELD_REPLY_TO] == bytes([0xAA]*32)
assert py_msg.fields[LXMF.FIELD_COMMENT][LXMF.COMMENT_FOR] == bytes([0xBB]*32)
assert py_msg.fields[LXMF.FIELD_CONTINUATION][LXMF.CONTINUATION_OF] == bytes([0xCC]*32)

# 3. Pack an LXMessage in Python LXMF 1.3.2 with non-expanded stamp (cost 8.25) for Rust to unpack
py_out = LXMF.LXMessage(
    dst_dest,
    src_dest,
    "hello from python lxmf 1.3.2",
    title="Python Title",
    fields={LXMF.FIELD_REPLY_QUOTE: "quoted line"},
    desired_method=LXMF.LXMessage.DIRECT,
    stamp_cost=8.25,
)
py_out.defer_stamp = False
py_out.pack()

print(json.dumps({
    "py_unpacked_hash": py_msg.hash.hex(),
    "py_unpacked_stamp_val": py_msg.stamp_value,
    "py_packed": py_out.packed.hex(),
    "py_out_hash": py_out.hash.hex(),
    "py_out_stamp_val": py_out.stamp_value,
}))
"#;

    let res = run_python_json(py_script, &inp.to_string());
    assert_eq!(res["py_unpacked_hash"].as_str().unwrap(), to_hex(&rust_msg_hash));
    assert!((res["py_unpacked_stamp_val"].as_f64().unwrap() - rust_stamp_val).abs() < 1e-9);

    // Unpack Python 1.3.2 LXMessage in Rust and verify signature + stamp + fields
    Identity::remember_destination(
        &deliv_dest.hash,
        &src_id.get_public_key().unwrap(),
        None,
    ).unwrap();
    let py_packed = from_hex(res["py_packed"].as_str().unwrap());
    let mut rust_unpacked = LXMessage::unpack_from_bytes(&py_packed, Some(LXMessage::DIRECT))
        .expect("rust unpack python 1.3.2 LXMessage");
    assert_eq!(rust_unpacked.title, b"Python Title");
    assert_eq!(rust_unpacked.content, b"hello from python lxmf 1.3.2");
    assert!(rust_unpacked.signature_validated);
    assert_eq!(to_hex(rust_unpacked.hash.as_ref().unwrap()), res["py_out_hash"].as_str().unwrap());
    assert!(rust_unpacked.validate_stamp(8.25, None));
    assert!((rust_unpacked.stamp_value.unwrap() - res["py_out_stamp_val"].as_f64().unwrap()).abs() < 1e-9);
}

#[test]
fn router_security_and_state_parity_132() {
    let tmp = TempDirGuard::new("lxmf-132-sec");
    let router_arc = LXMRouter::new(
        Some(Identity::new(true)),
        tmp.path_str(),
        None,
        None,
        None,
        None,
        None,
        true,
        false,
        Vec::new(),
        None,
        true, // from_static_only = true
        4,
        22.5,
        3.0,
        23.2,
        31.5,
        Some("SecPN".to_string()),
    )
    .expect("create router");

    let src_id = Identity::new(true);
    let src_dest = Destination::new_inbound(
        Some(src_id.clone()),
        DestinationType::Single,
        "lxmf".to_string(),
        vec!["delivery".to_string()],
    )
    .expect("src dest");
    let dst_id = Identity::new(true);
    let dst_dest = {
        let mut r = router_arc.lock().unwrap();
        r.register_delivery_identity(dst_id.clone(), None, None)
            .expect("register delivery")
    };
    Identity::remember_destination(
        &src_dest.hash,
        &src_id.get_public_key().unwrap(),
        None,
    ).unwrap();

    // 1. Blackholed identity drop in lxmf_delivery
    let delivered_count = Arc::new(Mutex::new(0usize));
    let dc = Arc::clone(&delivered_count);
    router_arc
        .lock()
        .unwrap()
        .register_delivery_callback(Arc::new(move |_: &LXMessage| {
            *dc.lock().unwrap() += 1;
        }));

    let mut msg = LXMessage::new(
        Some(dst_dest.clone()),
        Some(src_dest.clone()),
        Some(b"blocked body".to_vec()),
        Some(b"blocked".to_vec()),
        None,
        Some(LXMessage::DIRECT),
        None,
        None,
        None,
        false,
    )
    .expect("create msg");
    msg.pack(false).expect("pack");
    let raw_bytes = msg.packed.clone().unwrap();

    let src_id_hash = src_id.hash.clone().unwrap();
    Transport::blackhole_identity(src_id_hash.clone(), None, Some("parity-test".to_string()));
    let accepted_while_blackholed = router_arc.lock().unwrap().lxmf_delivery(
        &raw_bytes,
        Some(DestinationType::Single),
        None,
        None,
        Some(LXMessage::DIRECT),
        false,
        false,
        None,
    );
    assert!(!accepted_while_blackholed, "blackholed sender must be dropped");
    assert_eq!(*delivered_count.lock().unwrap(), 0);

    Transport::unblackhole_identity(src_id_hash.clone());
    let accepted_after_unblackhole = router_arc.lock().unwrap().lxmf_delivery(
        &raw_bytes,
        Some(DestinationType::Single),
        None,
        None,
        Some(LXMessage::DIRECT),
        false,
        false,
        None,
    );
    assert!(accepted_after_unblackhole, "unblackholed sender must be accepted");
    assert_eq!(*delivered_count.lock().unwrap(), 1);

    // 2. from_static_only + ResourceAdvertisement::app_flag_set() (6e898e6)
    let make_adv = |a: bool| reticulum_rust::resource::ResourceAdvertisement {
        t: 64, d: 64, n: 1, h: vec![0; 16], r: vec![0; 4], o: vec![0; 16],
        i: 1, l: 1, q: None, f: if a { 0x40 } else { 0x00 }, m: vec![0; 4],
        e: false, c: false, s: false, u: false, p: false, x: false, a, link: None,
    };
    let adv_client = make_adv(true); // client propagated upload
    assert!(adv_client.app_flag_set());
    let adv_peer = make_adv(false); // non-static peer sync
    assert!(!adv_peer.app_flag_set());

    assert!(
        router_arc.lock().unwrap().propagation_resource_advertised(&adv_client),
        "from_static_only must still accept client propagated uploads with app_flag_set()"
    );
    assert!(
        !router_arc.lock().unwrap().propagation_resource_advertised(&adv_peer),
        "from_static_only must reject non-app-flagged peer resources"
    );

    // 3. compile_stats includes impl & version keys on peers
    {
        let mut r = router_arc.lock().unwrap();
        let peer_hash = vec![0x42u8; 16];
        let mut peer = lxmf_rust::lxm_peer::LXMPeer::new(
            Arc::downgrade(&router_arc),
            peer_hash.clone(),
            lxmf_rust::lxm_peer::LXMPeer::STRATEGY_PERSISTENT,
        );
        let mut meta_bytes = Vec::new();
        rmpv::encode::write_value(
            &mut meta_bytes,
            &Value::Map(vec![
                (Value::from(PN_META_IMPL_NAME), Value::from("lxmd")),
                (Value::from(PN_META_VERSION), Value::from("1.3.2")),
            ]),
        ).unwrap();
        peer.metadata = Some(meta_bytes);
        r.peers.insert(peer_hash.clone(), Arc::new(Mutex::new(peer)));
        r.enable_propagation().expect("enable propagation");
        let stats = r.compile_stats().expect("compile_stats");
        let Value::Map(top) = stats else { panic!("stats not map") };
        let peers_val = top
            .iter()
            .find(|(k, _)| k.as_str() == Some("peers"))
            .map(|(_, v)| v)
            .expect("peers key");
        let Value::Map(peers_map) = peers_val else { panic!("peers not map") };
        let (_, Value::Map(pstats)) = &peers_map[0] else { panic!("peer map") };
        let impl_v = pstats.iter().find(|(k, _)| k.as_str() == Some("impl")).map(|(_, v)| v.as_str());
        let ver_v = pstats.iter().find(|(k, _)| k.as_str() == Some("version")).map(|(_, v)| v.as_str());
        assert_eq!(impl_v, Some(Some("lxmd")));
        assert_eq!(ver_v, Some(Some("1.3.2")));
    }
}

#[test]
fn live_wire_interop_rust_lxmf_and_python_lxmf_132() {
    // End-to-end live TCP wire interop between stock Python RNS 1.6.2 + LXMF 1.3.2
    // and Rust Reticulum 1.6.2 + LXMF-rust 1.3.2:
    //   1. Bidirectional announce & path discovery (4-element delivery + 8-element PN)
    //   2. Rust -> Python 1.3.2 Opportunistic delivery with 1.3.2 universal stamp
    //   3. Rust -> Python 1.3.2 Direct Link delivery (with RNS 1.6.2 LR cost 3.25)
    //   4. Python 1.3.2 -> Rust Direct Link reply
    //   5. Rust -> Python 1.3.2 Propagated message upload (app_flag=true + 1.3.2 PN stamp)
    let tmp = TempDirGuard::new("lxmf-132-live");
    let port = free_tcp_port();
    let py_cfg_dir = tmp.0.join("py_rns");
    let py_store_dir = tmp.0.join("py_lxmf");
    let rs_cfg_dir = tmp.0.join("rs_rns");
    let rs_store_dir = tmp.0.join("rs_lxmf");
    let ready_file = tmp.0.join("py_ready.json");
    let status_file = tmp.0.join("py_status.json");
    std::fs::create_dir_all(&py_cfg_dir).unwrap();
    std::fs::create_dir_all(&py_store_dir).unwrap();
    std::fs::create_dir_all(&rs_cfg_dir).unwrap();
    std::fs::create_dir_all(&rs_store_dir).unwrap();

    // Python RNS 1.6.2 config (low dest stamp cost so startup is fast; enforcement ON)
    std::fs::write(
        py_cfg_dir.join("config"),
        format!(
            r#"[reticulum]
  enable_transport = yes
  share_instance = no
  panic_on_interface_error = no

[logging]
  loglevel = 4

[stamps]
  enforce_stamps = yes
  stamp_destinations = yes
  stamp_prs = yes
  destination_cost = 8.0
  destination_value = 8.0
  pr_cost = 8.0
  pr_value = 8.0

[interfaces]
  [[TCP Server]]
    type = TCPServerInterface
    enabled = yes
    listen_ip = 127.0.0.1
    listen_port = {port}
"#
        ),
    )
    .unwrap();

    // Rust RNS 1.6.2 config connecting to Python TCPServerInterface
    std::fs::write(
        rs_cfg_dir.join("config"),
        format!(
            r#"[reticulum]
  enable_transport = no
  share_instance = no
  panic_on_interface_error = no

[logging]
  loglevel = 4

[stamps]
  enforce_stamps = yes
  stamp_destinations = yes
  stamp_prs = yes
  destination_cost = 8.0
  destination_value = 8.0
  pr_cost = 8.0
  pr_value = 8.0

[interfaces]
  [[TCP Client]]
    type = TCPClientInterface
    enabled = yes
    target_host = 127.0.0.1
    target_port = {port}
"#
        ),
    )
    .unwrap();

    let py_daemon = r#"
import sys, os, time, json
import RNS, LXMF

cfg_dir, store_dir, ready_path, status_path = sys.argv[1:5]
ret = RNS.Reticulum(configdir=cfg_dir)
router_id = RNS.Identity()
router = LXMF.LXMRouter(
    identity=router_id,
    storagepath=store_dir,
    propagation_cost=13.25,
    propagation_cost_flexibility=2.0,
    peering_cost=8.5,
    max_peering_cost=16.0,
    name="PyNode132",
)
router.enable_propagation()

deliv_id = RNS.Identity()
deliv_dest = router.register_delivery_identity(deliv_id, display_name="PyUser132", stamp_cost=8.0)

received = []
replied_to = set()

def on_delivery(msg):
    received.append({
        "title": msg.title_as_string(),
        "content": msg.content_as_string(),
        "method": msg.method,
        "stamp_valid": msg.stamp_valid,
        "stamp_value": msg.stamp_value,
        "signature_validated": msg.signature_validated,
        "source_hash": msg.source_hash.hex(),
    })
    if msg.title_as_string() == "RUST-DIRECT" and msg.source_hash not in replied_to:
        replied_to.add(msg.source_hash)
        src_identity = RNS.Identity.recall(msg.source_hash)
        if src_identity is not None:
            out_dest = RNS.Destination(src_identity, RNS.Destination.OUT, RNS.Destination.SINGLE, "lxmf", "delivery")
            reply = LXMF.LXMessage(
                out_dest,
                deliv_dest,
                "hello back from python 1.3.2",
                title="PY-REPLY",
                desired_method=LXMF.LXMessage.DIRECT,
                stamp_cost=8.0,
            )
            router.handle_outbound(reply)

router.register_delivery_callback(on_delivery)

router.announce(deliv_dest.hash)
router.announce_propagation_node()

with open(ready_path + ".tmp", "w") as f:
    json.dump({
        "deliv_hash": deliv_dest.hash.hex(),
        "pn_hash": router.propagation_destination.hash.hex(),
        "deliv_link_cost": deliv_dest.get_link_cost(),
        "pn_link_cost": router.propagation_destination.get_link_cost(),
    }, f)
os.replace(ready_path + ".tmp", ready_path)

last_announce = time.time()
deadline = time.time() + 45.0
while time.time() < deadline:
    if time.time() - last_announce > 2.5:
        router.announce(deliv_dest.hash)
        router.announce_propagation_node()
        last_announce = time.time()
    with open(status_path + ".tmp", "w") as f:
        json.dump({
            "received": received,
            "prop_count": len(router.propagation_entries),
            "prop_ids": [k.hex() for k in router.propagation_entries.keys()],
        }, f)
    os.replace(status_path + ".tmp", status_path)
    time.sleep(0.25)
"#;

    let _py_child = ChildGuard(
        Command::new(python_bin())
            .arg("-c")
            .arg(py_daemon)
            .arg(&py_cfg_dir)
            .arg(&py_store_dir)
            .arg(&ready_file)
            .arg(&status_file)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn python lxmf 1.3.2 daemon"),
    );

    // Wait for Python daemon to be ready
    let t0 = Instant::now();
    while !ready_file.exists() {
        assert!(t0.elapsed() < Duration::from_secs(20), "Python 1.3.2 daemon failed to start in time");
        std::thread::sleep(Duration::from_millis(100));
    }
    let ready: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&ready_file).unwrap()).unwrap();
    let py_deliv_hash = from_hex(ready["deliv_hash"].as_str().unwrap());
    let py_pn_hash = from_hex(ready["pn_hash"].as_str().unwrap());
    assert_eq!(ready["deliv_link_cost"].as_f64().unwrap(), 3.25);
    assert_eq!(ready["pn_link_cost"].as_f64().unwrap(), 3.25);

    // Start Rust Reticulum 1.6.2 + LXMF-rust 1.3.2 router
    Reticulum::init(Some(rs_cfg_dir), None, None, None, false, None)
        .expect("start Rust Reticulum");
    let rs_router = LXMRouter::new(
        Some(Identity::new(true)),
        rs_store_dir.to_string_lossy().into_owned(),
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
        4,
        8.5,
        2.0,
        8.5,
        16.0,
        None,
    )
    .expect("start Rust LXMRouter");

    let rs_received = Arc::new(Mutex::new(Vec::<(String, String, bool)>::new()));
    let rs_rx = Arc::clone(&rs_received);
    let rs_deliv = {
        let mut r = rs_router.lock().unwrap();
        r.register_delivery_callback(Arc::new(move |m: &LXMessage| {
            rs_rx.lock().unwrap().push((
                m.title_as_string().unwrap_or_default(),
                m.content_as_string().unwrap_or_default(),
                m.signature_validated,
            ));
        }));
        let id = Identity::new(true);
        let d = r
            .register_delivery_identity(id, Some("RustUser132".to_string()), Some(8.0))
            .expect("register rust delivery");
        r.set_announce_display_name(Some("RustUser132"));
        r.watched_destinations.insert(py_deliv_hash.clone());
        r.set_outbound_propagation_node(py_pn_hash.clone())
            .expect("set outbound pn");
        d
    };

    // Wait for bidirectional path & announce discovery
    let wait_start = Instant::now();
    while !Transport::has_path(&py_deliv_hash) || !Transport::has_path(&py_pn_hash) {
        assert!(
            wait_start.elapsed() < Duration::from_secs(15),
            "Timed out waiting for Python 1.3.2 announces (deliv={}, pn={})",
            Transport::has_path(&py_deliv_hash),
            Transport::has_path(&py_pn_hash),
        );
        std::thread::sleep(Duration::from_millis(150));
    }

    // Announce Rust delivery destination so Python can reply
    rs_router.lock().unwrap().announce(&rs_deliv.hash, None);
    std::thread::sleep(Duration::from_millis(400));

    let py_deliv_id = Identity::recall(&py_deliv_hash).expect("recall Python delivery identity");
    let py_deliv_dest = Destination::new_outbound(
        Some(py_deliv_id),
        DestinationType::Single,
        "lxmf".to_string(),
        vec!["delivery".to_string()],
    )
    .expect("py delivery dest");

    // Verify Rust learned Python's fractional stamp cost & PN cost from announces
    {
        let r = rs_router.lock().unwrap();
        assert_eq!(r.get_outbound_stamp_cost(&py_deliv_hash), Some(8.0));
        let pn_app = Identity::recall_app_data(&py_pn_hash);
        assert_eq!(pn_stamp_cost_from_app_data(pn_app.as_deref()), Some(13.25));
    }

    // 1) Send OPPORTUNISTIC message from Rust -> Python 1.3.2
    let opp_msg = Arc::new(Mutex::new(
        LXMessage::new(
            Some(py_deliv_dest.clone()),
            Some(rs_deliv.clone()),
            Some(b"opportunistic from rust 1.3.2".to_vec()),
            Some(b"RUST-OPP".to_vec()),
            None,
            Some(LXMessage::OPPORTUNISTIC),
            None,
            None,
            Some(8.0),
            false,
        )
        .expect("create opp msg"),
    ));
    rs_router.lock().unwrap().handle_outbound(opp_msg);

    // 2) Send DIRECT message from Rust -> Python 1.3.2 (exercises RNS 1.6.2 LR cost 3.25!)
    let dir_msg = Arc::new(Mutex::new(
        LXMessage::new(
            Some(py_deliv_dest.clone()),
            Some(rs_deliv.clone()),
            Some(b"direct over 3.25 link from rust 1.3.2".to_vec()),
            Some(b"RUST-DIRECT".to_vec()),
            None,
            Some(LXMessage::DIRECT),
            None,
            None,
            Some(8.0),
            false,
        )
        .expect("create direct msg"),
    ));
    rs_router.lock().unwrap().handle_outbound(dir_msg);

    // 3) Send PROPAGATED message to Python's local delivery dest via Python 1.3.2 PN
    //    (exercises app_flag=true + 1.3.2 PN stamp >= 13.25 + local PN decryption -> method=3)
    let prop_local_msg = Arc::new(Mutex::new(
        LXMessage::new(
            Some(py_deliv_dest),
            Some(rs_deliv.clone()),
            Some(b"propagated upload from rust 1.3.2".to_vec()),
            Some(b"RUST-PROP".to_vec()),
            None,
            Some(LXMessage::PROPAGATED),
            None,
            None,
            Some(8.0),
            false,
        )
        .expect("create prop local msg"),
    ));
    rs_router.lock().unwrap().handle_outbound(prop_local_msg);

    // 4) Send PROPAGATED message for an offline third-party recipient -> stored in Python PN messagestore
    let offline_id = Identity::new(true);
    let offline_dest = Destination::new_outbound(
        Some(offline_id),
        DestinationType::Single,
        "lxmf".to_string(),
        vec!["delivery".to_string()],
    )
    .expect("offline dest");
    let prop_store_msg = Arc::new(Mutex::new(
        LXMessage::new(
            Some(offline_dest),
            Some(rs_deliv),
            Some(b"stored propagated payload for offline peer".to_vec()),
            Some(b"RUST-PROP-STORED".to_vec()),
            None,
            Some(LXMessage::PROPAGATED),
            None,
            None,
            None,
            false,
        )
        .expect("create prop store msg"),
    ));
    rs_router.lock().unwrap().handle_outbound(prop_store_msg);

    // Poll until all 5 end-to-end wire exchanges complete
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut opp_ok = false;
    let mut dir_ok = false;
    let mut prop_local_ok = false;
    let mut prop_stored_ok = false;
    let mut py_reply_ok = false;

    while Instant::now() < deadline {
        if let Ok(text) = std::fs::read_to_string(&status_file) {
            if let Ok(st) = serde_json::from_str::<serde_json::Value>(&text) {
                if let Some(arr) = st["received"].as_array() {
                    for item in arr {
                        let title = item["title"].as_str().unwrap_or("");
                        let method = item["method"].as_u64().unwrap_or(0);
                        let sig = item["signature_validated"].as_bool().unwrap_or(false);
                        let stv = item["stamp_valid"].as_bool().unwrap_or(false);
                        if title == "RUST-OPP" && method == 1 && sig && stv {
                            opp_ok = true;
                        }
                        if title == "RUST-DIRECT" && method == 2 && sig && stv {
                            dir_ok = true;
                        }
                        if title == "RUST-PROP" && method == 3 && sig && stv {
                            prop_local_ok = true;
                        }
                    }
                }
                if st["prop_count"].as_u64().unwrap_or(0) >= 1 {
                    prop_stored_ok = true;
                }
            }
        }
        {
            let rx = rs_received.lock().unwrap();
            if rx.iter().any(|(t, c, s)| t == "PY-REPLY" && c == "hello back from python 1.3.2" && *s) {
                py_reply_ok = true;
            }
        }
        if opp_ok && dir_ok && prop_local_ok && prop_stored_ok && py_reply_ok {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }

    assert!(
        opp_ok && dir_ok && prop_local_ok && prop_stored_ok && py_reply_ok,
        "Live Python 1.3.2 interop incomplete: opp_ok={opp_ok}, dir_ok={dir_ok}, prop_local_ok={prop_local_ok}, prop_stored_ok={prop_stored_ok}, py_reply_ok={py_reply_ok}\npy_status={}\nrs_received={:?}",
        std::fs::read_to_string(&status_file).unwrap_or_default(),
        rs_received.lock().unwrap(),
    );
}
