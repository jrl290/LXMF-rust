//! lxmd — LXMF Propagation Node Daemon (Rust)
//!
//! A lightweight store-and-forward propagation node for the LXMF 1.3.2 messaging
//! protocol over Reticulum 1.6.2. Matches Python `lxmd` config (`<config>/config`)
//! and CLI flags (`-p`, `--propagation-node`, `--config`, `--rnsconfig`, `-s`,
//! `--service`, `--version`, etc.) while keeping CLI overrides and low RAM usage.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use lxmf_rust::cli_util::{arg_value, arg_value_flexible, has_flag, to_hex};
use lxmf_rust::LXMRouter;
use reticulum_rust::config::Config;
use reticulum_rust::identity::Identity;
use reticulum_rust::reticulum::Reticulum;

const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

fn print_help() {
    eprintln!(
        r#"lxmd {} (lxmf-rust v{CRATE_VERSION}) — LXMF Propagation Node Daemon (Rust)

Usage: lxmd [OPTIONS]

Options:
  --config <DIR>            lxmd config/storage directory (default: ~/.lxmd)
  --rnsconfig <DIR>         Reticulum config directory
  --identity <FILE>         Path to identity file (default: <config>/identity)
  -p, --propagation-node    Run an LXMF Propagation Node (overrides config)
  -s, --service             Run in service mode (log to <config>/logfile)
  --name <NAME>             Propagation node / display name
  --announce-interval <MIN> Node announce interval in minutes (default: 360)
  --announce-at-start       Announce on startup (default: yes)
  --no-announce-at-start    Don't announce on startup
  --autopeer                Enable auto-peering (default)
  --no-autopeer             Disable auto-peering
  --autopeer-maxdepth <N>   Max peering depth in hops (default: 4)
  --storage-limit <MB>      Message storage limit in MB (default: 500)
  --static-peer <HASH>      Add a static peer (repeatable)
  --from-static-only        Only accept from static peers
  --stamp-cost <N>          Stamp cost target (default: 16)
  --stamp-flexibility <N>   Stamp cost flexibility (default: 3)
  --peering-cost <N>        Peering cost (default: 18)
  --max-peering-cost <N>    Max remote peering cost (default: 26)
  --max-peers <N>           Max auto-peers (default: 20)
  -v, --verbose             Increase log verbosity
  -q, --quiet               Decrease log verbosity
  -V, --version             Print version and exit
  -h, --help                Show this help"#,
        lxmf_rust::version::VERSION
    );
}

fn decode_hex_hash(hex: &str) -> Option<Vec<u8>> {
    let trimmed = hex.trim().trim_matches(|c| c == '"' || c == '\'');
    if trimmed.is_empty() {
        return None;
    }
    reticulum_rust::decode_hex(trimmed)
}

#[derive(Debug, Clone)]
struct LxmdConfig {
    config_dir: PathBuf,
    rns_config_dir: Option<PathBuf>,
    identity_path: PathBuf,
    display_name: String,
    node_name: Option<String>,
    peer_announce_at_start: bool,
    peer_announce_interval_min: u64,
    peer_stamp_cost: Option<f64>,
    delivery_limit_kb: Option<f64>,
    enable_propagation_node: bool,
    auth_required: bool,
    node_announce_at_start: bool,
    node_announce_interval_min: u64,
    autopeer: bool,
    autopeer_maxdepth: u8,
    storage_limit_mb: f64,
    propagation_limit_kb: Option<f64>,
    sync_limit_kb: Option<f64>,
    stamp_cost: f64,
    stamp_flexibility: f64,
    peering_cost: f64,
    max_peering_cost: f64,
    max_peers: usize,
    from_static_only: bool,
    static_peers: Vec<Vec<u8>>,
    prioritise_destinations: Vec<Vec<u8>>,
    control_allowed: Vec<Vec<u8>>,
    loglevel: i32,
    service: bool,
}

impl LxmdConfig {
    fn from_args_and_config(args: &[String], config_obj: Option<&Config>, home: &str) -> Self {
        let config_dir = arg_value_flexible(args, "--config")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(format!("{home}/.lxmd")));
        let rns_config_dir = arg_value_flexible(args, "--rnsconfig").map(PathBuf::from);
        let identity_path = arg_value_flexible(args, "--identity")
            .map(PathBuf::from)
            .unwrap_or_else(|| config_dir.join("identity"));

        let mut cfg = LxmdConfig {
            config_dir,
            rns_config_dir,
            identity_path,
            display_name: "Anonymous Peer".to_string(),
            node_name: None,
            peer_announce_at_start: false,
            peer_announce_interval_min: 360,
            peer_stamp_cost: None,
            delivery_limit_kb: None,
            enable_propagation_node: false,
            auth_required: false,
            node_announce_at_start: true,
            node_announce_interval_min: 360,
            autopeer: true,
            autopeer_maxdepth: 4,
            storage_limit_mb: 500.0,
            propagation_limit_kb: None,
            sync_limit_kb: None,
            stamp_cost: LXMRouter::PROPAGATION_COST,
            stamp_flexibility: LXMRouter::PROPAGATION_COST_FLEX,
            peering_cost: LXMRouter::PEERING_COST,
            max_peering_cost: LXMRouter::MAX_PEERING_COST,
            max_peers: LXMRouter::MAX_PEERS,
            from_static_only: false,
            static_peers: Vec::new(),
            prioritise_destinations: Vec::new(),
            control_allowed: Vec::new(),
            loglevel: reticulum_rust::LOG_NOTICE,
            service: has_flag(args, "-s") || has_flag(args, "--service"),
        };

        // 1. Apply <config_dir>/config (Python LXMF 1.3.2 Config parity)
        if let Some(obj) = config_obj {
            if let Some(lxmf_sec) = obj.get_section("lxmf") {
                if let Some(name) = lxmf_sec.get("display_name") {
                    let trimmed = name.trim();
                    if !trimmed.is_empty() {
                        cfg.display_name = trimmed.to_string();
                    }
                }
                if let Some(v) = lxmf_sec.get_bool("announce_at_start") {
                    cfg.peer_announce_at_start = v;
                }
                if let Some(v) = lxmf_sec.get_int("announce_interval") {
                    if v > 0 {
                        cfg.peer_announce_interval_min = v as u64;
                    }
                }
                if let Some(v) = lxmf_sec.get_float("stamp_cost") {
                    if v.is_finite() {
                        cfg.peer_stamp_cost = Some(v.max(1.0));
                    }
                }
                if let Some(v) = lxmf_sec.get_float("delivery_transfer_max_accepted_size") {
                    if v.is_finite() && v > 0.0 {
                        cfg.delivery_limit_kb = Some(v);
                    }
                }
            }

            if let Some(prop_sec) = obj.get_section("propagation") {
                if let Some(v) = prop_sec.get_bool("enable_node") {
                    cfg.enable_propagation_node = v;
                }
                if let Some(name) = prop_sec.get("node_name") {
                    let trimmed = name.trim();
                    if !trimmed.is_empty() {
                        cfg.node_name = Some(trimmed.to_string());
                    }
                }
                if let Some(v) = prop_sec.get_bool("auth_required") {
                    cfg.auth_required = v;
                }
                if let Some(v) = prop_sec.get_bool("announce_at_start") {
                    cfg.node_announce_at_start = v;
                }
                if let Some(v) = prop_sec.get_int("announce_interval") {
                    if v > 0 {
                        cfg.node_announce_interval_min = v as u64;
                    }
                }
                if let Some(v) = prop_sec.get_bool("autopeer") {
                    cfg.autopeer = v;
                }
                if let Some(v) = prop_sec.get_int("autopeer_maxdepth") {
                    if v >= 0 {
                        cfg.autopeer_maxdepth = v.min(u8::MAX as i64) as u8;
                    }
                }
                if let Some(v) = prop_sec.get_float("message_storage_limit") {
                    if v.is_finite() && v >= 0.0 {
                        cfg.storage_limit_mb = v;
                    }
                }
                if let Some(v) = prop_sec.get_float("propagation_transfer_max_accepted_size") {
                    if v.is_finite() && v > 0.0 {
                        cfg.propagation_limit_kb = Some(v);
                    }
                }
                // LXMF 1.2+/1.3.x key name supersedes legacy propagation_transfer_max_accepted_size
                if let Some(v) = prop_sec.get_float("propagation_message_max_accepted_size") {
                    if v.is_finite() && v > 0.0 {
                        cfg.propagation_limit_kb = Some(v);
                    }
                }
                if let Some(v) = prop_sec.get_float("propagation_sync_max_accepted_size") {
                    if v.is_finite() && v > 0.0 {
                        cfg.sync_limit_kb = Some(v);
                    }
                }
                if let Some(v) = prop_sec.get_float("propagation_stamp_cost_target") {
                    if v.is_finite() && v >= 0.0 {
                        cfg.stamp_cost = v;
                    }
                }
                if let Some(v) = prop_sec.get_float("propagation_stamp_cost_flexibility") {
                    if v.is_finite() && v >= 0.0 {
                        cfg.stamp_flexibility = v;
                    }
                }
                if let Some(v) = prop_sec.get_float("peering_cost") {
                    if v.is_finite() && v >= 0.0 {
                        cfg.peering_cost = v;
                    }
                }
                if let Some(v) = prop_sec.get_float("remote_peering_cost_max") {
                    if v.is_finite() && v >= 0.0 {
                        cfg.max_peering_cost = v;
                    }
                }
                if let Some(v) = prop_sec.get_int("max_peers") {
                    if v >= 0 {
                        cfg.max_peers = v as usize;
                    }
                }
                if let Some(v) = prop_sec.get_bool("from_static_only") {
                    cfg.from_static_only = v;
                }
                if let Some(list) = prop_sec.get_list("static_peers") {
                    for hex in list {
                        if let Some(hash) = decode_hex_hash(&hex) {
                            cfg.static_peers.push(hash);
                        }
                    }
                }
                if let Some(list) = prop_sec.get_list("prioritise_destinations") {
                    for hex in list {
                        if let Some(hash) = decode_hex_hash(&hex) {
                            cfg.prioritise_destinations.push(hash);
                        }
                    }
                }
                if let Some(list) = prop_sec.get_list("control_allowed") {
                    for hex in list {
                        if let Some(hash) = decode_hex_hash(&hex) {
                            cfg.control_allowed.push(hash);
                        }
                    }
                }
            }

            if let Some(log_sec) = obj.get_section("logging") {
                if let Some(v) = log_sec.get_int("loglevel") {
                    cfg.loglevel = v.clamp(0, 7) as i32;
                }
            }
        }

        // Fallback: if no config file existed at all and no -p was explicitly omitted,
        // preserve legacy lxmd-rust behavior (propagation enabled by default when config absent).
        if config_obj.is_none() {
            cfg.enable_propagation_node = true;
        }

        // 2. Environment variable fallbacks (applied when CLI doesn't override)
        if cfg.node_name.is_none() {
            if let Ok(env_name) = env::var("LXMD_NODE_NAME") {
                if !env_name.trim().is_empty() {
                    cfg.node_name = Some(env_name);
                }
            }
        }
        if let Ok(v) = env::var("LXMD_ANNOUNCE_INTERVAL") {
            if let Ok(mins) = v.parse::<u64>() {
                if mins > 0 {
                    cfg.node_announce_interval_min = mins;
                }
            }
        }
        if let Ok(v) = env::var("LXMD_STORAGE_LIMIT_MB") {
            if let Ok(mb) = v.parse::<f64>() {
                if mb.is_finite() && mb >= 0.0 {
                    cfg.storage_limit_mb = mb;
                }
            }
        }

        // 3. Explicit CLI flag overrides (highest priority)
        if has_flag(args, "-p") || has_flag(args, "--propagation-node") {
            cfg.enable_propagation_node = true;
        }
        if let Some(name) = arg_value_flexible(args, "--name") {
            cfg.node_name = Some(name.clone());
            cfg.display_name = name;
        }
        if let Some(mins) = arg_value(args, "--announce-interval").and_then(|s| s.parse::<u64>().ok()) {
            if mins > 0 {
                cfg.node_announce_interval_min = mins;
            }
        }
        if has_flag(args, "--no-announce-at-start") {
            cfg.node_announce_at_start = false;
        } else if has_flag(args, "--announce-at-start") {
            cfg.node_announce_at_start = true;
        }
        if has_flag(args, "--no-autopeer") {
            cfg.autopeer = false;
        } else if has_flag(args, "--autopeer") {
            cfg.autopeer = true;
        }
        if let Some(v) = arg_value(args, "--autopeer-maxdepth").and_then(|s| s.parse::<u8>().ok()) {
            cfg.autopeer_maxdepth = v;
        }
        if let Some(v) = arg_value(args, "--storage-limit").and_then(|s| s.parse::<f64>().ok()) {
            if v.is_finite() && v >= 0.0 {
                cfg.storage_limit_mb = v;
            }
        }
        if let Some(v) = arg_value(args, "--stamp-cost").and_then(|s| s.parse::<f64>().ok()) {
            cfg.stamp_cost = v;
        }
        if let Some(v) = arg_value(args, "--stamp-flexibility").and_then(|s| s.parse::<f64>().ok()) {
            cfg.stamp_flexibility = v;
        }
        if let Some(v) = arg_value(args, "--peering-cost").and_then(|s| s.parse::<f64>().ok()) {
            cfg.peering_cost = v;
        }
        if let Some(v) = arg_value(args, "--max-peering-cost").and_then(|s| s.parse::<f64>().ok()) {
            cfg.max_peering_cost = v;
        }
        if let Some(v) = arg_value(args, "--max-peers").and_then(|s| s.parse::<usize>().ok()) {
            cfg.max_peers = v;
        }
        if has_flag(args, "--from-static-only") {
            cfg.from_static_only = true;
        }

        let mut i = 0;
        while i < args.len() {
            if args[i] == "--static-peer" {
                if let Some(hex) = args.get(i + 1) {
                    if let Some(hash) = decode_hex_hash(hex) {
                        cfg.static_peers.push(hash);
                    } else {
                        eprintln!("[warn] Invalid static peer hash: {}", hex);
                    }
                    i += 2;
                    continue;
                }
            }
            i += 1;
        }

        let verbose = args
            .iter()
            .filter(|a| a.as_str() == "-v" || a.as_str() == "--verbose")
            .count() as i32;
        let quiet = args
            .iter()
            .filter(|a| a.as_str() == "-q" || a.as_str() == "--quiet")
            .count() as i32;
        cfg.loglevel = (cfg.loglevel + verbose - quiet).clamp(0, 7);

        // If node_name is unset, inherit display_name (when non-default) for propagation announces
        if cfg.node_name.is_none() && cfg.display_name != "Anonymous Peer" {
            cfg.node_name = Some(cfg.display_name.clone());
        }

        cfg
    }
}

fn load_config_file(config_dir: &Path) -> Option<Config> {
    let cfg_path = config_dir.join("config");
    if !cfg_path.is_file() {
        return None;
    }
    match Config::from_file(&cfg_path) {
        Ok(obj) => Some(obj),
        Err(e) => {
            eprintln!("[warn] Failed to read {}: {e}", cfg_path.display());
            None
        }
    }
}

fn main() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();

    if has_flag(&args, "-h") || has_flag(&args, "--help") {
        print_help();
        return Ok(());
    }
    if has_flag(&args, "-V") || has_flag(&args, "--version") {
        println!("lxmd {} (lxmf-rust {CRATE_VERSION})", lxmf_rust::version::VERSION);
        return Ok(());
    }

    let home = env::var("HOME").unwrap_or_else(|_| "/root".to_string());
    let preliminary_config_dir = arg_value_flexible(&args, "--config")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("{home}/.lxmd")));
    let config_obj = load_config_file(&preliminary_config_dir);
    let cfg = LxmdConfig::from_args_and_config(&args, config_obj.as_ref(), &home);

    if cfg.service {
        let logfile = cfg.config_dir.join("logfile");
        reticulum_rust::set_logdest(reticulum_rust::LOG_FILE);
        reticulum_rust::set_logfile(logfile.to_string_lossy().to_string());
    }
    reticulum_rust::set_loglevel(cfg.loglevel);

    // ── Signal handling ─────────────────────────────────────────────
    let interrupted = Arc::new(AtomicBool::new(false));
    {
        let flag = Arc::clone(&interrupted);
        ctrlc::set_handler(move || {
            flag.store(true, Ordering::Relaxed);
        })
        .map_err(|e| format!("Failed to set Ctrl-C handler: {e}"))?;
    }

    // ── Banner ──────────────────────────────────────────────────────
    let banner_name = cfg
        .node_name
        .as_deref()
        .unwrap_or(cfg.display_name.as_str());
    eprintln!("┌──────────────────────────────────────────────────────┐");
    eprintln!(
        "│  lxmd {} (lxmf-rust v{CRATE_VERSION})                         │",
        lxmf_rust::version::VERSION
    );
    eprintln!("├──────────────────────────────────────────────────────┤");
    eprintln!("│  Config dir     : {:<34}│", cfg.config_dir.display());
    if let Some(ref rns) = cfg.rns_config_dir {
        eprintln!("│  RNS config     : {:<34}│", rns.display());
    }
    eprintln!("│  Node name      : {:<34}│", banner_name);
    eprintln!(
        "│  Propagation    : {:<34}│",
        if cfg.enable_propagation_node { "enabled" } else { "disabled" }
    );
    eprintln!(
        "│  Stamp cost     : {} (flex {}, peering {}, max {})",
        cfg.stamp_cost, cfg.stamp_flexibility, cfg.peering_cost, cfg.max_peering_cost
    );
    eprintln!("│  Storage limit  : {:<4} MB                           │", cfg.storage_limit_mb);
    eprintln!(
        "│  Auto-peer      : {:<34}│",
        if cfg.autopeer {
            format!("yes (maxdepth={}, max={})", cfg.autopeer_maxdepth, cfg.max_peers)
        } else {
            "no".to_string()
        }
    );
    eprintln!("│  Static peers   : {:<34}│", cfg.static_peers.len());
    eprintln!("└──────────────────────────────────────────────────────┘");

    // ── Storage directories ─────────────────────────────────────────
    if let Err(e) = fs::create_dir_all(&cfg.config_dir) {
        if !cfg.config_dir.is_dir() {
            return Err(format!("Cannot create config dir {}: {e}", cfg.config_dir.display()));
        }
    }
    let storage_dir = cfg.config_dir.join("storage");
    if let Err(e) = fs::create_dir_all(&storage_dir) {
        if !storage_dir.is_dir() {
            return Err(format!("Cannot create storage dir {}: {e}", storage_dir.display()));
        }
    }

    // ── Initialise Reticulum ────────────────────────────────────────
    eprintln!("[lxmd] Initialising Reticulum...");
    Reticulum::init(
        cfg.rns_config_dir.clone(),
        Some(cfg.loglevel),
        None,
        None,
        false,
        None,
    )?;
    if cfg.service {
        let logfile = cfg.config_dir.join("logfile");
        reticulum_rust::set_logdest(reticulum_rust::LOG_FILE);
        reticulum_rust::set_logfile(logfile.to_string_lossy().to_string());
    }
    eprintln!("[lxmd] Reticulum ready");

    // ── Identity ────────────────────────────────────────────────────
    let identity = if cfg.identity_path.exists() {
        eprintln!("[lxmd] Loading identity from {}", cfg.identity_path.display());
        Identity::from_file(&cfg.identity_path)?
    } else {
        eprintln!("[lxmd] Creating new identity...");
        let id = Identity::new(true);
        id.to_file(&cfg.identity_path)?;
        eprintln!("[lxmd] Saved new identity to {}", cfg.identity_path.display());
        id
    };

    let id_hash = identity.hash.clone().unwrap_or_default();
    eprintln!("[lxmd] Identity hash: {}", to_hex(&id_hash));

    // ── LXMF Router ─────────────────────────────────────────────────
    eprintln!("[lxmd] Creating LXMF Router...");
    let router = LXMRouter::new(
        Some(identity.clone()),
        storage_dir.to_string_lossy().to_string(),
        Some(cfg.autopeer),
        Some(cfg.autopeer_maxdepth),
        cfg.propagation_limit_kb,
        cfg.delivery_limit_kb,
        cfg.sync_limit_kb,
        false,
        false,
        cfg.static_peers.clone(),
        Some(cfg.max_peers),
        cfg.from_static_only,
        LXMRouter::PR_ALL_MESSAGES as u8,
        cfg.stamp_cost,
        cfg.stamp_flexibility,
        cfg.peering_cost,
        cfg.max_peering_cost,
        cfg.node_name.clone(),
    )?;

    // ── Register delivery identity ──────────────────────────────────
    let delivery_dest_hash = {
        let mut guard = router.lock().map_err(|_| "Router lock poisoned")?;
        let dest = guard.register_delivery_identity(
            identity.clone(),
            Some(cfg.display_name.clone()),
            cfg.peer_stamp_cost,
        )?;
        dest.hash.clone()
    };

    // ── Storage limit & propagation options ─────────────────────────
    {
        let mut guard = router.lock().map_err(|_| "Router lock poisoned")?;
        let limit_kb = (cfg.storage_limit_mb * 1000.0).round() as u64;
        guard.set_message_storage_limit(Some(limit_kb), None, None)?;
        if cfg.auth_required {
            guard.set_authentication(true);
        }
        for dest_hash in &cfg.prioritise_destinations {
            guard.prioritise(dest_hash.clone());
        }
    }

    // ── Enable propagation node if requested ────────────────────────
    if cfg.enable_propagation_node {
        eprintln!("[lxmd] Enabling propagation node...");
        let mut guard = router.lock().map_err(|_| "Router lock poisoned")?;
        guard.enable_propagation()?;
        // Allow local identity + any configured control_allowed identities to query control
        if !id_hash.is_empty() {
            guard.allow_control(id_hash.clone());
        }
        for allowed in &cfg.control_allowed {
            guard.allow_control(allowed.clone());
        }
        let prop_hash = guard.propagation_destination.hash.clone();
        eprintln!("[lxmd] Propagation node active: {}", to_hex(&prop_hash));
    }

    // ── Initial announces ───────────────────────────────────────────
    if cfg.peer_announce_at_start || (cfg.enable_propagation_node && cfg.node_announce_at_start) {
        thread::sleep(Duration::from_secs(3));
        let mut guard = router.lock().map_err(|_| "Router lock poisoned")?;
        if cfg.peer_announce_at_start {
            guard.announce(&delivery_dest_hash, None);
            eprintln!("[lxmd] Announced delivery destination: {}", to_hex(&delivery_dest_hash));
        }
        if cfg.enable_propagation_node && cfg.node_announce_at_start {
            guard.announce_propagation_node();
            eprintln!("[lxmd] Announced propagation node");
        }
    }

    let node_announce_interval = Duration::from_secs(cfg.node_announce_interval_min * 60);
    let peer_announce_interval = Duration::from_secs(cfg.peer_announce_interval_min * 60);
    let mut last_node_announce = Instant::now();
    let mut last_peer_announce = Instant::now();

    eprintln!("[lxmd] Node running. Press Ctrl-C to stop.");

    // ── Main loop ───────────────────────────────────────────────────
    let startup = Instant::now();
    loop {
        if interrupted.load(Ordering::Relaxed) {
            eprintln!("\n[lxmd] Shutting down...");
            eprintln!(
                "[lxmd] Uptime: {:.1} hours",
                startup.elapsed().as_secs_f64() / 3600.0
            );
            return Ok(());
        }

        if cfg.enable_propagation_node && last_node_announce.elapsed() >= node_announce_interval {
            if let Ok(guard) = router.lock() {
                guard.announce_propagation_node();
                eprintln!(
                    "[lxmd] Re-announced propagation node (interval={}m)",
                    cfg.node_announce_interval_min
                );
            }
            last_node_announce = Instant::now();
        }

        if last_peer_announce.elapsed() >= peer_announce_interval {
            if let Ok(mut guard) = router.lock() {
                guard.announce(&delivery_dest_hash, None);
            }
            last_peer_announce = Instant::now();
        }

        thread::sleep(Duration::from_millis(500));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RETIGATE_LXMD_CONFIG: &str = r#"
[lxmf]
  display_name = RNS LXMF Relay
  announce_at_start = yes
  announce_interval = 360

[propagation]
  enable_node = yes
  announce_at_start = yes
  announce_interval = 360
  message_storage_limit = 64
  propagation_message_max_accepted_size = 128
  propagation_sync_max_accepted_size = 512
  autopeer = yes
  autopeer_maxdepth = 0
  max_peers = 7
  remote_peering_cost_max = 18

[logging]
  loglevel = 4
"#;

    #[test]
    fn parses_retigate_lxmd_config_and_dash_p_flag() {
        let obj = Config::from_str(RETIGATE_LXMD_CONFIG);
        let args = vec![
            "lxmd".to_string(),
            "-p".to_string(),
            "--config".to_string(),
            "/tmp/test-lxmd".to_string(),
        ];
        let cfg = LxmdConfig::from_args_and_config(&args, Some(&obj), "/home/pi");

        assert_eq!(cfg.config_dir, PathBuf::from("/tmp/test-lxmd"));
        assert_eq!(cfg.display_name, "RNS LXMF Relay");
        assert_eq!(cfg.node_name.as_deref(), Some("RNS LXMF Relay"));
        assert!(cfg.peer_announce_at_start);
        assert_eq!(cfg.peer_announce_interval_min, 360);
        assert!(cfg.enable_propagation_node);
        assert!(cfg.node_announce_at_start);
        assert_eq!(cfg.node_announce_interval_min, 360);
        assert!((cfg.storage_limit_mb - 64.0).abs() < 1e-6);
        assert_eq!(cfg.propagation_limit_kb, Some(128.0));
        assert_eq!(cfg.sync_limit_kb, Some(512.0));
        assert!(cfg.autopeer);
        assert_eq!(cfg.autopeer_maxdepth, 0);
        assert_eq!(cfg.max_peers, 7);
        assert!((cfg.max_peering_cost - 18.0).abs() < 1e-6);
        assert_eq!(cfg.loglevel, 4);
    }

    #[test]
    fn dash_p_overrides_enable_node_no_and_cli_overrides_config() {
        let raw = r#"
[propagation]
  enable_node = no
  node_name = ConfigNode
  message_storage_limit = 128
  autopeer = yes
  autopeer_maxdepth = 2
  max_peers = 10
  propagation_stamp_cost_target = 16.5
  static_peers = 0102030405060708090a0b0c0d0e0f10
  control_allowed = a1a2a3a4a5a6a7a8a9aaabacadaeafb0
"#;
        let obj = Config::from_str(raw);

        // Without -p: enable_node = no is respected
        let args_no_p = vec!["lxmd".to_string()];
        let cfg_no_p = LxmdConfig::from_args_and_config(&args_no_p, Some(&obj), "/home/pi");
        assert!(!cfg_no_p.enable_propagation_node);
        assert_eq!(cfg_no_p.node_name.as_deref(), Some("ConfigNode"));
        assert!((cfg_no_p.stamp_cost - 16.5).abs() < 1e-6);
        assert_eq!(cfg_no_p.static_peers.len(), 1);
        assert_eq!(cfg_no_p.control_allowed.len(), 1);

        // With -p and CLI overrides: CLI wins over config file
        let args_cli = vec![
            "lxmd".to_string(),
            "-p".to_string(),
            "--no-autopeer".to_string(),
            "--max-peers".to_string(),
            "3".to_string(),
            "--storage-limit".to_string(),
            "32".to_string(),
            "--name".to_string(),
            "OverrideNode".to_string(),
        ];
        let cfg_cli = LxmdConfig::from_args_and_config(&args_cli, Some(&obj), "/home/pi");
        assert!(cfg_cli.enable_propagation_node);
        assert!(!cfg_cli.autopeer);
        assert_eq!(cfg_cli.max_peers, 3);
        assert!((cfg_cli.storage_limit_mb - 32.0).abs() < 1e-6);
        assert_eq!(cfg_cli.node_name.as_deref(), Some("OverrideNode"));
    }
}
