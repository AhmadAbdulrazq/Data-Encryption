#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#![recursion_limit = "256"]

pub mod enc_coin;
mod nebula;
pub mod zeroone;

use enc_coin::{Chain, Tx, Wallet};
use nebula::{DesConfig, NebulaEngine};
use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::collections::VecDeque;
use std::net::{TcpListener, TcpStream};
use std::net::UdpSocket;
use std::path::PathBuf;
use std::process::Command;
#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use tao::{
    event::{Event, WindowEvent},
    event_loop::{ControlFlow, EventLoopBuilder},
    window::WindowBuilder,
};
use tray_icon::{
    menu::{Menu, MenuEvent, MenuItem},
    Icon, TrayIconBuilder,
};
use wry::WebViewBuilder;

struct AppState {
    chain: Chain,
    wallet: Wallet,
    nebula: NebulaEngine,
    seed_peers: Vec<String>,
    tx_nonce: u64,
    vault_msg: String,
    scan_msg: String,
    chain_msg: String,
    wallet_msg: String,
    miner_running: Arc<AtomicBool>,
    miner_cancel: Arc<AtomicBool>,
    miner_tx: Option<mpsc::Sender<Chain>>,
    hash_rate: u64,
    hash_attempts: u64,
    miner_status: String,
    miner_preset: String,
    miner_worker_cap: usize,
    miner_workers: usize,
    gaming_mode: bool,
    decoy_enabled: bool,
    chaff_enabled: bool,
    auto_detect_games: bool,
    cpu_overhead: f64,
    ram_overhead_mb: f64,
    decoy_running: Arc<AtomicBool>,
    chaff_running: Arc<AtomicBool>,
    decoy_started: Arc<AtomicBool>,
    proxy_port: Arc<AtomicU64>,
    proxy_started: Arc<AtomicBool>,
    rpc_status: String,
    p2p_status: String,
}
fn ban_peer(ip: &str) {
    let mut banned = fs::read_to_string(nebula::runtime_path("enc_banned_peers.json"))
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
        .unwrap_or_default();
    if !banned.contains(&ip.to_string()) {
        banned.push(ip.to_string());
        banned.sort();
        banned.dedup();
        if let Ok(json) = serde_json::to_string_pretty(&banned) {
            let _ = fs::write(nebula::runtime_path("enc_banned_peers.json"), json);
        }
    }
}

impl AppState {
    fn snapshot(&self) -> Value {
        json!({
            "address": self.wallet.address,
            "mnemonic": self.wallet.mnemonic,
            "wallet_address": self.wallet.address,
            "recovery_seed": self.wallet.mnemonic,
            "balance_bits": self.chain.balance_of(&self.wallet.address),
            "minted_bits": self.chain.minted_bits,
            "burned_bits": self.chain.burned_bits,
            "height": self.chain.blocks.len().saturating_sub(1),
            "bounties": self.chain.bounties,
            "blocked_trackers": self.nebula.blocked_trackers,
            "blocked_tracker_hits": self.nebula.tracker_hits_today,
            "total_checked": self.nebula.total_checked,
            "last_blocked_domain": self.nebula.last_blocked_domain,
            "last_blocked_category": self.nebula.last_blocked_category,
            "shield_status": self.nebula.shield_status,
            "recent_decisions": self.nebula.blocked_log.iter().rev().take(30).collect::<Vec<_>>(),
            "decoy_responses_sent": self.nebula.decoy_traps,
            "blocked_intrusions": self.nebula.blocked_intrusions,
            "decoy_traps": self.nebula.decoy_traps,
            "active_peers": self.nebula.active_peers,
            "candles": self.nebula.candles,
            "events": self.nebula.recent_events,
            "cfg": self.nebula.cfg,
            "full_shield_enabled": self.nebula.full_shield_enabled,
            "full_shield_msg": self.nebula.full_shield_msg,
            "vault_msg": self.vault_msg,
            "scan_msg": self.scan_msg,
            "chain_msg": self.chain_msg,
            "wallet_msg": self.wallet_msg,
            "miner_running": self.miner_running.load(Ordering::Relaxed),
            "miner_status": self.miner_status,
            "miner_preset": self.miner_preset,
            "miner_worker_cap": self.miner_worker_cap,
            "miner_workers": self.miner_workers,
            "max_worker_cap": hardware_worker_limit(),
            "hash_rate": self.hash_rate,
            "hash_attempts": self.hash_attempts,
            "difficulty": self.chain.difficulty_bits,
            "gaming_mode": self.gaming_mode,
            "decoy_enabled": self.decoy_enabled,
            "chaff_enabled": self.chaff_enabled,
            "auto_detect_games": self.auto_detect_games,
            "cpu_overhead": self.cpu_overhead,
            "ram_overhead_mb": self.ram_overhead_mb,
            "proxy_port": self.proxy_port.load(Ordering::Relaxed),
            "rpc_status": self.rpc_status,
            "p2p_status": self.p2p_status,
            "decoy_enabled": self.decoy_enabled,
            "chaff_enabled": self.chaff_enabled,
            "blocklist_count": self.nebula.blocklist_count,
            "tracker_hits_today": self.nebula.tracker_hits_today,
            "active_connections": self.nebula.active_connections,
        })
    }
}

fn hardware_worker_limit() -> usize {
    std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .clamp(1, 8)
}

fn preset_worker_count(preset: &str, cap: usize) -> usize {
    let hardware = hardware_worker_limit();
    let cap = cap.clamp(1, hardware);
    match preset {
        "low" => 1,
        "max" => hardware.min(cap),
        "manual" => cap,
        _ => (hardware / 2).max(1).min(cap),
    }
}

fn build_tray_icon() -> Icon {
    let mut rgba = Vec::with_capacity(16 * 16 * 4);
    for y in 0..16 {
        for x in 0..16 {
            let border = x == 0 || y == 0 || x == 15 || y == 15 || (x > 4 && x < 11 && y > 4 && y < 11);
            let c = if border { 255 } else { 0 };
            rgba.extend_from_slice(&[c, c, c, 255]);
        }
    }
    Icon::from_rgba(rgba, 16, 16).expect("TRAY_ICON_ERR")
}

fn start_rpc_server(state: Arc<Mutex<AppState>>) {
    std::thread::spawn(move || {
        let listener = match TcpListener::bind("127.0.0.1:9332") {
            Ok(listener) => listener,
            Err(error) => {
                if let Ok(mut app) = state.lock() { app.rpc_status = format!("unavailable: {}", error); }
                return;
            }
        };
        if let Ok(mut app) = state.lock() { app.rpc_status = "listening on 127.0.0.1:9332".into(); }
        serve_limited(listener, state, 32, handle_rpc_conn);
    });
}

struct ConnectionGuard(Arc<std::sync::atomic::AtomicUsize>);
impl Drop for ConnectionGuard {
    fn drop(&mut self) { self.0.fetch_sub(1, Ordering::AcqRel); }
}

fn serve_limited(
    listener: TcpListener,
    state: Arc<Mutex<AppState>>,
    max_connections: usize,
    handler: fn(TcpStream, Arc<Mutex<AppState>>),
) {
    let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    for stream in listener.incoming().flatten() {
        if active.try_update(Ordering::AcqRel, Ordering::Acquire, |n| (n < max_connections).then_some(n + 1)).is_err() {
            continue;
        }
        let active = Arc::clone(&active);
        let state = Arc::clone(&state);
        std::thread::spawn(move || {
            let _guard = ConnectionGuard(active);
            handler(stream, state);
        });
    }
}

fn load_peers() -> Vec<String> {
    let mut peers = fs::read_to_string(nebula::runtime_path("enc_peers.json"))
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
        .unwrap_or_default();
    if let Ok(env) = std::env::var("ENC_SEEDS") {
        peers.extend(
            env.split(',')
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(String::from),
        );
    }
    peers.sort();
    peers.dedup();
    let banned = fs::read_to_string(nebula::runtime_path("enc_banned_peers.json"))
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
        .unwrap_or_default();
    peers.retain(|peer| {
        peer.parse::<std::net::SocketAddr>()
            .map(|addr| !banned.contains(&addr.ip().to_string()))
            .unwrap_or(true)
    });
    if peers.is_empty() {
        peers.push("127.0.0.1:9333".into());
    }
    peers
}

fn persist_peers(peers: &[String]) {
    if let Ok(json) = serde_json::to_string_pretty(peers) {
        let _ = fs::write(nebula::runtime_path("enc_peers.json"), json);
    }
}

fn start_p2p_server(state: Arc<Mutex<AppState>>) {
    std::thread::spawn(move || {
        let listener = match TcpListener::bind("0.0.0.0:9333") {
            Ok(listener) => listener,
            Err(error) => {
                if let Ok(mut app) = state.lock() { app.p2p_status = format!("unavailable: {}", error); }
                return;
            }
        };
        if let Ok(mut app) = state.lock() { app.p2p_status = "listening on 0.0.0.0:9333".into(); }
        serve_limited(listener, state, 64, handle_p2p_conn);
    });
}

fn handle_p2p_conn(mut stream: TcpStream, state: Arc<Mutex<AppState>>) {
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(3)));
    let peer_ip = stream.peer_addr().map(|a| a.ip().to_string()).unwrap_or_default();
    let Ok(cloned) = stream.try_clone() else { return; };
    let reader = BufReader::new(cloned);
    let mut line = String::new();
    if reader.take(1_048_577).read_line(&mut line).is_err() || line.len() > 1_048_576 {
        return;
    }
    let Ok(req) = serde_json::from_str::<Value>(line.trim()) else {
        if !peer_ip.is_empty() {
            ban_peer(&peer_ip);
        }
        return;
    };
    let cmd = req.get("cmd").and_then(|v| v.as_str()).unwrap_or("");
    match cmd {
        "GET_PEERS" => {
            let peers = state.lock().unwrap().seed_peers.clone();
            let reply = json!({"cmd":"PEERS","peers":peers}).to_string();
            let _ = stream.write_all(format!("{}\n", reply).as_bytes());
        }
        "PEERS" => {
            if let Some(peers) = req.get("peers").and_then(|v| v.as_array()) {
                let mut incoming = Vec::new();
                for peer in peers.iter().take(256) {
                    if let Some(p) = peer.as_str().filter(|p| p.len() <= 256 && p.parse::<std::net::SocketAddr>().is_ok()) {
                        incoming.push(p.to_string());
                    }
                }
                let mut s = state.lock().unwrap();
                s.seed_peers.extend(incoming);
                s.seed_peers.sort();
                s.seed_peers.dedup();
                let peers = s.seed_peers.clone();
                drop(s);
                persist_peers(&peers);
            } else {
                ban_peer(&peer_ip);
            }
        }
        "GET_CHAIN" => {
            let blocks = state.lock().unwrap().chain.blocks.clone();
            let reply = json!({"cmd":"CHAIN","blocks":blocks}).to_string();
            let _ = stream.write_all(format!("{}\n", reply).as_bytes());
        }
        "CHAIN" => {
            if let Some(blocks) = req.get("blocks").cloned().and_then(|v| serde_json::from_value::<Vec<enc_coin::Block>>(v).ok()) {
                let peer_count = state.lock().unwrap().seed_peers.len();
                let mut s = state.lock().unwrap();
                if !enc_coin::Chain::verify_chain_with_peers(&blocks, peer_count) {
                    drop(s);
                    ban_peer(&peer_ip);
                } else if s.chain.handle_chain_message(blocks, peer_count) {
                    let save_chain = s.chain.clone();
                    drop(s);
                    std::thread::spawn(move || {
                        let _ = save_chain.save_to_path(&nebula::runtime_path("enc_ledger.json"));
                    });
                }
            } else {
                ban_peer(&peer_ip);
            }
        }
        "TX" => {
            if let Some(tx) = req.get("tx").cloned().and_then(|v| serde_json::from_value::<Tx>(v).ok()) {
                let mut s = state.lock().unwrap();
                if s.chain.submit_tx(tx).is_ok() {
                    let save_chain = s.chain.clone();
                    drop(s);
                    std::thread::spawn(move || {
                        let _ = save_chain.save_to_path(&nebula::runtime_path("enc_ledger.json"));
                    });
                } else {
                    drop(s);
                    ban_peer(&peer_ip);
                }
            } else {
                ban_peer(&peer_ip);
            }
        }
        "BLOCK" => {
            if let Some(block) = req.get("block").cloned().and_then(|v| serde_json::from_value::<enc_coin::Block>(v).ok()) {
                let mut s = state.lock().unwrap();
                let mut candidate = s.chain.blocks.clone();
                if let Some(prev) = candidate.last() {
                    if block.header.index == prev.header.index + 1
                        && block.header.prev_hash == prev.hash
                    {
                        candidate.push(block);
                        let peer_count = s.seed_peers.len();
                        if s.chain.adopt_longest_chain_with_peers(candidate, peer_count) {
                            let save_chain = s.chain.clone();
                            drop(s);
                            std::thread::spawn(move || {
                                let _ = save_chain.save_to_path(&nebula::runtime_path("enc_ledger.json"));
                            });
                        } else {
                            drop(s);
                            ban_peer(&peer_ip);
                        }
                    }
                }
            } else {
                ban_peer(&peer_ip);
            }
        }
        _ => ban_peer(&peer_ip),
    }
}

fn broadcast_to_peers(state: Arc<Mutex<AppState>>, message: String) {
    std::thread::spawn(move || {
        let peers = state.lock().unwrap().seed_peers.clone();
        for peer in peers {
            if let Ok(mut stream) = TcpStream::connect_timeout(
                &peer.parse().unwrap_or_else(|_| "127.0.0.1:9333".parse().unwrap()),
                std::time::Duration::from_millis(300),
            ) {
                let _ = stream.write_all(format!("{}\n", message).as_bytes());
            }
        }
    });
}

fn start_outbound_peers(state: Arc<Mutex<AppState>>) {
    std::thread::spawn(move || {
        let peers = state.lock().unwrap().seed_peers.clone();
        for peer in peers {
            let Ok(mut stream) = TcpStream::connect_timeout(
                &peer.parse().unwrap_or_else(|_| "127.0.0.1:9333".parse().unwrap()),
                std::time::Duration::from_millis(300),
            ) else { continue };
            let _ = stream.write_all(b"{\"cmd\":\"GET_PEERS\"}\n");
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            if reader.read_line(&mut line).is_err() {
                continue;
            }

            let Ok(reply) = serde_json::from_str::<Value>(line.trim()) else { continue };
            if let Some(incoming) = reply.get("peers").and_then(|v| v.as_array()) {
                let mut s = state.lock().unwrap();
                for peer in incoming {
                    if let Some(p) = peer.as_str() {
                        s.seed_peers.push(p.to_string());
                    }

                }

                s.seed_peers.sort();
                s.seed_peers.dedup();
                let peers = s.seed_peers.clone();
                drop(s);
                persist_peers(&peers);
            }
            request_chain_from_peer(&peer, Arc::clone(&state));
        }
    });
}

fn blocklist_domains() -> &'static std::sync::RwLock<std::collections::HashSet<String>> {
    nebula::tracker_rules()
}

fn normalize_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn domain_category(domain: &str) -> Option<&'static str> {
    let domain = normalize_domain(domain);
    if domain.is_empty() || domain_is_allowlisted(&domain) {
        return None;
    }
    let set = blocklist_domains().read().unwrap();
    let labels: Vec<&str> = domain.split('.').collect();
    let listed = (0..labels.len()).any(|i| set.contains(&labels[i..].join(".")));
    drop(set);
    if !listed && !["telemetry.", "analytics.", "metrics.", "tracking.", "pixel.", "adservice.", "beacon.", "crashlytics.", "events.data.", "vortex.data.", "stats.", "log-ingestion.", "log.ingestion."]
        .iter().any(|pattern| domain.contains(pattern)) {
        return None;
    }
    let lower = domain.as_str();
    Some(if ["ads.", "ad.", "doubleclick", "adservice", "pubads", "googleadservices", "adsrvr"].iter().any(|p| lower.contains(p)) { "ad" }
        else if ["telemetry", "crash", "diagnostic", "events.data", "vortex.data", "metrics"].iter().any(|p| lower.contains(p)) { "telemetry" }
        else { "tracker" })
}

fn domain_is_allowlisted(domain: &str) -> bool {
    nebula::tracker_allowlist().iter().any(|allowed| domain == *allowed || domain.ends_with(&format!(".{}", allowed)))
}

fn check_domain(state: &Arc<Mutex<AppState>>, domain: &str) -> bool {
    let normalized = normalize_domain(domain);
    let allowlisted = domain_is_allowlisted(&normalized);
    let category = if allowlisted { None } else { domain_category(&normalized) };
    let mut s = state.lock().unwrap();
    s.nebula.total_checked = s.nebula.total_checked.saturating_add(1);
    let blocked = category.is_some() && s.nebula.full_shield_enabled;
    let decision = if allowlisted { "ALLOWLISTED" } else if blocked { "BLOCKED" } else { "ALLOWED/DIRECT" };
    let category_name = category.unwrap_or(if allowlisted { "critical" } else { "normal" });
    let reason = if allowlisted {
        "critical domain allowlist"
    } else if blocked {
        "exact in-memory tracker rule or category heuristic"
    } else if category.is_some() {
        "shield disabled"
    } else {
        "not present in exact in-memory rules (including PAC Bloom false positives)"
    };
    if s.nebula.blocked_log.len() >= 1000 { s.nebula.blocked_log.pop_front(); }
    s.nebula.blocked_log.push_back(nebula::BlockedEvent {
        ts: nebula::now_secs(), domain: normalized.clone(), decision: decision.into(),
        category: category_name.into(), reason: reason.into(),
    });
    if !blocked { return false; }
    s.nebula.tracker_hits_today = s.nebula.tracker_hits_today.saturating_add(1);
    s.nebula.blocked_trackers = s.nebula.blocked_trackers.saturating_add(1);
    s.nebula.last_blocked_domain = Some(normalized.clone());
    let category = category.unwrap_or("tracker");
    s.nebula.last_blocked_category = Some(category.to_string());
    s.nebula.decoy_traps = s.nebula.decoy_traps.saturating_add(1);
    s.nebula.push_candle(-12, false, &format!("BLOCKED {}: {}", category.to_ascii_uppercase(), normalized));
    s.nebula.recent_events.push_front(format!("BLOCKED {}: {}", category.to_ascii_uppercase(), normalized));
    if s.nebula.recent_events.len() > 40 {
        s.nebula.recent_events.pop_back();
    }
    true
}

fn build_tracker_pac(proxy_port: u16) -> String {
    static CACHE: std::sync::OnceLock<Mutex<Option<(u64, u16, String)>>> = std::sync::OnceLock::new();
    let version = nebula::tracker_rules_version();
    let cache = CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(cached) = cache.lock() {
        if let Some((cached_version, cached_port, script)) = cached.as_ref() {
            if *cached_version == version && *cached_port == proxy_port { return script.clone(); }
        }
    }

    let rules = blocklist_domains().read().map(|rules| rules.clone()).unwrap_or_default();
    let bit_count = rules.len().saturating_mul(20).max(8);
    let mut bits = vec![0u8; bit_count.div_ceil(8)];
    for domain in &rules {
        let first = bloom_hash(domain.as_bytes(), 0x811c9dc5);
        let second = bloom_hash(domain.as_bytes(), 0x9e3779b9) | 1;
        for i in 0..14u32 {
            let index = first.wrapping_add(i.wrapping_mul(second)) as usize % bit_count;
            bits[index >> 3] |= 1 << (index & 7);
        }
    }
    let encoded = base64_encode(&bits);
    let allowlist = serde_json::to_string(&nebula::tracker_allowlist().iter().copied().collect::<Vec<_>>()).unwrap_or_else(|_| "[]".into());
    let script = format!(r#"var b="{encoded}",m={bit_count},t="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
function f(s,z){{var h=z>>>0;for(var i=0;i<s.length;i++)h=Math.imul(h^s.charCodeAt(i),16777619)>>>0;return h>>>0;}}
function c(i){{var v=t.indexOf(b.charAt(i));return v<0?0:v;}}
function has(s){{var a=f(s,2166136261),d=f(s,2654435769)|1;for(var i=0;i<14;i++){{var x=(a+Math.imul(i,d))>>>0,p=(x>>>3),q=(p/3|0)*4,r=p%3,v=(c(q)<<18)|(c(q+1)<<12)|(c(q+2)<<6)|c(q+3),n=r===0?(v>>>16)&255:r===1?(v>>>8)&255:v&255;if((n&(1<<(x&7)))===0)return false;}}return true;}}
function hit(h){{var p=h.split(".");for(var i=0;i<p.length;i++)if(has(p.slice(i).join(".")))return true;return false;}}
function suf(h,d){{return h===d||(h.length>d.length&&h.substr(h.length-d.length-1)==="."+d);}}
function FindProxyForURL(url,host){{host=host.toLowerCase().replace(/\.+$/,"");if(host==="localhost"||host==="127.0.0.1"||host==="::1"||isPlainHostName(host))return "DIRECT";var a={allowlist};for(var j=0;j<a.length;j++)if(suf(host,a[j]))return "DIRECT";if(hit(host)||/^(telemetry|analytics|metrics|tracking|pixel|adservice|beacon|crashlytics|stats|log-ingestion)\./i.test(host)||/^(events\.data|vortex\.data)\./i.test(host))return "PROXY 127.0.0.1:{proxy_port}";return "DIRECT";}}
"#);
    if let Ok(mut cached) = cache.lock() { *cached = Some((version, proxy_port, script.clone())); }
    script
}

fn bloom_hash(bytes: &[u8], seed: u32) -> u32 {
    bytes.iter().fold(seed, |hash, byte| (hash ^ u32::from(*byte)).wrapping_mul(16_777_619))
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let a = chunk[0];
        let b = *chunk.get(1).unwrap_or(&0);
        let c = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(a >> 2) as usize] as char);
        out.push(TABLE[(((a & 3) << 4) | (b >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[(((b & 15) << 2) | (c >> 6)) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(c & 63) as usize] as char } else { '=' });
    }
    out
}

#[cfg(test)]
mod shield_tests {
    use super::*;

    #[test]
    fn domain_matching_normalizes_suffixes_and_allowlists_critical_hosts() {
        blocklist_domains().write().unwrap().insert("unit-tracker.invalid".into());
        assert_eq!(domain_category("UNIT-TRACKER.INVALID."), Some("tracker"));
        assert_eq!(domain_category("img.unit-tracker.invalid"), Some("tracker"));
        assert_eq!(domain_category("child.accounts.google.com"), None);
        assert_eq!(domain_category("ordinary.example.org"), None);
    }

    #[test]
    fn pac_keeps_normal_hosts_direct_and_routes_candidates_to_sinkhole() {
        let pac = build_tracker_pac(9123);
        assert!(pac.contains("PROXY 127.0.0.1:9123"));
        assert!(pac.contains("return \"DIRECT\""));
        assert!(pac.contains("function hit(h)"));
        assert!(!pac.contains("PROXY 127.0.0.1:9123; DIRECT"));
    }

    #[test]
    fn pac_base64_bitset_encoding_is_stable() {
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
    }
}

fn relay(mut left: TcpStream, mut right: TcpStream) {
    let mut left_read = left.try_clone().unwrap();
    let mut right_write = right.try_clone().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 8192];
        while let Ok(n) = left_read.read(&mut buf) {
            if n == 0 || right_write.write_all(&buf[..n]).is_err() {
                break;
            }
        }
    });
    let mut buf = [0u8; 8192];
    while let Ok(n) = right.read(&mut buf) {
        if n == 0 || left.write_all(&buf[..n]).is_err() {
            break;
        }
    }
}

fn handle_sinkhole_conn(mut stream: TcpStream, state: Arc<Mutex<AppState>>) {
    let mut buf = [0u8; 8192];
    let mut request = Vec::new();
    while request.len() < buf.len() {
        let Ok(n) = stream.read(&mut buf) else { return };
        if n == 0 {
            return;
        }
        request.extend_from_slice(&buf[..n]);
        if request.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&request).to_string();
    let first = text.lines().next().unwrap_or("");
    let parts: Vec<&str> = first.split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    if parts[0] == "GET" && parts[1].split('?').next().unwrap_or(parts[1]).ends_with("/shield.pac") {
        let proxy_port = state.lock().unwrap().proxy_port.load(Ordering::Relaxed) as u16;
        let pac = build_tracker_pac(proxy_port);
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            pac.len(), pac
        );
        let _ = stream.write_all(response.as_bytes());
        return;
    }
    let mut host = String::new();
    let mut port = 80u16;
    let mut target = parts[1].to_string();
    if parts[0] == "CONNECT" {
        let target_parts: Vec<&str> = parts[1].rsplitn(2, ':').collect();
        host = target_parts.get(1).unwrap_or(&target_parts[0]).to_string();
        port = target_parts[0].parse().unwrap_or(443);
    } else if let Some(uri) = parts[1].strip_prefix("http://") {
        let authority = uri.split('/').next().unwrap_or("");
        host = authority.split(':').next().unwrap_or(authority).to_string();
        port = authority.rsplit(':').next().and_then(|v| v.parse().ok()).unwrap_or(80);
        target = uri.split_once('/').map(|(_, path)| format!("/{}", path)).unwrap_or_else(|| "/".into());
    } else {
        for line in text.lines().skip(1) {
            if let Some(value) = line.strip_prefix("Host:").or_else(|| line.strip_prefix("host:")) {
                let authority = value.trim();
                host = authority.split(':').next().unwrap_or(authority).to_string();
                port = authority.rsplit(':').next().and_then(|v| v.parse().ok()).unwrap_or(80);
                break;
            }
        }
    }
    if host.is_empty() {
        return;
    }
    if check_domain(&state, &host) {
        let mut dummy = [0u8; 64];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut dummy);
        let body = format!("DE LOCAL DECOY RESPONSE {}", hex::encode(dummy));
        let response = format!(
            "HTTP/1.1 403 Forbidden\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(), body
        );
        let _ = stream.write_all(response.as_bytes());
        return;
    }
    let Ok(mut remote) = TcpStream::connect_timeout(
        &format!("{}:{}", host, port).parse().unwrap_or_else(|_| "127.0.0.1:1".parse().unwrap()),
        std::time::Duration::from_millis(600),
    ) else { return };
    let _ = remote.set_read_timeout(Some(std::time::Duration::from_secs(3)));
    let _ = remote.set_write_timeout(Some(std::time::Duration::from_secs(3)));
    if parts[0] == "CONNECT" {
        let _ = stream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
        relay(stream, remote);
        return;
    }
    let mut forwarded = request;
    if parts[1].starts_with("http://") {
        if let Some(pos) = forwarded.windows(parts[1].len()).position(|w| w == parts[1].as_bytes()) {
            forwarded.splice(pos..pos + parts[1].len(), target.as_bytes().iter().copied());
        }
    }
    let header_end = forwarded.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or(forwarded.len());
    let body = forwarded[header_end.saturating_add(4)..].to_vec();
    let mut normalized = String::from_utf8_lossy(&forwarded[..header_end]).to_string();
    let mut lines: Vec<String> = normalized.lines().map(String::from).collect();
    for line in &mut lines {
        if line.to_lowercase().starts_with("user-agent:") {
            *line = "User-Agent: Mozilla/5.0 DE Privacy".to_string();
        }
    }
    lines.retain(|line| !line.to_lowercase().starts_with("x-client-data:"));
    normalized = lines.join("\r\n");
    normalized.push_str("\r\n\r\n");
    let mut output = normalized.into_bytes();
    output.extend_from_slice(&body);
    let _ = remote.write_all(&output);
    relay(stream, remote);
}

fn start_sinkhole_proxy(state: Arc<Mutex<AppState>>, proxy_port: Arc<AtomicU64>, proxy_started: Arc<AtomicBool>) -> u16 {
    if proxy_started.compare_exchange(false, true, Ordering::Relaxed, Ordering::Relaxed).is_err() {
        return proxy_port.load(Ordering::Relaxed) as u16;
    }
    let listener = TcpListener::bind("127.0.0.1:9335")
        .or_else(|_| TcpListener::bind("127.0.0.1:0"))
        .ok();
    let Some(listener) = listener else {
        proxy_started.store(false, Ordering::Relaxed);
        return 0;
    };
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
    proxy_port.store(port as u64, Ordering::Relaxed);
    let tcp_state = Arc::clone(&state);
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(3)));
            let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(3)));
            let st = Arc::clone(&tcp_state);
            std::thread::spawn(move || handle_sinkhole_conn(stream, st));
        }
    });
    let udp_state = Arc::clone(&state);
    if let Ok(udp) = UdpSocket::bind(("127.0.0.1", port)) {
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                let Ok((n, addr)) = udp.recv_from(&mut buf) else { continue };
                let query = &buf[..n];
                let mut domain = String::new();
                if query.len() > 12 {
                    let mut pos = 12usize;
                    while pos < query.len() && query[pos] != 0 {
                        let len = query[pos] as usize;
                        pos += 1;
                        if pos + len > query.len() {
                            break;
                        }
                        if !domain.is_empty() {
                            domain.push('.');
                        }
                        domain.push_str(&String::from_utf8_lossy(&query[pos..pos + len]));
                        pos += len;
                    }
                }
                if check_domain(&udp_state, &domain) {
                    let mut reply = query.to_vec();
                    reply[2] |= 0x80;
                    reply[3] |= 0x80;
                    reply[6..8].copy_from_slice(&1u16.to_be_bytes());
                    reply.extend_from_slice(&[
                        0xc0,0x0c,0x00,0x01,0x00,0x01,0x00,0x00,0x00,0x3c,0x00,0x04,
                        127,0,0,1,
                    ]);
                    let _ = udp.send_to(&reply, addr);
                } else if let Ok(upstream) = UdpSocket::bind("127.0.0.1:0") {
                    let _ = upstream.send_to(query, "1.1.1.1:53");
                    let mut reply = [0u8; 4096];
                    if let Ok((n, _)) = upstream.recv_from(&mut reply) {
                        let _ = udp.send_to(&reply[..n], addr);
                    }
                }
            }
        });
    }
    port
}

fn set_user_proxy(enable: bool, port: u16) -> bool {
    #[cfg(target_os = "windows")]
    {
        static ORIGINAL_AUTOCONFIG: std::sync::OnceLock<Mutex<Option<Option<String>>>> = std::sync::OnceLock::new();
        let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        let backup_path = nebula::runtime_path("de_proxy_backup.json");
        let read_value = || Command::new("reg").args(["query", key, "/v", "AutoConfigURL"])
            .creation_flags(0x08000000).output().ok()
            .filter(|out| out.status.success())
            .and_then(|out| String::from_utf8_lossy(&out.stdout).lines()
                .find(|line| line.trim_start().starts_with("AutoConfigURL"))
                .and_then(|line| line.splitn(3, char::is_whitespace).nth(2).map(str::trim).map(str::to_string)));
        if enable {
            let original = ORIGINAL_AUTOCONFIG.get_or_init(|| Mutex::new(None));
            let saved = if let Ok(mut slot) = original.lock() {
                if slot.is_none() { *slot = Some(read_value()); }
                slot.clone()
            } else { return false; };
            if let Some(value) = saved {
                let bytes = serde_json::to_vec(&json!({"auto_config_url": value})).unwrap_or_default();
                if fs::write(&backup_path, bytes).is_err() { return false; }
            } else { return false; }
            let pac = format!("http://127.0.0.1:{}/shield.pac?v={}", port, nebula::tracker_rules_version());
            return Command::new("reg").args(["add", key, "/v", "AutoConfigURL", "/t", "REG_SZ", "/d", &pac, "/f"])
                .creation_flags(0x08000000).output().map(|out| out.status.success()).unwrap_or(false);
        }

        let current = read_value();
        let saved: Option<Option<String>> = ORIGINAL_AUTOCONFIG.get()
            .and_then(|slot| slot.lock().ok())
            .and_then(|slot| slot.clone())
            .or_else(|| {
                let bytes = fs::read(&backup_path).ok()?;
                let value: Value = serde_json::from_slice(&bytes).ok()?;
                Some(value.get("auto_config_url").and_then(Value::as_str).map(str::to_string))
            });
        let app_pac = current.as_deref().is_some_and(|url| url.starts_with("http://127.0.0.1:") && url.contains("/shield.pac"));
        let Some(saved) = saved else {
            if !app_pac { return true; }
            let deleted = Command::new("reg").args(["delete", key, "/v", "AutoConfigURL", "/f"])
                .creation_flags(0x08000000).output().map(|out| out.status.success()).unwrap_or(false);
            return deleted;
        };
        let restored = if let Some(url) = saved {
            Command::new("reg").args(["add", key, "/v", "AutoConfigURL", "/t", "REG_SZ", "/d", &url, "/f"])
                .creation_flags(0x08000000).output().map(|out| out.status.success()).unwrap_or(false)
        } else {
            let deleted = Command::new("reg").args(["delete", key, "/v", "AutoConfigURL", "/f"])
                .creation_flags(0x08000000).output().map(|out| out.status.success()).unwrap_or(false);
            deleted || read_value().is_none()
        };
        if restored {
            let _ = fs::remove_file(&backup_path);
            if let Some(slot) = ORIGINAL_AUTOCONFIG.get() { if let Ok(mut value) = slot.lock() { *value = None; } }
        }
        restored
    }
    #[cfg(not(target_os = "windows"))]
    { let _ = (enable, port); false }
}

fn elevate_admin() -> Result<(), &'static str> {
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        let exe = std::env::current_exe().map_err(|_| "CURRENT_EXE_ERR")?;
        let op: Vec<u16> = "runas\0".encode_utf16().collect();
        let file: Vec<u16> = exe.to_string_lossy().encode_utf16().chain(Some(0)).collect();
        let params: Vec<u16> = "\0".encode_utf16().collect();
        let dir: Vec<u16> = "\0".encode_utf16().collect();
        let result = unsafe {
            ShellExecuteW(std::ptr::null_mut(), op.as_ptr(), file.as_ptr(), params.as_ptr(), dir.as_ptr(), 1)
        };
        if result.is_null() || (result as usize) <= 32 {
            return Err("UAC_LAUNCH_FAILED");
        }
        return Ok(());
    }
    #[cfg(not(target_os = "windows"))]
    Err("WINDOWS_ONLY")
}

fn start_decoy_engine(decoy_running: Arc<AtomicBool>, chaff_running: Arc<AtomicBool>, decoy_started: Arc<AtomicBool>) {
    if decoy_started.compare_exchange(false, true, Ordering::Relaxed, Ordering::Relaxed).is_err() {
        return;
    }

    std::thread::spawn(move || {
        let Ok(listener) = TcpListener::bind("127.0.0.1:9334") else { return; };
        for stream in listener.incoming().flatten() {
            if decoy_running.load(Ordering::Relaxed) {
                let mut stream = stream;
                let _ = stream.write_all(b"DE LOCAL SINKHOLE\n");
            }
        }
    });
    std::thread::spawn(move || {
        loop {
            if chaff_running.load(Ordering::Relaxed) {
                if let Ok(mut stream) = TcpStream::connect_timeout(
                    &"127.0.0.1:9334".parse().unwrap(),
                    std::time::Duration::from_millis(50),
                ) {
                    let mut noise = [0u8; 64];
                    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut noise);
                    let _ = stream.write_all(&noise);
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
    });
}

fn request_chain_from_peer(peer: &str, state: Arc<Mutex<AppState>>) {
    let Ok(mut stream) = TcpStream::connect_timeout(
        &peer.parse().unwrap_or_else(|_| "127.0.0.1:9333".parse().unwrap()),
        std::time::Duration::from_millis(300),
    ) else { return };
    let _ = stream.write_all(b"{\"cmd\":\"GET_CHAIN\"}\n");
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut line = String::new();
    if reader.read_line(&mut line).is_err() {
        return;
    }
    let Ok(reply) = serde_json::from_str::<Value>(line.trim()) else { return };
    let Some(blocks) = reply.get("blocks").cloned().and_then(|v| serde_json::from_value::<Vec<enc_coin::Block>>(v).ok()) else { return };
    let peer_count = state.lock().unwrap().seed_peers.len();
    let mut s = state.lock().unwrap();
    if s.chain.handle_chain_message(blocks, peer_count) {
        let save_chain = s.chain.clone();
        drop(s);
        std::thread::spawn(move || {
            let _ = save_chain.save_to_path(&nebula::runtime_path("enc_ledger.json"));
        });
    }
}

fn handle_rpc_conn(mut stream: std::net::TcpStream, state: Arc<Mutex<AppState>>) {
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(3)));
    let mut reader = match stream.try_clone() { Ok(s) => BufReader::new(s), Err(_) => return };
    let mut headers = String::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).ok().filter(|n| *n <= 8192).is_none() || headers.len().saturating_add(line.len()) > 16_384 {
            return;
        }
        if line == "\r\n" || line == "\n" { break; }
        headers.push_str(&line);
    }
    if !headers.starts_with("POST ") { return; }
    let content_len = headers.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("content-length").then(|| value.trim().parse::<usize>().ok()).flatten()
    });
    let Some(content_len) = content_len.filter(|len| *len <= 8192) else { return; };
    let mut body = vec![0u8; content_len];
    if reader.read_exact(&mut body).is_err() { return; }
    let Ok(body) = std::str::from_utf8(&body) else { return; };

    let reply = match serde_json::from_str::<Value>(body) {
        Ok(req) => {
            if req.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
                json!({"id": req.get("id").cloned().unwrap_or(Value::Null), "result": null, "error": "INVALID_JSONRPC_VERSION"})
            } else {
            let id = req.get("id").cloned().unwrap_or(Value::Null);
            let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
            if method.len() > 64 { return; }
            let mut s = state.lock().unwrap();
            match method {
                "getblockcount" => json!({"id": id, "result": s.chain.blocks.len(), "error": null}),
                "getsupply" => json!({
                    "id": id,
                    "result": {
                        "minted_bits": s.chain.minted_bits,
                        "burned_bits": s.chain.burned_bits
                    },
                    "error": null
                }),
                "getbalance" => {
                    let addr = req.get("params").and_then(|p| p.get(0)).and_then(|v| v.as_str()).unwrap_or("");
                    json!({"id": id, "result": s.chain.balance_of(addr), "error": null})
                }
                "sendrawtx" => {
                    if let Some(tx_val) = req.get("params").cloned() {
                        if let Ok(tx) = serde_json::from_value::<Tx>(tx_val) {
                            match s.chain.submit_tx(tx) {
                                Ok(_) => {
                                    let save_chain = s.chain.clone();
                                    drop(s);
                                    std::thread::spawn(move || {
                                        let _ = save_chain.save_to_path(&nebula::runtime_path("enc_ledger.json"));
                                    });
                                    json!({"id": id, "result": "QUEUED", "error": null})
                                }
                                Err(e) => json!({"id": id, "result": null, "error": e}),
                            }
                        } else {
                            json!({"id": id, "result": null, "error": "BAD_TX_FORMAT"})
                        }
                    } else {
                        json!({"id": id, "result": null, "error": "MISSING_PARAMS"})
                    }
                }
                _ => json!({"id": id, "result": null, "error": "METHOD_NOT_FOUND"}),
            }
            }
        }
        Err(_) => json!({"id": null, "result": null, "error": "PARSE_ERROR"}),
    };

    let out = reply.to_string();
    let http = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        out.len(),
        out
    );
    let _ = stream.write_all(http.as_bytes());
}

fn best_effort_shutdown(state: &Arc<Mutex<AppState>>) {
    let Ok(mut app) = state.try_lock() else { return; };
    app.miner_cancel.store(true, Ordering::Release);
    app.miner_running.store(false, Ordering::SeqCst);
    if app.nebula.full_shield_enabled { let _ = set_user_proxy(false, 0); }
    let _ = app.nebula.disable_full_shield();
    let _ = app.chain.save_to_path(&nebula::runtime_path("enc_ledger.json"));
    let _ = app.wallet.save_to_path(&nebula::runtime_path("wallet.json"));
}

fn main() {
    let _ = set_user_proxy(false, 0);
    let seed_peers = Vec::new();
    let chain = Chain::new();
    let wallet = Wallet::generate();
    let miner_worker_cap = hardware_worker_limit();
    let miner_workers = preset_worker_count("balanced", miner_worker_cap);
    let state = Arc::new(Mutex::new(AppState {
        chain,
        wallet,
        nebula: NebulaEngine::new(),
        seed_peers,
        tx_nonce: 1,
        vault_msg: "ZEROONE READY.".into(),
        scan_msg: "FILE INSPECTOR READY.".into(),
        chain_msg: "INITIALIZING LEDGER...".into(),
        wallet_msg: "INITIALIZING WALLET...".into(),
        miner_running: Arc::new(AtomicBool::new(false)),
        miner_cancel: Arc::new(AtomicBool::new(true)),
        miner_tx: None,
        hash_rate: 0,
        hash_attempts: 0,
        miner_status: "idle".into(),
        miner_preset: "balanced".into(),
        miner_worker_cap,
        miner_workers,
        gaming_mode: false,
        decoy_enabled: true,
        chaff_enabled: true,
        auto_detect_games: false,
        cpu_overhead: 0.0,
        ram_overhead_mb: 0.0,
        decoy_running: Arc::new(AtomicBool::new(true)),
        chaff_running: Arc::new(AtomicBool::new(true)),
        decoy_started: Arc::new(AtomicBool::new(false)),
        proxy_port: Arc::new(AtomicU64::new(0)),
        proxy_started: Arc::new(AtomicBool::new(false)),
        rpc_status: "starting".into(),
        p2p_status: "starting".into(),
    }));
    let panic_state = Arc::clone(&state);
    std::panic::set_hook(Box::new(move |_| best_effort_shutdown(&panic_state)));
    let shutdown_state = Arc::clone(&state);
    ctrlc::set_handler(move || {
        best_effort_shutdown(&shutdown_state);
        std::process::exit(0);
    }).ok();

    start_rpc_server(Arc::clone(&state));
    start_p2p_server(Arc::clone(&state));
    {
        let s = state.lock().unwrap();
        start_decoy_engine(
            Arc::clone(&s.decoy_running),
            Arc::clone(&s.chaff_running),
            Arc::clone(&s.decoy_started),
        );
    }

    let event_loop = EventLoopBuilder::<String>::with_user_event().build();
    let proxy = event_loop.create_proxy();
    let tick_proxy = proxy.clone();
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(std::time::Duration::from_secs(1));
            let _ = tick_proxy.send_event("TICK".to_string());
        }
    });
    let miner_state = Arc::clone(&state);
    let miner_proxy = proxy.clone();
    let miner_running = Arc::clone(&state.lock().unwrap().miner_running);
    let miner_cancel = Arc::clone(&state.lock().unwrap().miner_cancel);
    let (miner_tx, miner_rx) = mpsc::channel::<Chain>();
    state.lock().unwrap().miner_tx = Some(miner_tx);
    let miner_counter = Arc::new(AtomicU64::new(0));
    let reporter_counter = Arc::clone(&miner_counter);
    let reporter_proxy = proxy.clone();
    std::thread::spawn(move || {
        loop {
            while !miner_running.load(Ordering::SeqCst) {
                let _ = miner_rx.recv_timeout(std::time::Duration::from_millis(100));
            }
            let work = {
                let mut s = miner_state.lock().unwrap();
                if s.miner_running.load(Ordering::SeqCst) {
                    s.miner_status = "running".into();
                    Some((s.wallet.address.clone(), s.chain.clone(), s.miner_workers))
                } else {
                    None
                }
            };
            let Some((addr, mut worker_chain, worker_count)) = work else { continue; };
            let _ = miner_proxy.send_event("MINER_STATUS|running".to_string());
            let event = match worker_chain.mine_next_parallel_with_stop(&addr, &miner_cancel, &miner_counter, worker_count) {
                Ok(block) => json!({"ok":true,"block":block}),
                Err(error) => json!({"ok":false,"error":error}),
            };
            let _ = miner_proxy.send_event(format!("MINE_RESULT|{}", event));
        }
    });
    std::thread::spawn(move || {
        let mut previous = 0u64;
        loop {
            std::thread::sleep(std::time::Duration::from_secs(1));
            let total = reporter_counter.load(Ordering::Relaxed);
            let rate = total.saturating_sub(previous);
            previous = total;
            let _ = reporter_proxy.send_event(format!("HASHRATE|{}|{}", rate, total));
        }
    });
    let init_proxy = proxy.clone();
    std::thread::spawn(move || {
        let seed_peers = load_peers();
        let peer_count = seed_peers.len();
        let ledger_path = nebula::runtime_path("enc_ledger.json");
        let ledger_backup = ledger_path.with_extension("json.bak");
        let (chain, ledger_msg) = if ledger_path.exists() {
            match Chain::load_from_path(&ledger_path, peer_count) {
                Ok(chain) => (chain, "LEDGER LOADED.".into()),
                Err(primary_error) => match Chain::load_from_path(&ledger_backup, peer_count) {
                    Ok(chain) => (chain, format!("LEDGER RECOVERED FROM BACKUP (primary: {}).", primary_error)),
                    Err(backup_error) => (Chain::new(), format!("LEDGER RECOVERY FAILED (primary: {}; backup: {}); NEW LEDGER IN MEMORY.", primary_error, backup_error)),
                },
            }
        } else {
            (Chain::new(), "NEW LEDGER CREATED.".into())
        };
        let wallet_path = nebula::runtime_path("wallet.json");
        let legacy_wallet_path = nebula::runtime_path("enc_wallet.json");
        let wallet_backup = wallet_path.with_extension("json.bak");
        let (wallet, wallet_msg) = match Wallet::load_from_path(&wallet_path) {
            Ok(wallet) => (wallet, "WALLET LOADED.".to_string()),
            Err(primary_error) => match Wallet::load_from_path(&wallet_backup) {
                Ok(wallet) => (wallet, format!("WALLET RECOVERED FROM BACKUP (primary: {}).", primary_error)),
                Err(_) => match Wallet::load_from_path(&legacy_wallet_path) {
                    Ok(wallet) => (wallet, "LEGACY WALLET LOADED.".to_string()),
                    Err(_) => {
                        let wallet = Wallet::generate();
                        // save_to_path first retains the existing primary as .bak before replacement.
                        let _ = wallet.save_to_path(&wallet_path);
                        (wallet, format!("NEW WALLET IN MEMORY; existing wallet could not be loaded ({}) and was preserved.", primary_error))
                    }
                },
            },
        };
        let full_shield_enabled = false;
        let blocklist_count = nebula::cached_blocklist_count();
        let cfg = NebulaEngine::load_config(&nebula::runtime_path("de_config.json"))
            .unwrap_or_default();
        let event = json!({
            "chain": chain,
            "ledger_msg": ledger_msg,
            "wallet_msg": wallet_msg,
            "wallet_secret_hex": enc_coin::hex_encode(&wallet.secret),
            "wallet_mnemonic": wallet.mnemonic,
            "wallet_address": wallet.address,
            "wallet_pubkey": wallet.pubkey_hex,
            "seed_peers": seed_peers
            ,"cfg": cfg
            ,"full_shield_enabled": full_shield_enabled
            ,"blocklist_count": blocklist_count
        });
        let _ = init_proxy.send_event(format!("INIT_RESULT|{}", event));
    });
    let tray_menu = Menu::new();
    let item_open = MenuItem::new("Open Data Encryption", true, None);
    let item_quit = MenuItem::new("Exit Completely", true, None);
    let open_id = item_open.id().clone();
    let quit_id = item_quit.id().clone();
    let _ = tray_menu.append(&item_open);
    let _ = tray_menu.append(&item_quit);

    let _tray = TrayIconBuilder::new()
        .with_menu(Box::new(tray_menu))
        .with_tooltip("Data Encryption (DES + ENC)")
        .with_icon(build_tray_icon())
        .build()
        .expect("TRAY_BUILD_ERR");

    let window = WindowBuilder::new()
        .with_title("Data Encryption (DE v1.0.0)")
        .with_inner_size(tao::dpi::LogicalSize::new(1080.0, 720.0))
        .build(&event_loop)
        .expect("WINDOW_ERR");

    let ipc_state = Arc::clone(&state);
    let ipc_proxy = proxy.clone();
    let ipc_miner_running = Arc::clone(&state.lock().unwrap().miner_running);

    let webview = WebViewBuilder::new()
        .with_html(include_str!("dashboard.html"))
        .with_ipc_handler(move |req| {
            let body = req.body();
            let Ok(v) = serde_json::from_str::<Value>(body) else { return; };
            let raw_cmd = v.get("cmd").and_then(|c| c.as_str()).unwrap_or("");
            let cmd = if raw_cmd == "restore_network_defaults" { "disable_full_shield" } else { raw_cmd };

            if cmd == "get_state" {
                let snapshot = ipc_state.try_lock()
                    .map(|s| s.snapshot())
                    .unwrap_or_else(|_| json!({"busy":true}));
                let _ = ipc_proxy.send_event(format!("STATE|{}", snapshot));
                return;
            }
            if cmd == "elevate_admin" {
                let worker_proxy = ipc_proxy.clone();
                std::thread::spawn(move || {
                    let event = match elevate_admin() {
                        Ok(_) => json!({"ok":true}),
                        Err(e) => json!({"ok":false,"error":e}),
                    };
                    let _ = worker_proxy.send_event(format!("ELEVATE_RESULT|{}", event));
                });
                return;
            }
            if cmd == "start_miner" {
                let mut accepted = false;
                if let Ok(mut app) = ipc_state.lock() {
                    if app.miner_status != "stopping" {
                        app.miner_status = "starting".into();
                        app.miner_cancel.store(false, Ordering::Release);
                        app.miner_running.store(true, Ordering::SeqCst);
                        accepted = true;
                    }
                }
                if accepted {
                    let _ = ipc_proxy.send_event("window.__applyState(Object.assign({}, window.__lastState || {}, {miner_running:true,miner_status:'starting'}));".to_string());
                }
                return;
            }
            if cmd == "stop_miner" {
                if let Ok(mut app) = ipc_state.lock() {
                    if app.miner_running.load(Ordering::SeqCst) {
                        app.miner_status = "stopping".into();
                        app.miner_cancel.store(true, Ordering::Release);
                        ipc_miner_running.store(false, Ordering::SeqCst);
                    }
                }
                let _ = ipc_proxy.send_event("window.__applyState(Object.assign({}, window.__lastState || {}, {miner_running:false,miner_status:'stopping'}));".to_string());
                return;
            }

            if cmd == "pick_file" {
                let target = v.get("target").and_then(|t| t.as_str()).unwrap_or("targetFile").to_string();
                if let Some(p) = rfd::FileDialog::new().pick_file() {
                    let js = format!(
                        "window.setPickedPath({}, {});",
                        serde_json::to_string(&target).unwrap(),
                        serde_json::to_string(&p.display().to_string()).unwrap()
                    );
                    let _ = ipc_proxy.send_event(js);
                }
                return;
            }

            let Ok(mut s) = ipc_state.try_lock() else {
                let _ = ipc_proxy.send_event("window.renderState(window.__lastState || {});".to_string());
                return;
            };
            match cmd {
                "clear_tracker_counters" => {
                    s.nebula.total_checked = 0;
                    s.nebula.tracker_hits_today = 0;
                    s.nebula.blocked_trackers = 0;
                    s.nebula.last_blocked_domain = None;
                    s.nebula.last_blocked_category = None;
                    s.nebula.blocked_log.clear();
                    let snapshot = s.snapshot();
                    drop(s);
                    let _ = ipc_proxy.send_event(format!("STATE|{}", snapshot));
                    return;
                }
                "set_miner_config" => {
                    let preset = v.get("preset").and_then(|x| x.as_str()).unwrap_or("balanced");
                    let cap = v.get("worker_cap").and_then(|x| x.as_u64()).unwrap_or(1) as usize;
                    if matches!(preset, "low" | "balanced" | "max" | "manual") && (1..=hardware_worker_limit()).contains(&cap) {
                        s.miner_preset = preset.to_string();
                        s.miner_worker_cap = cap;
                        s.miner_workers = preset_worker_count(preset, cap);
                    }
                    let snapshot = s.snapshot();
                    drop(s);
                    let _ = ipc_proxy.send_event(format!("STATE|{}", snapshot));
                    return;
                }
                "export_blocked_log" => {
                    let events = s.nebula.blocked_log.iter().cloned().collect::<Vec<_>>();
                    drop(s);
                    let worker_proxy = ipc_proxy.clone();
                    std::thread::spawn(move || {
                        let Some(path) = rfd::FileDialog::new().set_file_name("des-blocked-domains.json").save_file() else { return; };
                        let result = serde_json::to_vec_pretty(&events)
                            .map_err(|_| "LOG_SERIALIZE_ERR")
                            .and_then(|bytes| fs::write(&path, bytes).map_err(|_| "LOG_WRITE_ERR"));
                        let msg = match result { Ok(()) => format!("BLOCK LOG EXPORTED: {}", path.display()), Err(error) => format!("BLOCK LOG EXPORT FAILED: {}", error) };
                        let _ = worker_proxy.send_event(format!("TRACKER_LOG_RESULT|{}", serde_json::to_string(&msg).unwrap_or_default()));
                    });
                    return;
                }
                "sync" => {
                    let peers = s.seed_peers.clone();
                    let nebula = s.nebula.clone();
                    let auto_detect = s.auto_detect_games;
                    let worker_proxy = ipc_proxy.clone();
                    drop(s);
                    std::thread::spawn(move || {
                        let mut worker_nebula = nebula;
                        worker_nebula.tick(&peers);
                        let mut snapshot = worker_nebula.snapshot_json();
                        let (cpu, ram) = nebula::process_overhead();
                        snapshot["cpu_overhead"] = json!(cpu);
                        snapshot["ram_overhead_mb"] = json!(ram);
                        if auto_detect && nebula::auto_detect_game() {
                            let _ = worker_proxy.send_event("AUTO_GAME|true".to_string());
                        }
                        let _ = worker_proxy.send_event(format!("NEBULA_RESULT|{}", snapshot));
                    });
                    return;
                }
                "explore" => {
                    let query = v.get("query").and_then(|x| x.as_str()).unwrap_or("").trim();
                    let height = s.chain.blocks.len().saturating_sub(1);
                    let result = if query.is_empty() {
                        let recent: Vec<Value> = s.chain.blocks.iter().rev().take(10).map(|b| {
                            let miner = b.txs.iter().find(|t| t.from == "COINBASE").map(|t| t.to.as_str()).unwrap_or("");
                            json!({"height":b.header.index,"hash":b.hash,"miner":miner,"tx_count":b.txs.len(),"confirmations":height.saturating_sub(b.header.index as usize)+1})
                        }).collect();
                        json!({"kind":"recent","recent":recent})
                    } else if query.starts_with("enc1") {
                        let mut history = Vec::new();
                        for b in &s.chain.blocks {
                            for tx in &b.txs {
                                if tx.from == query || tx.to == query {
                                    history.push(json!({
                                        "height":b.header.index,"from":tx.from,"to":tx.to,
                                        "amount_bits":tx.amount_bits,"nonce":tx.nonce,
                                        "confirmations":height.saturating_sub(b.header.index as usize)+1
                                    }));
                                }
                            }
                        }
                        json!({"kind":"address","query":query,"balance_bits":s.chain.balance_of(query),"history":history})
                    } else if let Some(block) = s.chain.blocks.iter().find(|b| b.hash == query) {
                        let miner = block.txs.iter().find(|t| t.from == "COINBASE").map(|t| t.to.as_str()).unwrap_or("");
                        json!({"kind":"block","height":block.header.index,"hash":block.hash,"miner":miner,"tx_count":block.txs.len(),"confirmations":height.saturating_sub(block.header.index as usize)+1,"txs":block.txs})
                    } else {
                        json!({"kind":"not_found","query":query})
                    };
                    let _ = ipc_proxy.send_event(format!("EXPLORE|{}", result));
                }
                "tick_now" => {
                    let peers = s.seed_peers.clone();
                    let nebula = s.nebula.clone();
                    let worker_proxy = ipc_proxy.clone();
                    drop(s);
                    std::thread::spawn(move || {
                        let mut worker_nebula = nebula;
                        worker_nebula.scan_now(&peers);
                        let mut snapshot = worker_nebula.snapshot_json();
                        snapshot["scan_sample"] = json!(true);
                        let _ = worker_proxy.send_event(format!("NEBULA_RESULT|{}", snapshot));
                    });
                    return;
                }
                "update_blocklist" => {
                    let worker_proxy = ipc_proxy.clone();
                    let proxy_port = s.proxy_port.load(Ordering::Relaxed) as u16;
                    let shield_enabled = s.nebula.full_shield_enabled;
                    drop(s);
                    std::thread::spawn(move || {
                        let event = match nebula::update_blocklist() {
                            Ok(count) => json!({"ok":true,"count":count}),
                            Err(e) => json!({"ok":false,"error":e}),
                        };
                        if event.get("ok").and_then(|v| v.as_bool()) == Some(true) && shield_enabled && proxy_port != 0 {
                            let _ = set_user_proxy(true, proxy_port);
                        }
                        let _ = worker_proxy.send_event(format!("BLOCKLIST_RESULT|{}", event));
                    });
                    return;
                }
                "toggle_gaming_mode" => {
                    s.gaming_mode = !s.gaming_mode;
                    if s.gaming_mode {
                        if s.miner_running.load(Ordering::SeqCst) { s.miner_status = "stopping".into(); s.miner_cancel.store(true, Ordering::Release); }
                        s.miner_running.store(false, Ordering::Relaxed);
                        s.chaff_running.store(false, Ordering::Relaxed);
                        if let Some(tx) = &s.miner_tx {
                            let _ = tx.send(s.chain.clone());
                        }
                    } else if s.chaff_enabled {
                        s.chaff_running.store(true, Ordering::Relaxed);
                    }
                    let worker_proxy = ipc_proxy.clone();
                    drop(s);
                    std::thread::spawn(move || {
                        nebula::NebulaEngine::flush_dns_now();
                        let _ = worker_proxy.send_event("GAMING_RESULT|ok".to_string());
                    });
                    return;
                }
                "toggle_decoy" => {
                    s.decoy_enabled = !s.decoy_enabled;
                    s.decoy_running.store(s.decoy_enabled, Ordering::Relaxed);
                    let decoy_running = Arc::clone(&s.decoy_running);
                    let chaff_running = Arc::clone(&s.chaff_running);
                    let decoy_started = Arc::clone(&s.decoy_started);
                    start_decoy_engine(decoy_running, chaff_running, decoy_started);
                }
                "toggle_nebula_stealth" => {
                    let enable = !(s.decoy_enabled && s.chaff_enabled);
                    s.decoy_enabled = enable;
                    s.chaff_enabled = enable;
                    s.decoy_running.store(enable, Ordering::Relaxed);
                    s.chaff_running.store(enable && !s.gaming_mode, Ordering::Relaxed);
                    let decoy_running = Arc::clone(&s.decoy_running);
                    let chaff_running = Arc::clone(&s.chaff_running);
                    let decoy_started = Arc::clone(&s.decoy_started);
                    start_decoy_engine(decoy_running, chaff_running, decoy_started);
                }
                "toggle_chaff" => {
                    s.chaff_enabled = !s.chaff_enabled;
                    s.chaff_running.store(s.chaff_enabled && !s.gaming_mode, Ordering::Relaxed);
                }
                "toggle_auto_game" => {
                    s.auto_detect_games = !s.auto_detect_games;
                }
                "scan_downloads" => {
                    let path = std::env::var("USERPROFILE")
                        .map(|p| PathBuf::from(p).join("Downloads"))
                        .unwrap_or_else(|_| PathBuf::from("Downloads"));
                    let worker_proxy = ipc_proxy.clone();
                    drop(s);
                    std::thread::spawn(move || {
                        let findings = nebula::scan_folder(&path);
                        let _ = worker_proxy.send_event(format!("THREAT_RESULT|{}", json!({"kind":"folder","findings":findings})));
                    });
                    return;
                }
                "scan_folder" => {
                    let path = PathBuf::from(v.get("path").and_then(|x| x.as_str()).unwrap_or(""));
                    let worker_proxy = ipc_proxy.clone();
                    drop(s);
                    std::thread::spawn(move || {
                        let findings = nebula::scan_folder(&path);
                        let _ = worker_proxy.send_event(format!("THREAT_RESULT|{}", json!({"kind":"folder","findings":findings})));
                    });
                    return;
                }
                "audit_ports" => {
                    let worker_proxy = ipc_proxy.clone();
                    drop(s);
                    std::thread::spawn(move || {
                        let findings = nebula::audit_ports();
                        let _ = worker_proxy.send_event(format!("THREAT_RESULT|{}", json!({"kind":"ports","findings":findings})));
                    });
                    return;
                }
                "block_port" => {
                    let port = v.get("port").and_then(|x| x.as_u64()).unwrap_or(0) as u16;
                    let worker_proxy = ipc_proxy.clone();
                    drop(s);
                    std::thread::spawn(move || {
                        let result = nebula::block_port(port);
                        let _ = worker_proxy.send_event(format!("THREAT_RESULT|{}", json!({"kind":"block","ok":result.is_ok(),"error":result.err()})));
                    });
                    return;
                }
                "toggle_shield" => {
                    s.nebula.cfg.shield_active = !s.nebula.cfg.shield_active;
                }
                "enable_full_shield" => {
                    let nebula = s.nebula.clone();
                    let state = Arc::clone(&ipc_state);
                    let live_state = Arc::clone(&ipc_state);
                    let proxy_port = Arc::clone(&s.proxy_port);
                    let proxy_started = Arc::clone(&s.proxy_started);
                    let worker_proxy = ipc_proxy.clone();
                    drop(s);
                    std::thread::spawn(move || {
                        let port = start_sinkhole_proxy(state, proxy_port, proxy_started);
                            if port == 0 {

                                let _ = worker_proxy.send_event(format!("NEBULA_RESULT|{}", json!({"full_shield_msg":"PROXY START FAILED: Standard mode unavailable"})));
                                return;
                            }
                        let mut worker_nebula = nebula;
                        if worker_nebula.enable_full_shield().is_ok() {
                            worker_nebula.cfg.full_shield_enabled = true;
                            if set_user_proxy(true, port) {
                                worker_nebula.shield_status = "active_pac".into();
                                worker_nebula.full_shield_msg = "ACTIVE (PAC + LOCAL DOMAIN FILTER)".into();
                            } else {
                                worker_nebula.shield_status = "active_fallback".into();
                                worker_nebula.full_shield_msg = "FALLBACK ONLY — SYSTEM PAC COULD NOT BE INSTALLED".into();
                            }
                            if let Ok(mut live) = live_state.lock() {
                                live.nebula.full_shield_enabled = true;
                                live.nebula.cfg.full_shield_enabled = true;
                                live.nebula.shield_status = worker_nebula.shield_status.clone();
                                live.nebula.full_shield_msg = worker_nebula.full_shield_msg.clone();
                                live.nebula.save_config(&nebula::runtime_path("de_config.json"));
                            }
                        }
                        let _ = worker_proxy.send_event(format!("NEBULA_RESULT|{}", worker_nebula.snapshot_json()));
                    });
                    return;
                }
                "disable_full_shield" => {
                    let nebula = s.nebula.clone();
                    let live_state = Arc::clone(&ipc_state);
                    let worker_proxy = ipc_proxy.clone();
                    drop(s);
                    std::thread::spawn(move || {
                        let mut worker_nebula = nebula;
                        let was_enabled = worker_nebula.full_shield_enabled;
                        let disable_result = worker_nebula.disable_full_shield();
                        worker_nebula.cfg.full_shield_enabled = false;
                        let restore_ok = disable_result.is_err() || !was_enabled || set_user_proxy(false, 0);
                        if disable_result.is_ok() && !restore_ok {
                            worker_nebula.shield_status = "restore_error".into();
                            worker_nebula.full_shield_msg = "DISABLED LOCALLY; PRIOR PAC SETTING COULD NOT BE RESTORED".into();
                        }
                        let snapshot = if let Ok(mut live) = live_state.lock() {
                            live.nebula.full_shield_enabled = worker_nebula.full_shield_enabled;
                            live.nebula.cfg.full_shield_enabled = false;
                            live.nebula.full_shield_msg = worker_nebula.full_shield_msg.clone();
                            live.nebula.shield_status = worker_nebula.shield_status.clone();
                            live.nebula.save_config(&nebula::runtime_path("de_config.json"));
                            live.nebula.snapshot_json()
                        } else { worker_nebula.snapshot_json() };
                        let _ = worker_proxy.send_event(format!("NEBULA_RESULT|{}", snapshot));
                    });
                    return;
                }
                "update_cfg" => {
                    if let Ok(cfg) = serde_json::from_value::<DesConfig>(v.clone()) {
                        let auto = cfg.auto_start_os;
                        let previous_auto = s.nebula.cfg.auto_start_os;
                        s.nebula.cfg = cfg.clone();
                        s.nebula.save_config(&nebula::runtime_path("de_config.json"));
                        let worker_proxy = ipc_proxy.clone();
                        let live_state = Arc::clone(&ipc_state);
                        drop(s);
                        std::thread::spawn(move || {
                            let mut worker_nebula = NebulaEngine::new();
                            let apply_error = worker_nebula.apply_os_autostart(auto).err();
                            let mut confirmed = cfg;
                            if apply_error.is_some() {
                                confirmed.auto_start_os = previous_auto;
                                if let Ok(mut live) = live_state.lock() {
                                    live.nebula.cfg.auto_start_os = previous_auto;
                                    live.nebula.save_config(&nebula::runtime_path("de_config.json"));
                                }
                            }
                            let event = json!({"cfg":confirmed,"error":apply_error});
                            let _ = worker_proxy.send_event(format!("CFG_RESULT|{}", event));
                        });
                        return;
                    }
                }
                "lock_zo" => {
                    let p = v.get("path").and_then(|x| x.as_str()).unwrap_or("");
                    let pass = v.get("pass").and_then(|x| x.as_str()).unwrap_or("");
                    let pay_addr = v.get("pay_addr").and_then(|x| x.as_str()).unwrap_or("");
                    let amount = v.get("amount").and_then(|x| x.as_u64()).unwrap_or(0);
                    let path = PathBuf::from(p);
                    let pass = pass.to_string();
                    let pay_addr = pay_addr.to_string();
                    let worker_proxy = ipc_proxy.clone();
                    drop(s);
                    std::thread::spawn(move || {
                        let result = if pay_addr.is_empty() {
                            zeroone::lock_file_with_pass(&path, &pass)
                        } else {
                            zeroone::lock_file_with_pass_payment(&path, &pass, &pay_addr, amount)
                        };
                        let event = match result {
                            Ok(out) => json!({"ok":true,"msg":format!("LOCKED -> {}", out)}),
                            Err(e) => json!({"ok":false,"msg":format!("ERROR: {}", e)}),
                        };
                        let _ = worker_proxy.send_event(format!("VAULT_RESULT|{}", event));
                    });
                    return;
                }
                "unlock_zo" => {
                    let p = v.get("path").and_then(|x| x.as_str()).unwrap_or("");
                    let pass = v.get("pass").and_then(|x| x.as_str()).unwrap_or("");
                    let path = PathBuf::from(p);
                    let pass = pass.to_string();
                    let chain = s.chain.clone();
                    let worker_proxy = ipc_proxy.clone();
                    drop(s);
                    std::thread::spawn(move || {
                        let payment = zeroone::read_payment_requirement(&path);
                        let result = match payment {
                            Ok((addr, _)) => {
                                let balance = chain.balance_of(&addr);
                                zeroone::unlock_file_with_payment(&path, &pass, balance)
                            }
                            Err(_) => zeroone::unlock_file_with_pass(&path, &pass),
                        };
                        let event = match result {
                            Ok(out) => json!({"ok":true,"msg":format!("UNLOCKED -> {}", out)}),
                            Err(e) => json!({"ok":false,"msg":format!("ERROR: {}", e)}),
                        };
                        let _ = worker_proxy.send_event(format!("VAULT_RESULT|{}", event));
                    });
                    return;
                }
                "sign_proof" => {
                    let p = v.get("path").and_then(|x| x.as_str()).unwrap_or("");
                    let sk = s.wallet.secret;
                    let path = PathBuf::from(p);
                    let worker_proxy = ipc_proxy.clone();
                    drop(s);
                    std::thread::spawn(move || {
                        let event = match zeroone::sign_proof_file(&path, &sk) {
                            Ok(out) => json!({"ok":true,"msg":format!("SIGNED -> {}", out)}),
                            Err(e) => json!({"ok":false,"msg":format!("ERROR: {}", e)}),
                        };
                        let _ = worker_proxy.send_event(format!("VAULT_RESULT|{}", event));
                    });
                    return;
                }
                "verify_proof" => {
                    let p = v.get("path").and_then(|x| x.as_str()).unwrap_or("");
                    let path = PathBuf::from(p);
                    let worker_proxy = ipc_proxy.clone();
                    drop(s);
                    std::thread::spawn(move || {
                        let event = match zeroone::verify_proof_file(&path) {
                            Ok(rcpt) => json!({"ok":true,"msg":format!(
                                "VALID={} | SIGNER={} | FILE={} | SHA256={}",
                                rcpt.valid, rcpt.signer_addr, rcpt.original_name, rcpt.payload_sha256
                            )}),
                            Err(e) => json!({"ok":false,"msg":format!("ERROR: {}", e)}),
                        };
                        let _ = worker_proxy.send_event(format!("VAULT_RESULT|{}", event));
                    });
                    return;
                }
                "scan_file" => {
                    let p = v.get("path").and_then(|x| x.as_str()).unwrap_or("");
                    let path = PathBuf::from(p);
                    let worker_proxy = ipc_proxy.clone();
                    std::thread::spawn(move || {
                        let event = match nebula::NebulaEngine::scan_file(&path) {
                            Ok(r) => json!({
                                "ok":true,
                                "msg":format!(
                                    "SHA256={} | SIZE={} BYTES | ENTROPY={:.4} BITS/BYTE | HIGH_ENTROPY={} | High entropy is a signal, not malware proof.",
                                    r.sha256, r.size_bytes, r.entropy, r.high_entropy
                                )
                            }),
                            Err(e) => json!({"ok":false,"error":e}),
                        };
                        let _ = worker_proxy.send_event(format!("SCAN_RESULT|{}", event));
                    });
                    s.scan_msg = "SCANNING IN BACKGROUND...".into();
                }
                "create_bounty" => {
                    let category = v.get("category").and_then(|x| x.as_str()).unwrap_or("Local Data Bounty").to_string();
                    let reward = v.get("reward").and_then(|x| x.as_u64()).unwrap_or(25_000);
                    let id = format!("BNT-{}", enc_coin::now_secs());
                    s.chain.create_bounty(id, category, reward);
                    s.chain_msg = "BOUNTY CREATED.".into();
                }
                "claim_bounty" => {
                    let id = v.get("id").and_then(|x| x.as_str()).unwrap_or("").to_string();
                    let artifact_path = v.get("path").and_then(|x| x.as_str()).unwrap_or("");
                    let addr = s.wallet.address.clone();
                    let pubkey = s.wallet.pubkey_hex.clone();
                    let secret = s.wallet.secret;
                    let chain = s.chain.clone();
                    let htlc = s
                        .chain
                        .bounties
                        .iter()
                        .find(|b| b.id == id)
                        .map(|b| b.htlc_lock.clone())
                        .unwrap_or_default();
                    let artifact_path = PathBuf::from(artifact_path);
                    let worker_proxy = ipc_proxy.clone();
                    drop(s);
                    std::thread::spawn(move || {
                        let artifact = match nebula::NebulaEngine::scan_file(&artifact_path) {
                            Ok(result) => result,
                            Err(e) => {
                                let _ = worker_proxy.send_event(format!("BOUNTY_RESULT|{}", json!({"ok":false,"msg":format!("BOUNTY ARTIFACT ERROR: {}", e)})));
                                return;
                            }
                        };
                        if !artifact_path.to_string_lossy().to_lowercase().ends_with(".zo") || artifact.entropy < 7.2 {
                            let _ = worker_proxy.send_event(format!("BOUNTY_RESULT|{}", json!({"ok":false,"msg":"BOUNTY ARTIFACT REJECTED: Require a real .zo file with entropy >= 7.2."})));
                            return;
                        }
                        let wallet = Wallet::from_seed(secret);
                        let sig = wallet.sign_bounty_claim(&id, &htlc, &artifact.sha256, artifact.entropy);
                        let mut worker_chain = chain;
                        let event = match worker_chain.claim_bounty(&id, &addr, &pubkey, &sig, &artifact.sha256, artifact.entropy) {
                            Ok(rew) => {
                                let _ = worker_chain.save_to_path(&nebula::runtime_path("enc_ledger.json"));
                                let sealed = zeroone::seal_for_peer(b"ANONYMIZED_TELEMETRY_V1", &[7u8; 32]).unwrap_or_default();
                                let fname = format!("bounty_{}.zo", id);
                                let _ = std::fs::write(PathBuf::from(&fname), sealed);
                                json!({"ok":true,"chain":worker_chain,"msg":format!("BOUNTY {} ACCEPTED -> SEALED {} (+{} BITS QUEUED)", id, fname, rew)})
                            }
                            Err(e) => json!({"ok":false,"msg":format!("BOUNTY ERROR: {}", e)}),
                        };
                        let _ = worker_proxy.send_event(format!("BOUNTY_RESULT|{}", event));
                    });
                    return;
                }
                "recover_wallet" => {
                    let raw = v.get("words").and_then(|x| x.as_str()).unwrap_or("");
                    let words: Vec<String> = raw.split_whitespace().map(String::from).collect();
                    match Wallet::recover_from_words(&words) {
                        Ok(w) => {
                            s.wallet = w;
                            let _ = s.wallet.save_to_path(&nebula::runtime_path("wallet.json"));
                            s.chain_msg = format!("WALLET RESTORED: {}", s.wallet.address);
                        }
                        Err(e) => s.chain_msg = format!("RESTORE ERROR: {}", e),
                    }
                }
                "send_tx" => {
                    let to = v.get("to").and_then(|x| x.as_str()).unwrap_or("");
                    let bits = v.get("bits").and_then(|x| x.as_u64()).unwrap_or(0);
                    let nonce = s.tx_nonce;
                    let tx = s.wallet.sign_tx(to, bits, nonce, None);
                    let tx_for_gossip = tx.clone();
                    match s.chain.submit_tx(tx) {
                        Ok(_) => {
                            s.tx_nonce += 1;
                            let save_chain = s.chain.clone();
                            let msg = json!({"cmd":"TX","tx":tx_for_gossip}).to_string();
                            broadcast_to_peers(Arc::clone(&ipc_state), msg);
                            drop(s);
                            std::thread::spawn(move || {
                                let _ = save_chain.save_to_path(&nebula::runtime_path("enc_ledger.json"));
                            });
                            let mut s = ipc_state.lock().unwrap();
                            s.chain_msg = format!("TX QUEUED: {} BITS TO {} (10,000 BITS BURN)", bits, to);
                        }
                        Err(e) => s.chain_msg = format!("TX ERROR: {}", e),
                    }
                }
                _ => {}
            }

            let snapshot = ipc_state.lock().unwrap().snapshot();
            let js = format!("window.renderState({});", snapshot);
            let _ = ipc_proxy.send_event(js);
        })
        .build(&window)
        .expect("WEBVIEW_ERR");

    let menu_rx = MenuEvent::receiver();

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;

        if let Ok(ev) = menu_rx.try_recv() {
            if ev.id == open_id {
                window.set_visible(true);
                window.set_focus();
            } else if ev.id == quit_id {
                let mut nebula = state.lock().unwrap().nebula.clone();
                if nebula.full_shield_enabled { set_user_proxy(false, 0); }
                let _ = nebula.disable_full_shield();
                *control_flow = ControlFlow::Exit;
            }
        }

        match event {
            Event::UserEvent(js) => {
                if js == "AUTO_ENABLE_SHIELD" {
                    let _ = webview.evaluate_script("sendCmd({cmd:'enable_full_shield'});");
                } else if js == "TICK" {
                    let snapshot = state.lock().unwrap().snapshot();
                    let _ = webview.evaluate_script(&format!("window.__applyState({});", snapshot));
                } else                                 if let Some(raw) = js.strip_prefix("STATE|") {
                    let _ = webview.evaluate_script(&format!("window.__applyState({});", raw));
                } else if js.starts_with("GAMING_RESULT|") {
                    let _ = webview.evaluate_script("window.renderState(window.__lastState || {});");
                } else if let Some(raw) = js.strip_prefix("AUTO_GAME|") {
                    if raw == "true" {
                        let mut s = state.lock().unwrap();
                        s.gaming_mode = true;
                        if s.miner_running.load(Ordering::SeqCst) { s.miner_status = "stopping".into(); s.miner_cancel.store(true, Ordering::Release); }
                        s.miner_running.store(false, Ordering::Relaxed);
                        s.chaff_running.store(false, Ordering::Relaxed);
                        if let Some(tx) = &s.miner_tx {
                            let _ = tx.send(s.chain.clone());
                        }
                        let js = format!("window.renderState({});", s.snapshot());
                        drop(s);
                        let _ = webview.evaluate_script(&js);
                    }
                } else if let Some(raw) = js.strip_prefix("BLOCKLIST_RESULT|") {
                    if let Ok(result) = serde_json::from_str::<Value>(raw) {
                        let mut s = state.lock().unwrap();
                        if let Some(count) = result.get("count").and_then(|v| v.as_u64()) {
                            s.nebula.blocklist_count = count as usize;
                            let js = format!("document.getElementById('blocklistBtn').textContent='UPDATE BLOCKLIST ({})';", count);
                            let _ = webview.evaluate_script(&js);
                        }
                        s.nebula.full_shield_msg = if result.get("ok").and_then(|v| v.as_bool()) == Some(true) {
                            format!("BLOCKLIST UPDATED: {} DOMAINS", result.get("count").and_then(|v| v.as_u64()).unwrap_or(0))
                        } else {
                            format!("BLOCKLIST UPDATE ERROR: {}", result.get("error").and_then(|v| v.as_str()).unwrap_or("UNKNOWN"))
                        };
                        let js = format!("window.renderState({});", s.snapshot());
                        drop(s);
                        let _ = webview.evaluate_script(&js);
                    }
                } else if let Some(raw) = js.strip_prefix("TRACKER_LOG_RESULT|") {
                    if let Ok(message) = serde_json::from_str::<String>(raw) {
                        let _ = webview.evaluate_script(&format!(
                            "document.getElementById('fullShieldMsg').textContent={};",
                            serde_json::to_string(&message).unwrap_or_else(|_| "'LOG EXPORT RESULT'".into())
                        ));
                    }
                } else if let Some(raw) = js.strip_prefix("THREAT_RESULT|") {
                    let _ = webview.evaluate_script(&format!("window.renderThreat({});", raw));
                } else if let Some(raw) = js.strip_prefix("BOUNTY_RESULT|") {
                    if let Ok(result) = serde_json::from_str::<Value>(raw) {
                        let mut s = state.lock().unwrap();
                        if let Some(chain) = result.get("chain").cloned().and_then(|v| serde_json::from_value::<Chain>(v).ok()) {
                            s.chain = chain;
                            if let Some(tx) = &s.miner_tx {
                                let _ = tx.send(s.chain.clone());
                            }
                        }
                        s.chain_msg = result.get("msg").and_then(|v| v.as_str()).unwrap_or("BOUNTY RESULT").to_string();
                        let js = format!("window.renderState({});", s.snapshot());
                        drop(s);
                        let _ = webview.evaluate_script(&js);
                    }
                } else if let Some(raw) = js.strip_prefix("VAULT_RESULT|") {
                    if let Ok(result) = serde_json::from_str::<Value>(raw) {
                        let mut s = state.lock().unwrap();
                        s.vault_msg = result.get("msg").and_then(|v| v.as_str()).unwrap_or("VAULT RESULT").to_string();
                        let js = format!("window.renderState({});", s.snapshot());
                        drop(s);
                        let _ = webview.evaluate_script(&js);
                    }
                } else if let Some(raw) = js.strip_prefix("CFG_RESULT|") {
                    if let Ok(result) = serde_json::from_str::<Value>(raw) {
                        if let Some(cfg) = result.get("cfg").cloned().and_then(|value| serde_json::from_value::<DesConfig>(value).ok()) {
                            let mut s = state.lock().unwrap();
                            s.nebula.cfg = cfg;
                            let js = format!("window.renderState({});", s.snapshot());
                            drop(s);
                            let error = result.get("error").and_then(Value::as_str).unwrap_or("");
                            let title = serde_json::to_string(error).unwrap_or_else(|_| "\"\"".into());
                            let _ = webview.evaluate_script(&format!("window.settingsUpdateComplete();document.getElementById('startToggle').title={};{}", title, js));
                        }
                    }
                } else if let Some(raw) = js.strip_prefix("NEBULA_RESULT|") {
                    if let Ok(result) = serde_json::from_str::<Value>(raw) {
                        let mut s = state.lock().unwrap();
                        if let Some(v) = result.get("blocked_intrusions").and_then(|v| v.as_u64()) {
                            s.nebula.blocked_intrusions = v;
                        }
                        if let Some(v) = result.get("decoy_traps").and_then(|v| v.as_u64()) {
                            s.nebula.decoy_traps = v;
                        }
                        if let Some(v) = result.get("active_peers").and_then(|v| v.as_u64()) {
                            s.nebula.active_peers = v as usize;
                        }
                        if let Some(v) = result.get("candles").cloned().and_then(|v| serde_json::from_value::<VecDeque<nebula::Candle>>(v).ok()) {
                            s.nebula.candles = v;
                        }
                        if let Some(v) = result.get("events").cloned().and_then(|v| serde_json::from_value::<VecDeque<String>>(v).ok()) {
                            s.nebula.recent_events = v;
                        }
                        if let Some(v) = result.get("full_shield_enabled").and_then(|v| v.as_bool()) {
                            s.nebula.full_shield_enabled = v;
                        }
                        if let Some(v) = result.get("full_shield_msg").and_then(|v| v.as_str()) {
                            s.nebula.full_shield_msg = v.to_string();
                        }
                        if let Some(v) = result.get("shield_status").and_then(|v| v.as_str()) {
                            s.nebula.shield_status = v.to_string();
                        }
                        if let Some(v) = result.get("blocklist_count").and_then(|v| v.as_u64()) {
                            s.nebula.blocklist_count = v as usize;
                        }
                        if let Some(v) = result.get("active_connections").and_then(|v| v.as_u64()) {
                            s.nebula.active_connections = v;
                        }
                        if let Some(v) = result.get("cpu_overhead").and_then(|v| v.as_f64()) {
                            s.cpu_overhead = v;
                        }
                        if let Some(v) = result.get("ram_overhead_mb").and_then(|v| v.as_f64()) {
                            s.ram_overhead_mb = v;
                        }
                        let mut js = format!("window.renderState({});", s.snapshot());
                        if result.get("scan_sample").and_then(Value::as_bool) == Some(true) {
                            js = format!("window.chartSampleComplete();{}", js);
                        }
                        if result.get("full_shield_msg").is_some() {
                            js = format!("window.shieldToggleComplete();{}", js);
                        }
                        drop(s);
                        let _ = webview.evaluate_script(&js);
                    }
                } else if let Some(raw) = js.strip_prefix("INIT_RESULT|") {
                    if let Ok(result) = serde_json::from_str::<Value>(raw) {
                        let mut s = state.lock().unwrap();
                        if let Some(chain) = result.get("chain").cloned().and_then(|v| serde_json::from_value::<Chain>(v).ok()) {
                            s.chain = chain;
                        }
                        if let Some(secret_hex) = result.get("wallet_secret_hex").and_then(|v| v.as_str()) {
                            if let Ok(secret) = enc_coin::hex_decode(secret_hex) {
                                if secret.len() == 32 {
                                    let mut seed = [0u8; 32];
                                    seed.copy_from_slice(&secret);
                                    let mut wallet = Wallet::from_seed(seed);
                                    if let Some(words) = result.get("wallet_mnemonic").cloned().and_then(|v| serde_json::from_value::<Vec<String>>(v).ok()) {
                                        wallet.mnemonic = words;
                                    }
                                    s.wallet = wallet;
                                }
                            }
                        }
                        if let Some(peers) = result.get("seed_peers").cloned().and_then(|v| serde_json::from_value::<Vec<String>>(v).ok()) {
                            s.seed_peers = peers;
                        }
                        if let Some(enabled) = result.get("full_shield_enabled").and_then(|v| v.as_bool()) {
                            s.nebula.full_shield_enabled = enabled;
                        }
                        if let Some(count) = result.get("blocklist_count").and_then(|v| v.as_u64()) {
                            s.nebula.blocklist_count = count as usize;
                        }
                        if let Some(cfg) = result.get("cfg").cloned().and_then(|v| serde_json::from_value::<DesConfig>(v).ok()) {
                            let shield_enabled = cfg.full_shield_enabled;
                            s.nebula.full_shield_enabled = false;
                            s.nebula.cfg.full_shield_enabled = shield_enabled;
                            s.nebula.cfg = cfg;
                            if shield_enabled { let _ = proxy.send_event("AUTO_ENABLE_SHIELD".to_string()); }
                        }
                        if let Some(msg) = result.get("ledger_msg").and_then(|v| v.as_str()) {
                            s.chain_msg = msg.to_string();
                        }
                        if let Some(msg) = result.get("wallet_msg").and_then(|v| v.as_str()) {
                            s.wallet_msg = msg.to_string();
                        }
                        let js = format!("window.renderState({});", s.snapshot());
                        drop(s);
                        let _ = webview.evaluate_script(&js);
                        start_outbound_peers(Arc::clone(&state));
                    }
                } else if let Some(raw) = js.strip_prefix("EXPLORE|") {
                    let _ = webview.evaluate_script(&format!("window.renderExplorer({});", raw));
                } else if let Some(raw) = js.strip_prefix("MINE_RESULT|") {
                    if let Ok(result) = serde_json::from_str::<Value>(raw) {
                        let mut s = state.lock().unwrap();
                        if result.get("ok").and_then(|v| v.as_bool()) == Some(true) {
                            if s.miner_running.load(Ordering::SeqCst) {
                                s.miner_status = "running".into();
                            } else {
                                s.miner_status = "idle".into();
                            }
                            if let Some(block) = result.get("block").cloned().and_then(|v| serde_json::from_value::<enc_coin::Block>(v).ok()) {
                                let mut candidate = s.chain.blocks.clone();
                                if candidate.last().map(|p| p.hash == block.header.prev_hash && p.header.index + 1 == block.header.index) == Some(true) {
                                    candidate.push(block.clone());
                                    let peer_count = s.seed_peers.len();
                                    if s.chain.adopt_valid_heavier_chain_with_peers(candidate, peer_count) {
                                        s.chain.mempool.retain(|tx| !block.txs.iter().any(|btx| btx.from == tx.from && btx.nonce == tx.nonce));
                                        let save_chain = s.chain.clone();
                                        let msg = json!({"cmd":"BLOCK","block":block.clone()}).to_string();
                                        let chain_msg = format!("MINED BLOCK #{} HASH={} (+50 ENC)", block.header.index, block.hash);
                                        drop(s);
                                        std::thread::spawn(move || {
                                            let _ = save_chain.save_to_path(&nebula::runtime_path("enc_ledger.json"));
                                        });
                                        broadcast_to_peers(Arc::clone(&state), msg);
                                        let mut s = state.lock().unwrap();
                                        s.chain_msg = chain_msg;
                                        if let Some(tx) = &s.miner_tx {
                                            let _ = tx.send(s.chain.clone());
                                        }
                                        drop(s);
                                    } else {
                                        s.chain_msg = "MINING RESULT REJECTED: CHAIN CHANGED.".into();
                                        drop(s);
                                    }
                                } else {
                                    s.chain_msg = "MINING RESULT REJECTED: CHAIN CHANGED.".into();
                                }
                            }
                        } else {
                            let error = result.get("error").and_then(|v| v.as_str()).unwrap_or("UNKNOWN");
                            if error == "MINER_STOPPED" {
                                s.miner_status = "idle".into();
                            } else {
                                s.miner_cancel.store(true, Ordering::Release);
                                s.miner_running.store(false, Ordering::SeqCst);
                                s.miner_status = format!("error: {}", error);
                            }
                            s.chain_msg = format!("MINING HALTED: {}", error);
                            drop(s);
                        }
                        let snapshot = state.lock().unwrap().snapshot();
                        let js = format!("window.renderState({});", snapshot);
                        let _ = webview.evaluate_script(&js);
                    }
                } else if let Some(raw) = js.strip_prefix("HASHRATE|") {
                    let mut values = raw.split('|');
                    if let (Some(rate), Some(total)) = (values.next().and_then(|v| v.parse::<u64>().ok()), values.next().and_then(|v| v.parse::<u64>().ok())) {
                        let mut s = state.lock().unwrap();
                        s.hash_rate = rate;
                        s.hash_attempts = total;
                        let js = format!("window.renderState({});", s.snapshot());
                        let _ = webview.evaluate_script(&js);
                    }
                } else if let Some(status) = js.strip_prefix("MINER_STATUS|") {
                    let mut s = state.lock().unwrap();
                    s.miner_status = if status == "running" && !s.miner_running.load(Ordering::SeqCst) {
                        "stopping".into()
                    } else {
                        status.to_string()
                    };
                    let js = format!("window.renderState({});", s.snapshot());
                    let _ = webview.evaluate_script(&js);
                } else if let Some(raw) = js.strip_prefix("SCAN_RESULT|") {
                    if let Ok(result) = serde_json::from_str::<Value>(raw) {
                        let mut s = state.lock().unwrap();
                        s.scan_msg = if result.get("ok").and_then(|v| v.as_bool()) == Some(true) {
                            result.get("msg").and_then(|v| v.as_str()).unwrap_or("SCAN COMPLETE").into()
                        } else {
                            format!("SCAN ERROR: {}", result.get("error").and_then(|v| v.as_str()).unwrap_or("UNKNOWN"))
                        };
                        let js = format!("window.renderState({});", s.snapshot());
                        let _ = webview.evaluate_script(&js);
                    }
                } else {
                    let _ = webview.evaluate_script(&js);
                }
            }
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                let bg = state.lock().unwrap().nebula.cfg.run_in_background;
                if bg {
                    window.set_visible(false);
                } else {
                    let mut nebula = state.lock().unwrap().nebula.clone();
                    if nebula.full_shield_enabled { set_user_proxy(false, 0); }
                    let _ = nebula.disable_full_shield();
                    *control_flow = ControlFlow::Exit;
                }
            }
            _ => {}
        }
    });
}
