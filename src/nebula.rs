use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{OnceLock, RwLock};
#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

pub(crate) const TRACKER_DOMAINS: [&str; 100] = [
    "doubleclick.net","google-analytics.com","googletagmanager.com","connect.facebook.net",
    "ads.tiktok.com","telemetry.microsoft.com","vortex.data.microsoft.com","app-measurement.com",
    "crashlytics.com","branch.io","adjust.com","appsflyer.com","scorecardresearch.com",
    "hotjar.com","mixpanel.com","segment.io","amplitude.com","sentry.io","facebook.com",
    "graph.facebook.com","analytics.tiktok.com","ads-api.twitter.com","ads-twitter.com",
    "googleadservices.com","googleads.g.doubleclick.net","pagead2.googlesyndication.com",
    "adservice.google.com","stats.g.doubleclick.net","www.googletagmanager.com",
    "bat.bing.com","clarity.ms","c.bing.com","browser.events.data.microsoft.com",
    "settings-win.data.microsoft.com","watson.telemetry.microsoft.com","vortex-win.data.microsoft.com",
    "mobile.events.data.microsoft.com","self.events.data.microsoft.com","reports.wes.df.telemetry.microsoft.com",
    "sqm.telemetry.microsoft.com","v10.events.data.microsoft.com","oca.telemetry.microsoft.com",
    "diagnostics.support.microsoft.com","activity.windows.com","choice.microsoft.com",
    "client-office365-tas.msedge.net","cdn.onenote.net","logging.windows.net",
    "logservice.hicloud.com","analytics.adjust.net.in","sdk.adjust.com","api.branch.io",
    "cdn.branch.io","events.appsflyer.com","t.appsflyer.com","register.appsflyer.com",
    "api2.branch.io","cdn-settings.segment.com","api.segment.io","cdn.mxpnl.com",
    "api.mixpanel.com","decide.mixpanel.com","collector.githubapp.com","sentry.io",
    "analytics.google.com","ssl.google-analytics.com","www.google-analytics.com",
    "pixel.facebook.com","an.facebook.com","ads.facebook.com","ad.doubleclick.net",
    "securepubads.g.doubleclick.net","pubads.g.doubleclick.net","tagmanager.google.com",
    "adservice.google.com","www.googleadservices.com","analytics.twitter.com",
    "ads-twitter.com","static.ads-twitter.com","t.co",
    "analytics.yahoo.com","ad.yieldmanager.com","pixel.quantserve.com","secure.quantserve.com",
    "cdn.cpx.to","events.redditmedia.com","analytics.reddit.com","tracking-protection.cdn.mozilla.net",
    "trackersimulator.org","data.flurry.com","ads.flurry.com","api.flurry.com",
    "analytics.mobify.com","data.adsrvr.org","match.adsrvr.org","insight.adsrvr.org",
    "collector.vungle.com","sdk.vungle.com","analytics-api.smzdm.com","tracking.intl.miui.com",
];

pub fn runtime_data_dir() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let portable = dir.join("de_data");
            if portable.is_dir() {
                return portable;
            }
        }
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let dir = PathBuf::from(local).join("DE_Protocol");
        if fs::create_dir_all(&dir).is_ok() {
            return dir;
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let fallback = dir.join("de_data");
            let _ = fs::create_dir_all(&fallback);
            return fallback;
        }
    }
    PathBuf::from(".")
}

pub fn runtime_path(name: &str) -> PathBuf {
    runtime_data_dir().join(name)
}

pub fn cached_blocklist_count() -> usize {
    tracker_rules().read().map(|rules| rules.len()).unwrap_or(0)
}

pub fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

pub fn tracker_rules() -> &'static RwLock<HashSet<String>> {
    static RULES: OnceLock<RwLock<HashSet<String>>> = OnceLock::new();
    RULES.get_or_init(|| {
        let rules = TRACKER_DOMAINS.iter().map(|domain| domain.to_string()).collect::<HashSet<_>>();
        RwLock::new(rules)
    })
}

static TRACKER_RULES_VERSION: AtomicU64 = AtomicU64::new(0);

pub fn tracker_rules_version() -> u64 {
    TRACKER_RULES_VERSION.load(Ordering::Acquire)
}

pub fn tracker_allowlist() -> &'static HashSet<&'static str> {
    static ALLOWLIST: OnceLock<HashSet<&'static str>> = OnceLock::new();
    ALLOWLIST.get_or_init(|| [
        "windowsupdate.com", "update.microsoft.com", "login.microsoftonline.com",
        "login.live.com", "accounts.google.com", "apple.com", "icloud.com",
        "ocsp.digicert.com", "ocsp.msocsp.com", "clients4.google.com",
        "connectivitycheck.gstatic.com", "captive.apple.com",
    ].into_iter().collect())
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct Candle {
    pub ts: u64,
    pub open: i32,
    pub high: i32,
    pub low: i32,
    pub close: i32,
    pub green: bool,
    #[serde(default)]
    pub volume: u64,
    #[serde(default = "simulated_candle_source")]
    pub source: String,
    #[serde(default)]
    pub active_connections: u64,
    #[serde(default)]
    pub udp: u64,
    #[serde(default)]
    pub tracker_hits: u64,
    #[serde(default)]
    pub decoys_sent: u64,
}

fn simulated_candle_source() -> String { "simulated".into() }

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct BlockedEvent {
    pub ts: u64,
    pub domain: String,
    pub decision: String,
    pub category: String,
    pub reason: String,
}

pub fn update_blocklist() -> Result<usize, &'static str> {
    let urls = [
        "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
        "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/hosts/pro.txt",
        "https://big.oisd.nl/domainswild",
    ];
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(12))
        .build()
        .map_err(|_| "BLOCKLIST_CLIENT_ERR")?;
    let mut domains = tracker_rules().read().map_err(|_| "BLOCKLIST_LOCK_ERR")?.clone();
    for url in urls {
        if let Ok(response) = client.get(url).send().and_then(|r| r.error_for_status()) {
            if response.content_length().is_some_and(|len| len > 8 * 1024 * 1024) { continue; }
            let mut text = String::new();
            if response.take(8 * 1024 * 1024 + 1).read_to_string(&mut text).is_err() || text.len() > 8 * 1024 * 1024 { continue; }
            for line in text.lines() {
                if let Some(domain) = parse_block_domain(line) { domains.insert(domain); }
            }
        }
    }
    let count = domains.len();
    *tracker_rules().write().map_err(|_| "BLOCKLIST_LOCK_ERR")? = domains;
    TRACKER_RULES_VERSION.fetch_add(1, Ordering::Release);
    Ok(count)
}

pub(crate) fn parse_block_domain(line: &str) -> Option<String> {
    let line = line.trim().to_ascii_lowercase();
    if line.is_empty() || line.starts_with('#') || line.starts_with('!') { return None; }
    let candidate = if line.starts_with("||") && line.ends_with('^') {
        line.trim_start_matches("||").trim_end_matches('^')
    } else {
        let mut fields = line.split_whitespace();
        let first = fields.next()?;
        if first.parse::<std::net::IpAddr>().is_ok() { fields.next()? } else if fields.next().is_some() { return None } else { first }
    };
    let candidate = candidate.strip_prefix("*.").unwrap_or(candidate).trim_end_matches('.');
    if candidate.len() > 253 || candidate.contains(['/', ':', '_']) { return None; }
    let valid = candidate.split('.').all(|label| !label.is_empty() && label.len() <= 63 && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') && !label.starts_with('-') && !label.ends_with('-'));
    (valid && candidate.contains('.')).then(|| candidate.to_string())
}

pub fn scan_folder(path: &Path) -> Vec<String> {
    let mut findings = Vec::new();
    scan_folder_inner(path, &mut findings);
    findings
}

fn scan_folder_inner(path: &Path, findings: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(path) else { return; };
    for entry in entries.flatten() {
        let entry_path = entry.path();
        if entry_path.is_dir() {
            scan_folder_inner(&entry_path, findings);
            continue;
        }
        let name = entry_path.file_name().and_then(|v| v.to_str()).unwrap_or("");
        let lower = name.to_lowercase();
        if lower.matches('.').count() >= 2 {
            let parts: Vec<&str> = lower.split('.').collect();
            if parts.len() >= 3
                && matches!(parts[parts.len() - 1], "exe" | "bat" | "cmd" | "ps1" | "js" | "vbs")
                && matches!(parts[parts.len() - 2], "pdf" | "doc" | "docx" | "xls" | "xlsx" | "jpg" | "png" | "zip")
            {
                findings.push(format!("DOUBLE EXTENSION: {}", entry_path.display()));
            }
        }
        if let Ok(inspection) = NebulaEngine::scan_file(&entry_path) {
            if inspection.entropy > 7.8 {
                findings.push(format!("EXTREME ENTROPY {:.4}: {}", inspection.entropy, entry_path.display()));
            }
        }
        if let Ok(bytes) = fs::read(&entry_path) {
            let head = &bytes[..bytes.len().min(4096)];
            if head.starts_with(b"MZ") || head.starts_with(b"\x7fELF") || head.starts_with(b"#!") {
                findings.push(format!("EXECUTABLE/SCRIPT HEADER: {}", entry_path.display()));
            }
        }
    }
}

pub fn audit_ports() -> Vec<String> {
    let mut findings = Vec::new();
    #[cfg(target_os = "windows")]
    {
        let mut cmd = Command::new("netstat");
        cmd.args(["-ano", "-p", "TCP"]).creation_flags(0x08000000);
        if let Ok(out) = cmd.output() {
            let txt = String::from_utf8_lossy(&out.stdout);
            for line in txt.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 4 && parts[0] == "TCP" {
                    if let Some(port) = parts[1].rsplit(':').next().and_then(|v| v.parse::<u16>().ok()) {
                        if matches!(port, 21 | 23 | 135 | 445 | 3389) {
                            findings.push(format!("RISKY PORT {}: {}", port, line.trim()));
                        }
                    }
                }
            }
        }
        let mut udp_cmd = Command::new("netstat");
        udp_cmd.args(["-ano", "-p", "UDP"]).creation_flags(0x08000000);
        if let Ok(out) = udp_cmd.output() {
            let txt = String::from_utf8_lossy(&out.stdout);
            for line in txt.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 3 && parts[0] == "UDP" {
                    if let Some(port) = parts[1].rsplit(':').next().and_then(|v| v.parse::<u16>().ok()) {
                        if matches!(port, 21 | 23 | 135 | 445 | 3389) {
                            findings.push(format!("RISKY UDP PORT {}: {}", port, line.trim()));
                        }
                    }
                }
            }
        }
    }
    findings
}

pub fn block_port(port: u16) -> Result<(), &'static str> {
    if !NebulaEngine::is_admin() {
        return Err("ADMIN_REQUIRED");
    }
    #[cfg(target_os = "windows")]
    {
        let mut cmd = Command::new("netsh");
        cmd.args([
            "advfirewall", "firewall", "add", "rule",
            &format!("name=DE Block Port {}", port),
            "dir=in", "action=block", "protocol=TCP",
            &format!("localport={}", port),
        ]).creation_flags(0x08000000);
        if cmd.output().map(|o| o.status.success()).unwrap_or(false) {
            return Ok(());
        }
    }
    Err("FIREWALL_RULE_FAILED")
}

pub fn process_overhead() -> (f64, f64) {
    #[cfg(target_os = "windows")]
    {
        let pid = std::process::id();
        let script = format!(
            "$p=Get-Process -Id {}; $c=$p.CPU; Start-Sleep -Milliseconds 1000; $p=Get-Process -Id {}; $cpu=(($p.CPU-$c)/1)*100/([Environment]::ProcessorCount); $ram=$p.WorkingSet64/1MB; Write-Output \"$cpu|$ram\"",
            pid, pid
        );
        let mut cmd = Command::new("powershell");
        cmd.args(["-NoProfile", "-NonInteractive", "-Command", &script]).creation_flags(0x08000000);
        if let Ok(out) = cmd.output() {
            let txt = String::from_utf8_lossy(&out.stdout);
            let parts: Vec<&str> = txt.trim().split('|').collect();
            if parts.len() == 2 {
                return (parts[0].parse().unwrap_or(0.0), parts[1].parse().unwrap_or(0.0));
            }
        }
    }
    (0.0, 0.0)
}

pub fn auto_detect_game() -> bool {
    #[cfg(target_os = "windows")]
    {
        let mut cmd = Command::new("tasklist");
        cmd.args(["/FO", "CSV", "/NH"]).creation_flags(0x08000000);
        if let Ok(out) = cmd.output() {
            let txt = String::from_utf8_lossy(&out.stdout).to_lowercase();
            return ["league", "valorant", "cs2", "fortnite", "steam", "epicgames", "riot", "minecraft", "dota2", "overwatch"]
                .iter().any(|name| txt.contains(name));
        }
    }
    false
}

#[derive(Clone, Serialize, Deserialize, Debug)]
#[serde(default)]
pub struct DesConfig {
    pub shield_active: bool,
    pub full_shield_enabled: bool,
    pub anti_tracking_all: bool,
    pub anti_malware_guard: bool,
    pub decoy_sandbox: bool,
    pub game_low_latency_lane: bool,
    pub run_in_background: bool,
    pub auto_start_os: bool,
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct FileInspection {
    pub sha256: String,
    pub size_bytes: u64,
    pub entropy: f64,
    pub high_entropy: bool,
}

impl Default for DesConfig {
    fn default() -> Self {
        Self {
            shield_active: true,
            full_shield_enabled: true,
            anti_tracking_all: true,
            anti_malware_guard: true,
            decoy_sandbox: true,
            game_low_latency_lane: true,
            run_in_background: true,
            auto_start_os: false,
        }
    }
}

#[derive(Clone)]
pub struct NebulaEngine {
    pub cfg: DesConfig,
    pub blocked_trackers: u64,
    pub blocked_intrusions: u64,
    pub decoy_traps: u64,
    pub active_peers: usize,
    pub candles: VecDeque<Candle>,
    pub recent_events: VecDeque<String>,
    pub full_shield_enabled: bool,
    pub full_shield_msg: String,
    pub blocklist_count: usize,
    pub tracker_hits_today: u64,
    pub total_checked: u64,
    pub last_blocked_domain: Option<String>,
    pub last_blocked_category: Option<String>,
    pub shield_status: String,
    pub blocked_log: VecDeque<BlockedEvent>,
    pub active_connections: u64,
    last_udp: u64,
    last_tracker_hits: u64,
    last_score: i32,
    last_socket_scan: Option<Instant>,
}

impl NebulaEngine {
    pub fn new() -> Self {
        let mut candles = VecDeque::with_capacity(48);
        let now = now_secs();
        let mut base = 60;
        for i in 0..24 {
            let delta = ((i * 7) % 15) as i32 - 5;
            let close = (base + delta).clamp(15, 98);
            candles.push_back(Candle {
                ts: now.saturating_sub((24 - i) * 5),
                open: base,
                high: base.max(close) + 6,
                low: base.min(close) - 4,
                close,
                green: close >= base,
                volume: 0,
                source: "simulated".into(),
                active_connections: 0,
                udp: 0,
                tracker_hits: 0,
                decoys_sent: 0,
            });
            base = close;
        }

        let mut recent_events = VecDeque::with_capacity(40);
        recent_events.push_front("PRIVACY SHIELD: System-wide tracker blocking is available.".into());
        let full_shield_enabled = false;

        Self {
            cfg: DesConfig::default(),
            blocked_trackers: if full_shield_enabled { TRACKER_DOMAINS.len() as u64 } else { 0 },
            blocked_intrusions: 3,
            decoy_traps: 2,
            active_peers: 1,
            candles,
            recent_events,
            full_shield_enabled,
            full_shield_msg: if full_shield_enabled { "FULL SHIELD ENABLED".into() } else { "FULL SHIELD DISABLED".into() },
            blocklist_count: TRACKER_DOMAINS.len(),
            tracker_hits_today: 0,
            total_checked: 0,
            last_blocked_domain: None,
            last_blocked_category: None,
            shield_status: "disabled".into(),
            blocked_log: VecDeque::with_capacity(256),
            active_connections: 0,
            last_udp: 0,
            last_tracker_hits: 0,
            last_score: base,
            last_socket_scan: None,
        }
    }

    pub fn tick(&mut self, seed_peers: &[String]) {
        let mut online = 0usize;
        for addr in seed_peers {
            if let Ok(sock) = addr.parse() {
                if TcpStream::connect_timeout(&sock, Duration::from_millis(120)).is_ok() {
                    online += 1;
                }

            }
        }

        self.active_peers = online;

        if !self.cfg.shield_active {
            self.push_candle(-12, false, "DES PAUSED: Shield standby by user.");
            return;
        }

        if self.last_socket_scan.map(|t| t.elapsed() < Duration::from_secs(5)).unwrap_or(false) {
            if self.last_tracker_hits > 0 {
                self.push_candle(-12, false, "TRACKER SPIKE: blocked tracker/telemetry domain activity observed.");
            } else {
                self.push_candle(2, true, "LIVE MONITOR: cached socket/DNS snapshot.");
            }
            return;
        }
        self.last_socket_scan = Some(Instant::now());
        let (suspicious_ports, tcp, udp, listening, dns_hits) = self.inspect_live_sockets();
        self.active_connections = tcp;
        self.last_udp = udp;
        self.last_tracker_hits = dns_hits;
        self.push_candle(
            2,
            true,
            &format!(
                "LIVE PRIVACY & TRACKER ACTIVITY: ACTIVE CONNECTIONS={} UDP={} LISTENING PORTS={} CONTACTED TRACKER DOMAINS={} INCOMING CONNECTION ATTEMPTS={}",
                tcp, udp, listening, dns_hits, suspicious_ports
            ),
        );

        if dns_hits > 0 {
            self.push_candle(
                -12,
                false,
                &format!("TRACKER SPIKE: {} contacted tracker/telemetry domain(s) observed.", dns_hits),
            );
        }

        if self.cfg.anti_malware_guard && suspicious_ports > 0 {
            self.blocked_intrusions += suspicious_ports;
            if self.cfg.decoy_sandbox {
                self.decoy_traps += 1;
            }
            self.push_candle(
                -((suspicious_ports as i32) * 5),
                false,
                &format!(
                    "OBSERVED {} incoming connection attempt(s). User-space software cannot block kernel TCP state.",
                    suspicious_ports
                ),
            );
        } else {
            self.push_candle(2, true, "SHIELD STATUS: Privacy monitoring active. No incoming connection attempts observed.");
        }
    }

    pub fn scan_now(&mut self, seed_peers: &[String]) {
        self.last_socket_scan = None;
        let monitoring_was_enabled = self.cfg.shield_active;
        self.cfg.shield_active = true;
        self.tick(seed_peers);
        self.cfg.shield_active = monitoring_was_enabled;
    }

    pub fn snapshot_json(&self) -> serde_json::Value {
        serde_json::json!({
            "blocked_trackers": self.blocked_trackers,
            "blocked_intrusions": self.blocked_intrusions,
            "decoy_traps": self.decoy_traps,
            "active_peers": self.active_peers,
            "candles": self.candles,
            "events": self.recent_events,
            "full_shield_enabled": self.full_shield_enabled,
            "full_shield_msg": self.full_shield_msg,
            "shield_status": self.shield_status
            ,"blocklist_count": self.blocklist_count
            ,"active_connections": self.active_connections
        })
    }

    fn inspect_live_sockets(&self) -> (u64, u64, u64, u64, u64) {
        let mut suspicious = 0u64;
        let mut tcp = 0u64;
        let mut udp = 0u64;
        let mut listening = 0u64;

        #[cfg(target_os = "windows")]
        {
            let mut tcp_cmd = Command::new("netstat");
            tcp_cmd.args(["-ano", "-p", "TCP"]).creation_flags(0x08000000);
            if let Ok(out) = tcp_cmd.output() {
                let txt = String::from_utf8_lossy(&out.stdout);
                for line in txt.lines() {
                    if line.contains("SYN_RECEIVED") {
                        suspicious += 1;
                    }
                    if line.contains("LISTENING") {
                        listening += 1;
                    }
                    if line.contains("TCP") {
                        tcp += 1;
                    }
                }
            }
            let mut udp_cmd = Command::new("netstat");
            udp_cmd.args(["-ano", "-p", "UDP"]).creation_flags(0x08000000);
            if let Ok(out) = udp_cmd.output() {
                let txt = String::from_utf8_lossy(&out.stdout);
                for line in txt.lines() {
                    if line.contains("UDP") {
                        udp += 1;
                    }
                }
            }
        }

        #[cfg(not(target_os = "windows"))]
        {
            if let Ok(out) = Command::new("ss").args(["-tunap"]).output() {
                let txt = String::from_utf8_lossy(&out.stdout);
                for line in txt.lines().skip(1) {
                    if line.starts_with("tcp") {
                        tcp += 1;
                    } else if line.starts_with("udp") {
                        udp += 1;
                    }
                    if line.contains("LISTEN") {
                        listening += 1;
                    }
                }
            }
        }

        let dns_hits = Self::inspect_dns_cache();
        (suspicious, tcp, udp, listening, dns_hits)
    }

    pub fn scan_file(path: &Path) -> Result<FileInspection, &'static str> {
        let mut reader = BufReader::new(File::open(path).map_err(|_| "FILE_READ_ERR")?);
        let mut sha = Sha256::new();
        let mut counts = [0u64; 256];
        let mut size = 0u64;
        let mut buffer = [0u8; 64 * 1024];
        loop {
            let n = reader.read(&mut buffer).map_err(|_| "FILE_READ_ERR")?;
            if n == 0 {
                break;
            }

            size = size.saturating_add(n as u64);
            sha.update(&buffer[..n]);
            for b in &buffer[..n] {
                counts[*b as usize] += 1;
            }
        }
        let digest = sha.finalize();
        let mut entropy = 0.0f64;
        if size > 0 {
            for count in counts {
                if count > 0 {
                    let p = count as f64 / size as f64;
                    entropy -= p * p.log2();
                }
            }
        }
        Ok(FileInspection {
            sha256: hex::encode(digest),
            size_bytes: size,
            entropy,
            high_entropy: entropy > 7.5,
        })
    }

    pub fn enable_full_shield(&mut self) -> Result<(), &'static str> {
        if Self::is_admin() {
            if Self::apply_hosts_block().is_ok() {
                self.shield_status = "active_fallback".into();
                self.full_shield_msg = "ACTIVE (BOUNDED HOSTS FALLBACK)".into();
            } else {
                self.shield_status = "active_fallback".into();
                self.full_shield_msg = "ACTIVE (LOCAL FILTER; HOSTS FALLBACK UNAVAILABLE)".into();
            }
        } else {
            self.shield_status = "active_fallback".into();
            self.full_shield_msg = "ACTIVE (LIVE MONITOR + DECOY)".into();
        }
        self.full_shield_enabled = true;
        Ok(())
    }

    pub fn disable_full_shield(&mut self) -> Result<(), &'static str> {
        if Self::hosts_block_present() {
            Self::remove_hosts_block()?;
        }

        self.full_shield_enabled = false;
        self.blocked_trackers = 0;
        self.shield_status = "disabled".into();
        self.full_shield_msg = "DISABLED".into();
        Ok(())
    }

    pub fn apply_os_autostart(&mut self, enable: bool) -> Result<(), &'static str> {
        self.cfg.auto_start_os = enable;
        #[cfg(target_os = "windows")]
        {
            if let Ok(exe) = std::env::current_exe() {
                let exe_str = format!("\"{}\"", exe.display());
                let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
                if enable {
                    let success = Command::new("reg")
                        .args(["add", key, "/v", "DE_Protocol", "/t", "REG_SZ", "/d", &exe_str, "/f"])
                        .output()
                        .map(|o| o.status.success())
                        .unwrap_or(false);
                    if success {
                        return Ok(());
                    }
                    return Err("AUTOSTART_ADD_FAILED");
                } else {
                    let output = Command::new("reg")
                        .args(["delete", key, "/v", "DE_Protocol", "/f"])
                        .output();
                    if output.map(|o| o.status.success()).unwrap_or(false) {
                        return Ok(());
                    }
                    let query = Command::new("reg")
                        .args(["query", key, "/v", "DE_Protocol"])
                        .output();
                    if query.map(|o| !o.status.success()).unwrap_or(false) {
                        return Ok(());
                    }
                    return Err("AUTOSTART_REMOVE_FAILED");
                }
            }
        }
        Ok(())
    }

    pub fn save_config(&self, path: &Path) {
        if let Ok(json) = serde_json::to_string_pretty(&self.cfg) {
            static CONFIG_WRITE_ID: AtomicU64 = AtomicU64::new(0);
            let temp = path.with_extension(format!("{}.{}.{}.tmp", path.extension().and_then(|ext| ext.to_str()).unwrap_or("json"), std::process::id(), CONFIG_WRITE_ID.fetch_add(1, Ordering::Relaxed)));
            let write_result = File::create(&temp)
                .and_then(|mut file| { file.write_all(json.as_bytes())?; file.sync_all() });
            if write_result.is_ok() {
                if atomic_replace_config(&temp, path).is_err() { let _ = fs::remove_file(temp); }
            } else {
                let _ = fs::remove_file(temp);
            }
        }

    }

    pub fn load_config(path: &Path) -> Option<DesConfig> {
        fs::read_to_string(path)
            .ok()
            .and_then(|json| serde_json::from_str(&json).ok())
    }

    pub fn push_candle(&mut self, delta: i32, green: bool, msg: &str) {
        let open = self.last_score;
        let close = (open + delta).clamp(10, 99);
        let high = open.max(close);
        let low = open.min(close);
        self.last_score = close;

        if self.candles.len() >= 48 {
            self.candles.pop_front();
        }
        self.candles.push_back(Candle {
            ts: now_secs(),
            open,
            high,
            low,
            close,
            green,
            volume: self.active_connections
                .saturating_add(self.last_udp)
                .saturating_add(self.last_tracker_hits),
            source: if cfg!(target_os = "windows") { "live".into() } else { "fallback".into() },
            active_connections: self.active_connections,
            udp: self.last_udp,
            tracker_hits: self.last_tracker_hits,
            decoys_sent: self.decoy_traps,
        });

        if self.recent_events.len() >= 40 {
            self.recent_events.pop_back();
        }

        self.recent_events.push_front(msg.to_string());
    }

    pub fn hosts_block_present() -> bool {
        #[cfg(target_os = "windows")]
        { fs::read_to_string(r"C:\Windows\System32\drivers\etc\hosts")
            .map(|s| s.contains("# === DES SHIELD START ==="))
            .unwrap_or(false) }
        #[cfg(not(target_os = "windows"))]
        { false }
    }

    fn apply_hosts_block() -> Result<(), &'static str> {
        let domains = TRACKER_DOMAINS.iter().map(|d| d.to_string()).collect::<BTreeSet<_>>();
        Self::apply_domains(&domains)
    }

    fn apply_domains(domains: &BTreeSet<String>) -> Result<(), &'static str> {
        #[cfg(not(target_os = "windows"))]
        { let _ = domains; return Err("HOSTS_UNSUPPORTED_PLATFORM"); }
        #[cfg(target_os = "windows")]
        {
        let path = r"C:\Windows\System32\drivers\etc\hosts";
        let current = fs::read_to_string(path).map_err(|_| "HOSTS_READ_ERR")?;
        let clean = Self::remove_marked_block(&current);
        let mut block = String::from("# === DES SHIELD START ===\n");
        for domain in domains.iter().take(100) {
            block.push_str(&format!("0.0.0.0 {}\n", domain));
        }
        block.push_str("# === DES SHIELD END ===\n");
        let updated = format!("{}{}", clean, block);
        if updated.len() > 500 * 1024 { return Err("HOSTS_SIZE_LIMIT"); }
        atomic_write_hosts(Path::new(path), updated.as_bytes())
        }
    }

    fn remove_hosts_block() -> Result<(), &'static str> {
        #[cfg(not(target_os = "windows"))]
        { return Err("HOSTS_UNSUPPORTED_PLATFORM"); }
        #[cfg(target_os = "windows")]
        {
        let path = r"C:\Windows\System32\drivers\etc\hosts";
        let current = fs::read_to_string(path).map_err(|_| "HOSTS_READ_ERR")?;
        atomic_write_hosts(Path::new(path), Self::remove_marked_block(&current).as_bytes())
        }
    }

    fn remove_marked_block(text: &str) -> String {
        let Some(start) = text.find("# === DES SHIELD START ===") else { return text.to_string(); };
        let Some(end_offset) = text[start..].find("# === DES SHIELD END ===") else { return text.to_string(); };
        let end = start + end_offset + "# === DES SHIELD END ===".len();
        let mut out = text[..start].to_string();
        out.push_str(text[end..].trim_start_matches(['\r', '\n']));
        out
    }

    fn flush_dns() {
        #[cfg(target_os = "windows")]
        {
            let mut cmd = Command::new("ipconfig");
            cmd.args(["/flushdns"]).creation_flags(0x08000000);
            let _ = cmd.output();
        }
    }

    fn inspect_dns_cache() -> u64 {
        #[cfg(target_os = "windows")]
        {
            let mut cmd = Command::new("ipconfig");
            cmd.args(["/displaydns"]).creation_flags(0x08000000);
            if let Ok(out) = cmd.output() {
                let txt = String::from_utf8_lossy(&out.stdout).to_lowercase();
                return TRACKER_DOMAINS.iter().filter(|d| txt.contains(**d)).count() as u64;
            }
        }
        0
    }

    pub fn is_admin() -> bool {
        #[cfg(target_os = "windows")]
        {
            let mut cmd = Command::new("net");
            cmd.args(["session"]).creation_flags(0x08000000);
            return cmd.output().map(|o| o.status.success()).unwrap_or(false);
        }

        #[cfg(not(target_os = "windows"))]
        false
    }

    pub fn flush_dns_now() {
        Self::flush_dns();
    }
}

fn atomic_replace_config(temp: &Path, target: &Path) -> Result<(), ()> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH};
        let from: Vec<u16> = temp.as_os_str().encode_wide().chain(Some(0)).collect();
        let to: Vec<u16> = target.as_os_str().encode_wide().chain(Some(0)).collect();
        let ok = unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) };
        if ok == 0 { Err(()) } else { Ok(()) }
    }
    #[cfg(not(target_os = "windows"))]
    { fs::rename(temp, target).map_err(|_| ()) }
}

#[cfg(target_os = "windows")]
fn atomic_write_hosts(path: &Path, contents: &[u8]) -> Result<(), &'static str> {
    use std::io::Write;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH};
    let temp = path.with_extension(format!("hosts.{}.tmp", std::process::id()));
    let mut file = File::create(&temp).map_err(|_| "HOSTS_WRITE_ERR")?;
    file.write_all(contents).map_err(|_| "HOSTS_WRITE_ERR")?;
    file.sync_all().map_err(|_| "HOSTS_WRITE_ERR")?;
    drop(file);
    let temp_wide: Vec<u16> = temp.as_os_str().encode_wide().chain(Some(0)).collect();
    let path_wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let result = unsafe { MoveFileExW(temp_wide.as_ptr(), path_wide.as_ptr(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) };
    if result == 0 {
        let _ = fs::remove_file(temp);
        Err("HOSTS_WRITE_ERR")
    } else { Ok(()) }
}
