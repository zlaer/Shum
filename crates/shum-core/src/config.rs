use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};

use crate::assets::{
    atomic_write_bytes, find_fake_blob, DEFAULT_DISCORD_UDP_FAKE, DEFAULT_GAME_UDP_FAKE,
};
use crate::error::{Result, ShumError};
use crate::lists::{ListKind, ListManager, DEFAULT_TG_CIDRS_V4, DEFAULT_TG_CIDRS_V6};
use crate::presets::PresetCatalog;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum GameFilterMode {
    #[default]
    Disabled,
    All,
    Tcp,
    Udp,
}

impl fmt::Display for GameFilterMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            GameFilterMode::Disabled => "disabled",
            GameFilterMode::All => "all",
            GameFilterMode::Tcp => "tcp",
            GameFilterMode::Udp => "udp",
        })
    }
}

impl FromStr for GameFilterMode {
    type Err = ShumError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "disabled" => Ok(GameFilterMode::Disabled),
            "all" => Ok(GameFilterMode::All),
            "tcp" => Ok(GameFilterMode::Tcp),
            "udp" => Ok(GameFilterMode::Udp),
            other => Err(ShumError::Validation(format!(
                "invalid game_filter mode '{other}' (expected disabled|all|tcp|udp)"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum IpSetMode {
    #[default]
    None,
    Loaded,
    Any,
}

impl fmt::Display for IpSetMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            IpSetMode::None => "none",
            IpSetMode::Loaded => "loaded",
            IpSetMode::Any => "any",
        })
    }
}

impl FromStr for IpSetMode {
    type Err = ShumError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "none" => Ok(IpSetMode::None),
            "loaded" => Ok(IpSetMode::Loaded),
            "any" => Ok(IpSetMode::Any),
            other => Err(ShumError::Validation(format!(
                "invalid ipset_mode '{other}' (expected none|loaded|any)"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MediaBoostMode {
    Auto,
    Economy,
    #[default]
    Balanced,
    Extreme,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MediaBoostProfile {
    pub h2_lanes_per_dc: usize,
    pub h2_pipeline_depth: usize,
    pub h2_channel_requests: usize,
    pub h2_channel_bytes: usize,
    pub h2_stream_window: u32,
    pub h2_conn_window: u32,
    pub socket_buffer_size: usize,
    pub prewarm_dcs: &'static [u16],
}

impl MediaBoostMode {
    pub const fn profile(self) -> MediaBoostProfile {
        match self {
            // Until the first resource sample, Auto must be safe on small devices.
            MediaBoostMode::Auto | MediaBoostMode::Economy => MediaBoostProfile {
                h2_lanes_per_dc: 2,
                h2_pipeline_depth: 6,
                h2_channel_requests: 32,
                h2_channel_bytes: 32 * 1024 * 1024,
                h2_stream_window: 1024 * 1024,
                h2_conn_window: 8 * 1024 * 1024,
                socket_buffer_size: 128 * 1024,
                prewarm_dcs: &[2, 4],
            },
            MediaBoostMode::Balanced => MediaBoostProfile {
                h2_lanes_per_dc: 4,
                h2_pipeline_depth: 12,
                h2_channel_requests: 64,
                h2_channel_bytes: 64 * 1024 * 1024,
                h2_stream_window: 2 * 1024 * 1024,
                h2_conn_window: 16 * 1024 * 1024,
                socket_buffer_size: 512 * 1024,
                prewarm_dcs: &[2, 4],
            },
            MediaBoostMode::Extreme => MediaBoostProfile {
                h2_lanes_per_dc: 6,
                h2_pipeline_depth: 20,
                h2_channel_requests: 128,
                h2_channel_bytes: 128 * 1024 * 1024,
                h2_stream_window: 4 * 1024 * 1024,
                h2_conn_window: 32 * 1024 * 1024,
                socket_buffer_size: 1024 * 1024,
                prewarm_dcs: &[1, 2, 3, 4, 5],
            },
        }
    }
}

impl fmt::Display for MediaBoostMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            MediaBoostMode::Auto => "auto",
            MediaBoostMode::Economy => "economy",
            MediaBoostMode::Balanced => "balanced",
            MediaBoostMode::Extreme => "extreme",
        })
    }
}

impl FromStr for MediaBoostMode {
    type Err = ShumError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(MediaBoostMode::Auto),
            "economy" => Ok(MediaBoostMode::Economy),
            "balanced" => Ok(MediaBoostMode::Balanced),
            "extreme" => Ok(MediaBoostMode::Extreme),
            other => Err(ShumError::Validation(format!(
                "invalid media_boost_mode '{other}' (expected auto|economy|balanced|extreme)"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    pub fn new(start: u16, end: u16) -> Result<Self> {
        if start == 0 || end == 0 {
            return Err(ShumError::Validation(
                "port range cannot contain port 0".to_string(),
            ));
        }
        if start > end {
            return Err(ShumError::Validation(format!(
                "invalid port range {start}-{end}: start > end"
            )));
        }
        Ok(Self { start, end })
    }

    pub fn parse_list(s: &str) -> Result<Vec<PortRange>> {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Err(ShumError::Validation(
                "port range list cannot be empty".to_string(),
            ));
        }
        let mut ranges = Vec::new();
        for item in trimmed.split(',') {
            if item.is_empty() || item.chars().any(char::is_whitespace) {
                return Err(ShumError::Validation(format!(
                    "invalid port range item '{item}' in '{s}'"
                )));
            }
            if let Some((a, b)) = item.split_once('-') {
                let start = parse_strict_port(a, "start port", s)?;
                let end = parse_strict_port(b, "end port", s)?;
                ranges.push(Self::new(start, end)?);
            } else {
                let port = parse_strict_port(item, "port", s)?;
                ranges.push(Self::new(port, port)?);
            }
        }
        Ok(ranges)
    }

    pub fn format_list(ranges: &[PortRange]) -> String {
        use std::fmt::Write;
        let mut out = String::with_capacity(ranges.len().saturating_mul(10));
        for (idx, r) in ranges.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            let _ = write!(out, "{r}");
        }
        out
    }
}

impl fmt::Display for PortRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.start == self.end {
            write!(f, "{}", self.start)
        } else {
            write!(f, "{}-{}", self.start, self.end)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DcRedirect {
    pub dc: u16,
    pub ip: IpAddr,
}

impl fmt::Display for DcRedirect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}={}", self.dc, self.ip)
    }
}

impl FromStr for DcRedirect {
    type Err = ShumError;

    fn from_str(s: &str) -> Result<Self> {
        let (dc_str, ip_str) = s.trim().split_once('=').ok_or_else(|| {
            ShumError::Validation(format!(
                "invalid dc_redirect '{s}' (expected <dc>=<ip>)"
            ))
        })?;
        let dc: u16 = dc_str.trim().parse().map_err(|_| {
            ShumError::Validation(format!("invalid DC id '{dc_str}' in dc_redirect"))
        })?;
        if dc == 0 {
            return Err(ShumError::Validation("DC id cannot be 0".to_string()));
        }
        let ip: IpAddr = ip_str.trim().parse().map_err(|_| {
            ShumError::Validation(format!("invalid IP '{ip_str}' in dc_redirect"))
        })?;
        Ok(Self { dc, ip })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ClientFilterMode {
    #[default]
    All,
    Include,
    Exclude,
}

impl fmt::Display for ClientFilterMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ClientFilterMode::All => "all",
            ClientFilterMode::Include => "include",
            ClientFilterMode::Exclude => "exclude",
        })
    }
}

impl FromStr for ClientFilterMode {
    type Err = ShumError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "all" | "" => Ok(ClientFilterMode::All),
            "include" => Ok(ClientFilterMode::Include),
            "exclude" => Ok(ClientFilterMode::Exclude),
            other => Err(ShumError::Validation(format!(
                "invalid client_filter_mode '{other}' (expected all|include|exclude)"
            ))),
        }
    }
}

pub fn normalize_mac(raw: &str) -> Option<String> {
    let s = raw.trim();
    let sep = if s.contains(':') {
        ':'
    } else if s.contains('-') {
        '-'
    } else {
        return None;
    };
    let parts: Vec<&str> = s.split(sep).collect();
    if parts.len() != 6 {
        return None;
    }
    let mut out = String::with_capacity(17);
    for (idx, part) in parts.iter().enumerate() {
        if part.len() != 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        if idx > 0 {
            out.push(':');
        }
        for ch in part.bytes() {
            out.push((ch as char).to_ascii_lowercase());
        }
    }
    Some(out)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalConfig {
    pub enabled: bool,
    pub log_level: String,
    pub run_dir: PathBuf,
    pub lists_dir: PathBuf,
    pub bin_dir: PathBuf,
    pub lua_dir: PathBuf,
    #[serde(default)]
    pub client_filter_mode: ClientFilterMode,
    #[serde(default)]
    pub client_ips: Vec<String>,
    #[serde(default)]
    pub client_macs: Vec<String>,
    #[serde(default)]
    pub lists_update_interval_hours: u16,
}

impl Default for GlobalConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            log_level: "info".to_string(),
            run_dir: PathBuf::from("/var/run/shum"),
            lists_dir: PathBuf::from("/etc/shum/lists"),
            bin_dir: PathBuf::from("/usr/share/shum/bin"),
            lua_dir: PathBuf::from("/usr/share/shum/lua"),
            client_filter_mode: ClientFilterMode::All,
            client_ips: Vec::new(),
            client_macs: Vec::new(),
            lists_update_interval_hours: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZapretConfig {
    pub enabled: bool,
    pub preset: String,
    pub game_filter: GameFilterMode,
    pub game_filter_tcp_ports: String,
    pub game_filter_udp_ports: String,
    pub ipset_mode: IpSetMode,
    pub discord_udp_fake: String,
    pub game_udp_fake: String,
    pub qnum: u16,
    pub fwmark: u32,
    pub bind_fix4: bool,
    pub bind_fix6: bool,
    pub flow_offload_exempt: bool,
    pub debug: bool,
    pub block_google_quic: bool,
    pub auto_hostlist: bool,
    pub auto_hostlist_fail_threshold: u16,
    pub auto_hostlist_fail_time: u64,
    pub watchdog_enabled: bool,
    pub watchdog_interval_secs: u64,
    pub nfq_packet_cutoff: u32,
    pub extra_args: String,
    pub custom_profiles: Vec<String>,
}

impl Default for ZapretConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            preset: "general".to_string(),
            game_filter: GameFilterMode::Disabled,
            game_filter_tcp_ports: "1024-65535".to_string(),
            game_filter_udp_ports: "1024-65535".to_string(),
            ipset_mode: IpSetMode::None,
            discord_udp_fake: DEFAULT_DISCORD_UDP_FAKE.to_string(),
            game_udp_fake: DEFAULT_GAME_UDP_FAKE.to_string(),
            qnum: 200,
            fwmark: 0x4000_0000,
            bind_fix4: true,
            bind_fix6: false,
            flow_offload_exempt: true,
            debug: false,
            block_google_quic: true,
            auto_hostlist: false,
            auto_hostlist_fail_threshold: 3,
            auto_hostlist_fail_time: 60,
            watchdog_enabled: false,
            watchdog_interval_secs: 300,
            nfq_packet_cutoff: 20,
            extra_args: String::new(),
            custom_profiles: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TgProxyConfig {
    pub transparent_enabled: bool,
    pub transparent_listen_v4: String,
    pub transparent_listen_v6: String,
    pub explicit_enabled: bool,
    pub explicit_listen: String,
    pub secret_hex: String,
    pub fake_tls_domain: String,
    pub dc_redirects: Vec<DcRedirect>,
    pub pool_size: usize,
    pub max_age_secs: u64,
    pub cf_proxy_domain: String,
    pub fallback_cfproxy: bool,
    pub tcp_fallback: bool,
    #[serde(default)]
    pub media_boost_mode: MediaBoostMode,
    /// Zero means derive a reserve from physical memory.
    #[serde(default)]
    pub auto_reserve_mib: usize,
    /// Optional upper bound, not a request to increase parallelism.
    #[serde(default)]
    pub auto_max_requests: usize,
    pub bypass_mark: u32,
    pub telegram_cidrs_v4: Vec<String>,
    pub telegram_cidrs_v6: Vec<String>,
}

impl Default for TgProxyConfig {
    fn default() -> Self {
        let default_ip = IpAddr::V4(Ipv4Addr::new(149, 154, 167, 220));
        Self {
            transparent_enabled: true,
            transparent_listen_v4: "0.0.0.0:1443".to_string(),
            transparent_listen_v6: "[::]:1443".to_string(),
            explicit_enabled: false,
            explicit_listen: "0.0.0.0:1080".to_string(),
            secret_hex: String::new(),
            fake_tls_domain: "www.cloudflare.com".to_string(),
            dc_redirects: vec![
                DcRedirect {
                    dc: 1,
                    ip: default_ip,
                },
                DcRedirect {
                    dc: 2,
                    ip: default_ip,
                },
                DcRedirect {
                    dc: 3,
                    ip: default_ip,
                },
                DcRedirect {
                    dc: 4,
                    ip: default_ip,
                },
                DcRedirect {
                    dc: 5,
                    ip: default_ip,
                },
                DcRedirect {
                    dc: 203,
                    ip: default_ip,
                },
            ],
            pool_size: 4,
            max_age_secs: 120,
            cf_proxy_domain: String::new(),
            fallback_cfproxy: true,
            tcp_fallback: true,
            media_boost_mode: MediaBoostMode::Balanced,
            auto_reserve_mib: 0,
            auto_max_requests: 0,
            bypass_mark: 0x0800_0000,
            telegram_cidrs_v4: DEFAULT_TG_CIDRS_V4
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            telegram_cidrs_v6: DEFAULT_TG_CIDRS_V6
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ShumConfig {
    pub global: GlobalConfig,
    pub zapret: ZapretConfig,
    pub tg_proxy: TgProxyConfig,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UciSection {
    Global,
    Zapret,
    TgProxy,
}

impl ShumConfig {
    pub fn from_uci(path: impl AsRef<Path>) -> Result<Self> {
        let content = fs::read_to_string(path)?;
        Self::from_uci_str(&content)
    }

    pub fn from_uci_str(input: &str) -> Result<Self> {
        let mut cfg = ShumConfig::default();
        let mut current_section: Option<UciSection> = None;
        let mut seen_dc_list = false;
        let mut seen_v4_list = false;
        let mut seen_v6_list = false;
        let mut seen_custom_profiles = false;
        let mut seen_client_ips = false;
        let mut seen_client_macs = false;

        for (idx, raw_line) in input.lines().enumerate() {
            let line_no = idx + 1;
            let tokens = tokenize_uci_line(raw_line, line_no)?;
            if tokens.is_empty() {
                continue;
            }

            match tokens[0].as_str() {
                "config" => {
                    if tokens.len() < 2 || tokens.len() > 3 {
                        return Err(ShumError::UciParse {
                            line: line_no,
                            message: "expected 'config <type> [name]'".to_string(),
                        });
                    }
                    let sec_type = tokens[1].as_str();
                    let sec_name = tokens.get(2).map(String::as_str);
                    current_section = match (sec_type, sec_name) {
                        ("main", Some("global") | None) => Some(UciSection::Global),
                        ("zapret", Some("zapret") | None) => Some(UciSection::Zapret),
                        ("tg_proxy", Some("tg_proxy") | None) => Some(UciSection::TgProxy),
                        _ => {
                            return Err(ShumError::UciParse {
                                line: line_no,
                                message: format!(
                                    "unknown UCI section: {sec_type} {}",
                                    sec_name.unwrap_or("")
                                ),
                            });
                        }
                    };
                }
                "option" => {
                    let section = current_section.ok_or_else(|| ShumError::UciParse {
                        line: line_no,
                        message: "'option' outside of any 'config' section".to_string(),
                    })?;
                    if tokens.len() != 3 {
                        return Err(ShumError::UciParse {
                            line: line_no,
                            message: "expected 'option <key> <value>'".to_string(),
                        });
                    }
                    let key = tokens[1].as_str();
                    let val = tokens[2].as_str();
                    apply_uci_option(&mut cfg, section, key, val, line_no)?;
                }
                "list" => {
                    let section = current_section.ok_or_else(|| ShumError::UciParse {
                        line: line_no,
                        message: "'list' outside of any 'config' section".to_string(),
                    })?;
                    if tokens.len() != 3 {
                        return Err(ShumError::UciParse {
                            line: line_no,
                            message: "expected 'list <key> <value>'".to_string(),
                        });
                    }
                    let key = tokens[1].as_str();
                    let val = tokens[2].as_str();
                    match (section, key) {
                        (UciSection::Global, "client_ips") => {
                            if !seen_client_ips {
                                cfg.global.client_ips.clear();
                                seen_client_ips = true;
                            }
                            if !val.trim().is_empty() {
                                cfg.global.client_ips.push(val.trim().to_string());
                            }
                        }
                        (UciSection::Global, "client_macs") => {
                            if !seen_client_macs {
                                cfg.global.client_macs.clear();
                                seen_client_macs = true;
                            }
                            if !val.trim().is_empty() {
                                cfg.global.client_macs.push(val.trim().to_string());
                            }
                        }
                        (UciSection::Zapret, "custom_profiles") => {
                            if !seen_custom_profiles {
                                cfg.zapret.custom_profiles.clear();
                                seen_custom_profiles = true;
                            }
                            if !val.trim().is_empty() {
                                cfg.zapret.custom_profiles.push(val.to_string());
                            }
                        }
                        (UciSection::TgProxy, "dc_redirects") => {
                            if !seen_dc_list {
                                cfg.tg_proxy.dc_redirects.clear();
                                seen_dc_list = true;
                            }
                            if !val.trim().is_empty() {
                                let parsed: DcRedirect =
                                    val.parse().map_err(|e: ShumError| ShumError::UciParse {
                                        line: line_no,
                                        message: e.to_string(),
                                    })?;
                                cfg.tg_proxy.dc_redirects.push(parsed);
                            }
                        }
                        (UciSection::TgProxy, "cf_worker_domains") => {
                            // Legacy compatibility: silently ignore deprecated Cloudflare Worker entries
                            // if present in an older /etc/config/shum preserved across upgrades.
                        }
                        (UciSection::TgProxy, "telegram_cidrs_v4") => {
                            if !val.trim().is_empty() {
                                if !seen_v4_list {
                                    cfg.tg_proxy.telegram_cidrs_v4.clear();
                                    seen_v4_list = true;
                                }
                                cfg.tg_proxy.telegram_cidrs_v4.push(val.trim().to_string());
                            }
                        }
                        (UciSection::TgProxy, "telegram_cidrs_v6") => {
                            if !val.trim().is_empty() {
                                if !seen_v6_list {
                                    cfg.tg_proxy.telegram_cidrs_v6.clear();
                                    seen_v6_list = true;
                                }
                                cfg.tg_proxy.telegram_cidrs_v6.push(val.trim().to_string());
                            }
                        }
                        _ => {
                            return Err(ShumError::UciParse {
                                line: line_no,
                                message: format!("unknown UCI list '{key}'"),
                            });
                        }
                    }
                }
                other => {
                    return Err(ShumError::UciParse {
                        line: line_no,
                        message: format!("unexpected UCI keyword '{other}'"),
                    });
                }
            }
        }

        Ok(cfg)
    }

    pub fn to_uci(&self) -> String {
        let mut out = String::new();
        out.push_str("config main 'global'\n");
        out.push_str(&format!(
            "\toption enabled '{}'\n",
            if self.global.enabled { "1" } else { "0" }
        ));
        out.push_str(&format!(
            "\toption log_level '{}'\n",
            escape_uci(&self.global.log_level)
        ));
        out.push_str(&format!(
            "\toption run_dir '{}'\n",
            escape_uci(&self.global.run_dir.to_string_lossy())
        ));
        out.push_str(&format!(
            "\toption lists_dir '{}'\n",
            escape_uci(&self.global.lists_dir.to_string_lossy())
        ));
        out.push_str(&format!(
            "\toption bin_dir '{}'\n",
            escape_uci(&self.global.bin_dir.to_string_lossy())
        ));
        out.push_str(&format!(
            "\toption lua_dir '{}'\n",
            escape_uci(&self.global.lua_dir.to_string_lossy())
        ));
        out.push_str(&format!(
            "\toption client_filter_mode '{}'\n",
            self.global.client_filter_mode
        ));
        out.push_str(&format!(
            "\toption lists_update_interval_hours '{}'\n",
            self.global.lists_update_interval_hours
        ));
        for ip in &self.global.client_ips {
            out.push_str(&format!("\tlist client_ips '{}'\n", escape_uci(ip)));
        }
        for mac in &self.global.client_macs {
            out.push_str(&format!("\tlist client_macs '{}'\n", escape_uci(mac)));
        }

        out.push_str("\nconfig zapret 'zapret'\n");
        out.push_str(&format!(
            "\toption enabled '{}'\n",
            if self.zapret.enabled { "1" } else { "0" }
        ));
        out.push_str(&format!(
            "\toption preset '{}'\n",
            escape_uci(&self.zapret.preset)
        ));
        out.push_str(&format!(
            "\toption game_filter '{}'\n",
            self.zapret.game_filter
        ));
        out.push_str(&format!(
            "\toption game_filter_tcp_ports '{}'\n",
            escape_uci(&self.zapret.game_filter_tcp_ports)
        ));
        out.push_str(&format!(
            "\toption game_filter_udp_ports '{}'\n",
            escape_uci(&self.zapret.game_filter_udp_ports)
        ));
        out.push_str(&format!(
            "\toption ipset_mode '{}'\n",
            self.zapret.ipset_mode
        ));
        out.push_str(&format!(
            "\toption discord_udp_fake '{}'\n",
            escape_uci(&self.zapret.discord_udp_fake)
        ));
        out.push_str(&format!(
            "\toption game_udp_fake '{}'\n",
            escape_uci(&self.zapret.game_udp_fake)
        ));
        out.push_str(&format!("\toption qnum '{}'\n", self.zapret.qnum));
        out.push_str(&format!(
            "\toption fwmark '0x{:08x}'\n",
            self.zapret.fwmark
        ));
        out.push_str(&format!(
            "\toption bind_fix4 '{}'\n",
            if self.zapret.bind_fix4 { "1" } else { "0" }
        ));
        out.push_str(&format!(
            "\toption bind_fix6 '{}'\n",
            if self.zapret.bind_fix6 { "1" } else { "0" }
        ));
        out.push_str(&format!(
            "\toption flow_offload_exempt '{}'\n",
            if self.zapret.flow_offload_exempt {
                "1"
            } else {
                "0"
            }
        ));
        out.push_str(&format!(
            "\toption debug '{}'\n",
            if self.zapret.debug { "1" } else { "0" }
        ));
        out.push_str(&format!(
            "\toption block_google_quic '{}'\n",
            if self.zapret.block_google_quic {
                "1"
            } else {
                "0"
            }
        ));
        out.push_str(&format!(
            "\toption auto_hostlist '{}'\n",
            if self.zapret.auto_hostlist { "1" } else { "0" }
        ));
        out.push_str(&format!(
            "\toption auto_hostlist_fail_threshold '{}'\n",
            self.zapret.auto_hostlist_fail_threshold
        ));
        out.push_str(&format!(
            "\toption auto_hostlist_fail_time '{}'\n",
            self.zapret.auto_hostlist_fail_time
        ));
        out.push_str(&format!(
            "\toption watchdog_enabled '{}'\n",
            if self.zapret.watchdog_enabled {
                "1"
            } else {
                "0"
            }
        ));
        out.push_str(&format!(
            "\toption watchdog_interval_secs '{}'\n",
            self.zapret.watchdog_interval_secs
        ));
        out.push_str(&format!(
            "\toption nfq_packet_cutoff '{}'\n",
            self.zapret.nfq_packet_cutoff
        ));
        out.push_str(&format!(
            "\toption extra_args '{}'\n",
            escape_uci(&self.zapret.extra_args)
        ));
        for prof in &self.zapret.custom_profiles {
            out.push_str(&format!("\tlist custom_profiles '{}'\n", escape_uci(prof)));
        }

        out.push_str("\nconfig tg_proxy 'tg_proxy'\n");
        out.push_str(&format!(
            "\toption transparent_enabled '{}'\n",
            if self.tg_proxy.transparent_enabled {
                "1"
            } else {
                "0"
            }
        ));
        out.push_str(&format!(
            "\toption transparent_listen_v4 '{}'\n",
            escape_uci(&self.tg_proxy.transparent_listen_v4)
        ));
        out.push_str(&format!(
            "\toption transparent_listen_v6 '{}'\n",
            escape_uci(&self.tg_proxy.transparent_listen_v6)
        ));
        out.push_str(&format!(
            "\toption explicit_enabled '{}'\n",
            if self.tg_proxy.explicit_enabled {
                "1"
            } else {
                "0"
            }
        ));
        out.push_str(&format!(
            "\toption explicit_listen '{}'\n",
            escape_uci(&self.tg_proxy.explicit_listen)
        ));
        out.push_str(&format!(
            "\toption secret_hex '{}'\n",
            escape_uci(&self.tg_proxy.secret_hex)
        ));
        out.push_str(&format!(
            "\toption fake_tls_domain '{}'\n",
            escape_uci(&self.tg_proxy.fake_tls_domain)
        ));
        for dc in &self.tg_proxy.dc_redirects {
            out.push_str(&format!("\tlist dc_redirects '{dc}'\n"));
        }
        out.push_str(&format!(
            "\toption pool_size '{}'\n",
            self.tg_proxy.pool_size
        ));
        out.push_str(&format!(
            "\toption max_age_secs '{}'\n",
            self.tg_proxy.max_age_secs
        ));
        out.push_str(&format!(
            "\toption cf_proxy_domain '{}'\n",
            escape_uci(&self.tg_proxy.cf_proxy_domain)
        ));
        out.push_str(&format!(
            "\toption fallback_cfproxy '{}'\n",
            if self.tg_proxy.fallback_cfproxy {
                "1"
            } else {
                "0"
            }
        ));
        out.push_str(&format!(
            "\toption tcp_fallback '{}'\n",
            if self.tg_proxy.tcp_fallback { "1" } else { "0" }
        ));
        out.push_str(&format!(
            "\toption media_boost_mode '{}'\n",
            self.tg_proxy.media_boost_mode
        ));
        for (key, value) in [
            ("auto_reserve_mib", self.tg_proxy.auto_reserve_mib),
            ("auto_max_requests", self.tg_proxy.auto_max_requests),
        ] {
            if value != 0 {
                out.push_str(&format!("\toption {key} '{value}'\n"));
            }
        }
        out.push_str(&format!(
            "\toption bypass_mark '0x{:08x}'\n",
            self.tg_proxy.bypass_mark
        ));
        for cidr in &self.tg_proxy.telegram_cidrs_v4 {
            out.push_str(&format!(
                "\tlist telegram_cidrs_v4 '{}'\n",
                escape_uci(cidr)
            ));
        }
        for cidr in &self.tg_proxy.telegram_cidrs_v6 {
            out.push_str(&format!(
                "\tlist telegram_cidrs_v6 '{}'\n",
                escape_uci(cidr)
            ));
        }
        out
    }

    pub fn validate(&self) -> Result<()> {
        if !matches!(
            self.global.log_level.as_str(),
            "trace" | "debug" | "info" | "warn" | "error"
        ) {
            return Err(ShumError::Validation(format!(
                "invalid log_level '{}'",
                self.global.log_level
            )));
        }

        for (label, path) in [
            ("global.run_dir", &self.global.run_dir),
            ("global.lists_dir", &self.global.lists_dir),
            ("global.bin_dir", &self.global.bin_dir),
            ("global.lua_dir", &self.global.lua_dir),
        ] {
            let s = path.to_string_lossy();
            if s.trim().is_empty() {
                return Err(ShumError::Validation(
                    "global directory paths (run_dir/lists_dir/bin_dir/lua_dir) cannot be empty"
                        .to_string(),
                ));
            }
            reject_uci_newlines(label, &s)?;
        }

        reject_uci_newlines("zapret.preset", &self.zapret.preset)?;
        reject_uci_newlines("zapret.game_filter_tcp_ports", &self.zapret.game_filter_tcp_ports)?;
        reject_uci_newlines("zapret.game_filter_udp_ports", &self.zapret.game_filter_udp_ports)?;
        reject_uci_newlines("zapret.discord_udp_fake", &self.zapret.discord_udp_fake)?;
        reject_uci_newlines("zapret.game_udp_fake", &self.zapret.game_udp_fake)?;
        reject_uci_newlines("zapret.extra_args", &self.zapret.extra_args)?;
        for (i, prof) in self.zapret.custom_profiles.iter().enumerate() {
            reject_uci_newlines(&format!("zapret.custom_profiles[{i}]"), prof)?;
        }
        reject_uci_newlines("tg_proxy.secret_hex", &self.tg_proxy.secret_hex)?;
        reject_uci_newlines("tg_proxy.fake_tls_domain", &self.tg_proxy.fake_tls_domain)?;
        reject_uci_newlines("tg_proxy.cf_proxy_domain", &self.tg_proxy.cf_proxy_domain)?;

        if self.global.lists_update_interval_hours > 168 {
            return Err(ShumError::Validation(
                "global.lists_update_interval_hours must be between 0 and 168".to_string(),
            ));
        }
        for entry in &self.global.client_ips {
            let trimmed = entry.trim();
            reject_uci_newlines("global.client_ips", trimmed)?;
            if trimmed.parse::<IpAddr>().is_err() && trimmed.parse::<IpNet>().is_err() {
                return Err(ShumError::Validation(format!(
                    "invalid global.client_ips entry '{trimmed}' (expected IP or CIDR)"
                )));
            }
        }
        for entry in &self.global.client_macs {
            let trimmed = entry.trim();
            reject_uci_newlines("global.client_macs", trimmed)?;
            if normalize_mac(trimmed).is_none() {
                return Err(ShumError::Validation(format!(
                    "invalid global.client_macs entry '{trimmed}' (expected aa:bb:cc:dd:ee:ff)"
                )));
            }
        }

        if PresetCatalog::get(&self.zapret.preset).is_none() {
            return Err(ShumError::UnknownPreset(self.zapret.preset.clone()));
        }

        PortRange::parse_list(&self.zapret.game_filter_tcp_ports)?;
        PortRange::parse_list(&self.zapret.game_filter_udp_ports)?;

        if find_fake_blob(&self.zapret.discord_udp_fake).is_none() {
            return Err(ShumError::UnknownBlob(self.zapret.discord_udp_fake.clone()));
        }
        if find_fake_blob(&self.zapret.game_udp_fake).is_none() {
            return Err(ShumError::UnknownBlob(self.zapret.game_udp_fake.clone()));
        }

        if self.zapret.fwmark == 0 {
            return Err(ShumError::Validation(
                "zapret.fwmark cannot be 0".to_string(),
            ));
        }
        if !(1..=20).contains(&self.zapret.auto_hostlist_fail_threshold) {
            return Err(ShumError::Validation(
                "zapret.auto_hostlist_fail_threshold must be between 1 and 20".to_string(),
            ));
        }
        if !(5..=600).contains(&self.zapret.auto_hostlist_fail_time) {
            return Err(ShumError::Validation(
                "zapret.auto_hostlist_fail_time must be between 5 and 600".to_string(),
            ));
        }
        if !(60..=3600).contains(&self.zapret.watchdog_interval_secs) {
            return Err(ShumError::Validation(
                "zapret.watchdog_interval_secs must be between 60 and 3600".to_string(),
            ));
        }
        if self.zapret.nfq_packet_cutoff > 200 {
            return Err(ShumError::Validation(
                "zapret.nfq_packet_cutoff must be between 0 and 200".to_string(),
            ));
        }
        if self.tg_proxy.bypass_mark == 0 {
            return Err(ShumError::Validation(
                "tg_proxy.bypass_mark cannot be 0".to_string(),
            ));
        }
        if self.tg_proxy.bypass_mark == self.zapret.fwmark {
            return Err(ShumError::Validation(
                "tg_proxy.bypass_mark must be distinct from zapret.fwmark".to_string(),
            ));
        }

        self.tg_proxy
            .transparent_listen_v4
            .parse::<SocketAddr>()
            .map_err(|e| {
                ShumError::Validation(format!(
                    "invalid transparent_listen_v4 '{}': {e}",
                    self.tg_proxy.transparent_listen_v4
                ))
            })?;
        self.tg_proxy
            .transparent_listen_v6
            .parse::<SocketAddr>()
            .map_err(|e| {
                ShumError::Validation(format!(
                    "invalid transparent_listen_v6 '{}': {e}",
                    self.tg_proxy.transparent_listen_v6
                ))
            })?;
        self.tg_proxy
            .explicit_listen
            .parse::<SocketAddr>()
            .map_err(|e| {
                ShumError::Validation(format!(
                    "invalid explicit_listen '{}': {e}",
                    self.tg_proxy.explicit_listen
                ))
            })?;

        let secret = self.tg_proxy.secret_hex.trim();
        if self.tg_proxy.explicit_enabled {
            if !is_valid_mtproto_secret(secret) {
                return Err(ShumError::Validation(
                    "tg_proxy.secret_hex must be 32-hex, dd<32hex>, or ee<32hex><domainhex> when explicit_enabled=1"
                        .to_string(),
                ));
            }
        } else if !secret.is_empty() && !is_valid_mtproto_secret(secret) {
            return Err(ShumError::Validation(
                "tg_proxy.secret_hex must be empty, 32-hex, dd<32hex>, or ee<32hex><domainhex>"
                    .to_string(),
            ));
        }

        for dc in &self.tg_proxy.dc_redirects {
            if dc.dc == 0 {
                return Err(ShumError::Validation(
                    "tg_proxy.dc_redirects DC id cannot be 0".to_string(),
                ));
            }
        }

        if self.tg_proxy.auto_max_requests > 20 || self.tg_proxy.auto_reserve_mib > 4096 {
            return Err(ShumError::Validation(
                "auto_max_requests must be 0..20 and auto_reserve_mib 0..4096".into(),
            ));
        }
        if self.tg_proxy.pool_size == 0 {
            return Err(ShumError::Validation(
                "tg_proxy.pool_size must be >= 1".to_string(),
            ));
        }
        if self.tg_proxy.max_age_secs < 10 {
            return Err(ShumError::Validation(
                "tg_proxy.max_age_secs must be >= 10".to_string(),
            ));
        }

        for cidr in &self.tg_proxy.telegram_cidrs_v4 {
            cidr.parse::<Ipv4Net>().map_err(|e| {
                ShumError::Validation(format!("invalid telegram_cidrs_v4 '{cidr}': {e}"))
            })?;
        }
        for cidr in &self.tg_proxy.telegram_cidrs_v6 {
            cidr.parse::<Ipv6Net>().map_err(|e| {
                ShumError::Validation(format!("invalid telegram_cidrs_v6 '{cidr}': {e}"))
            })?;
        }

        Ok(())
    }
}

fn parse_strict_port(s: &str, label: &str, list: &str) -> Result<u16> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ShumError::Validation(format!(
            "invalid {label} '{s}' in '{list}'"
        )));
    }
    s.parse::<u16>()
        .map_err(|_| ShumError::Validation(format!("invalid {label} '{s}' in '{list}'")))
}

fn reject_uci_newlines(field: &str, val: &str) -> Result<()> {
    if val.chars().any(|c| matches!(c, '\n' | '\r' | '\0')) {
        return Err(ShumError::Validation(format!(
            "{field} cannot contain newline, carriage return, or NUL characters"
        )));
    }
    Ok(())
}

fn escape_uci(s: &str) -> std::borrow::Cow<'_, str> {
    if !s.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0' | b'\'')) {
        return std::borrow::Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '\r' | '\n' | '\0' => out.push(' '),
            '\'' => out.push_str("'\\''"),
            _ => out.push(ch),
        }
    }
    std::borrow::Cow::Owned(out)
}

fn tokenize_uci_line(line: &str, line_no: usize) -> Result<Vec<String>> {
    let mut tokens = Vec::new();
    let mut chars = line.chars().peekable();

    while let Some(&c) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
            continue;
        }
        if c == '#' {
            break;
        }
        let mut token = String::new();
        while let Some(&ch) = chars.peek() {
            if ch.is_whitespace() || ch == '#' {
                break;
            }
            if ch == '\'' {
                chars.next();
                let mut closed = false;
                for q in chars.by_ref() {
                    if q == '\'' {
                        closed = true;
                        break;
                    }
                    token.push(q);
                }
                if !closed {
                    return Err(ShumError::UciParse {
                        line: line_no,
                        message: "unterminated single-quoted string".to_string(),
                    });
                }
            } else if ch == '"' {
                chars.next();
                let mut closed = false;
                while let Some(q) = chars.next() {
                    if q == '"' {
                        closed = true;
                        break;
                    }
                    if q == '\\' {
                        if let Some(esc) = chars.next() {
                            token.push(esc);
                        } else {
                            return Err(ShumError::UciParse {
                                line: line_no,
                                message: "unterminated escape in double-quoted string".to_string(),
                            });
                        }
                    } else {
                        token.push(q);
                    }
                }
                if !closed {
                    return Err(ShumError::UciParse {
                        line: line_no,
                        message: "unterminated double-quoted string".to_string(),
                    });
                }
            } else if ch == '\\' {
                chars.next();
                if let Some(esc) = chars.next() {
                    token.push(esc);
                } else {
                    return Err(ShumError::UciParse {
                        line: line_no,
                        message: "unterminated escape sequence".to_string(),
                    });
                }
            } else {
                token.push(ch);
                chars.next();
            }
        }
        tokens.push(token);
    }

    Ok(tokens)
}

fn parse_bool(val: &str, line_no: usize) -> Result<bool> {
    let t = val.trim();
    if t == "1"
        || t.eq_ignore_ascii_case("true")
        || t.eq_ignore_ascii_case("yes")
        || t.eq_ignore_ascii_case("on")
    {
        Ok(true)
    } else if t == "0"
        || t.eq_ignore_ascii_case("false")
        || t.eq_ignore_ascii_case("no")
        || t.eq_ignore_ascii_case("off")
    {
        Ok(false)
    } else {
        Err(ShumError::UciParse {
            line: line_no,
            message: format!("invalid boolean '{t}'"),
        })
    }
}

fn parse_u32_hex_or_dec(val: &str, line_no: usize) -> Result<u32> {
    let trimmed = val.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).map_err(|_| ShumError::UciParse {
            line: line_no,
            message: format!("invalid hex integer '{trimmed}'"),
        })
    } else {
        trimmed.parse::<u32>().map_err(|_| ShumError::UciParse {
            line: line_no,
            message: format!("invalid integer '{trimmed}'"),
        })
    }
}

fn apply_uci_option(
    cfg: &mut ShumConfig,
    section: UciSection,
    key: &str,
    val: &str,
    line_no: usize,
) -> Result<()> {
    match (section, key) {
        (UciSection::Global, "enabled") => cfg.global.enabled = parse_bool(val, line_no)?,
        (UciSection::Global, "log_level") => cfg.global.log_level = val.trim().to_string(),
        (UciSection::Global, "run_dir") => cfg.global.run_dir = PathBuf::from(val.trim()),
        (UciSection::Global, "lists_dir") => cfg.global.lists_dir = PathBuf::from(val.trim()),
        (UciSection::Global, "bin_dir") => cfg.global.bin_dir = PathBuf::from(val.trim()),
        (UciSection::Global, "lua_dir") => cfg.global.lua_dir = PathBuf::from(val.trim()),
        (UciSection::Global, "client_filter_mode") => {
            cfg.global.client_filter_mode =
                val.parse().map_err(|e: ShumError| ShumError::UciParse {
                    line: line_no,
                    message: e.to_string(),
                })?;
        }
        (UciSection::Global, "lists_update_interval_hours") => {
            cfg.global.lists_update_interval_hours =
                val.trim().parse().map_err(|_| ShumError::UciParse {
                    line: line_no,
                    message: format!("invalid lists_update_interval_hours '{val}'"),
                })?;
        }

        (UciSection::Zapret, "enabled") => cfg.zapret.enabled = parse_bool(val, line_no)?,
        (UciSection::Zapret, "preset") => cfg.zapret.preset = val.trim().to_string(),
        (UciSection::Zapret, "game_filter") => {
            cfg.zapret.game_filter = val.parse().map_err(|e: ShumError| ShumError::UciParse {
                line: line_no,
                message: e.to_string(),
            })?;
        }
        (UciSection::Zapret, "game_filter_tcp_ports") => {
            cfg.zapret.game_filter_tcp_ports = val.trim().to_string();
        }
        (UciSection::Zapret, "game_filter_udp_ports") => {
            cfg.zapret.game_filter_udp_ports = val.trim().to_string();
        }
        (UciSection::Zapret, "ipset_mode") => {
            cfg.zapret.ipset_mode = val.parse().map_err(|e: ShumError| ShumError::UciParse {
                line: line_no,
                message: e.to_string(),
            })?;
        }
        (UciSection::Zapret, "discord_udp_fake") => {
            cfg.zapret.discord_udp_fake = val.trim().to_string();
        }
        (UciSection::Zapret, "game_udp_fake") => {
            cfg.zapret.game_udp_fake = val.trim().to_string();
        }
        (UciSection::Zapret, "qnum") => {
            cfg.zapret.qnum = val.trim().parse().map_err(|_| ShumError::UciParse {
                line: line_no,
                message: format!("invalid qnum '{val}'"),
            })?;
        }
        (UciSection::Zapret, "fwmark") => {
            cfg.zapret.fwmark = parse_u32_hex_or_dec(val, line_no)?;
        }
        (UciSection::Zapret, "bind_fix4") => cfg.zapret.bind_fix4 = parse_bool(val, line_no)?,
        (UciSection::Zapret, "bind_fix6") => cfg.zapret.bind_fix6 = parse_bool(val, line_no)?,
        (UciSection::Zapret, "flow_offload_exempt") => {
            cfg.zapret.flow_offload_exempt = parse_bool(val, line_no)?;
        }
        (UciSection::Zapret, "debug") => cfg.zapret.debug = parse_bool(val, line_no)?,
        (UciSection::Zapret, "block_google_quic") => {
            cfg.zapret.block_google_quic = parse_bool(val, line_no)?;
        }
        (UciSection::Zapret, "auto_hostlist") => {
            cfg.zapret.auto_hostlist = parse_bool(val, line_no)?;
        }
        (UciSection::Zapret, "auto_hostlist_fail_threshold") => {
            cfg.zapret.auto_hostlist_fail_threshold =
                val.trim().parse().map_err(|_| ShumError::UciParse {
                    line: line_no,
                    message: format!("invalid auto_hostlist_fail_threshold '{val}'"),
                })?;
        }
        (UciSection::Zapret, "auto_hostlist_fail_time") => {
            cfg.zapret.auto_hostlist_fail_time =
                val.trim().parse().map_err(|_| ShumError::UciParse {
                    line: line_no,
                    message: format!("invalid auto_hostlist_fail_time '{val}'"),
                })?;
        }
        (UciSection::Zapret, "watchdog_enabled") => {
            cfg.zapret.watchdog_enabled = parse_bool(val, line_no)?;
        }
        (UciSection::Zapret, "watchdog_interval_secs") => {
            cfg.zapret.watchdog_interval_secs =
                val.trim().parse().map_err(|_| ShumError::UciParse {
                    line: line_no,
                    message: format!("invalid watchdog_interval_secs '{val}'"),
                })?;
        }
        (UciSection::Zapret, "nfq_packet_cutoff") => {
            cfg.zapret.nfq_packet_cutoff =
                val.trim().parse().map_err(|_| ShumError::UciParse {
                    line: line_no,
                    message: format!("invalid nfq_packet_cutoff '{val}'"),
                })?;
        }
        (UciSection::Zapret, "extra_args") => cfg.zapret.extra_args = val.trim().to_string(),

        (UciSection::TgProxy, "transparent_enabled") => {
            cfg.tg_proxy.transparent_enabled = parse_bool(val, line_no)?;
        }
        (UciSection::TgProxy, "transparent_listen_v4") => {
            cfg.tg_proxy.transparent_listen_v4 = val.trim().to_string();
        }
        (UciSection::TgProxy, "transparent_listen_v6") => {
            cfg.tg_proxy.transparent_listen_v6 = val.trim().to_string();
        }
        (UciSection::TgProxy, "explicit_enabled") => {
            cfg.tg_proxy.explicit_enabled = parse_bool(val, line_no)?;
        }
        (UciSection::TgProxy, "explicit_listen") => {
            cfg.tg_proxy.explicit_listen = val.trim().to_string();
        }
        (UciSection::TgProxy, "secret_hex") => cfg.tg_proxy.secret_hex = val.trim().to_string(),
        (UciSection::TgProxy, "fake_tls_domain") => {
            cfg.tg_proxy.fake_tls_domain = val.trim().to_string();
        }
        (UciSection::TgProxy, "pool_size") => {
            cfg.tg_proxy.pool_size = val.trim().parse().map_err(|_| ShumError::UciParse {
                line: line_no,
                message: format!("invalid pool_size '{val}'"),
            })?;
        }
        (UciSection::TgProxy, "max_age_secs") => {
            cfg.tg_proxy.max_age_secs = val.trim().parse().map_err(|_| ShumError::UciParse {
                line: line_no,
                message: format!("invalid max_age_secs '{val}'"),
            })?;
        }
        (UciSection::TgProxy, "cf_proxy_domain") => {
            cfg.tg_proxy.cf_proxy_domain = val.trim().to_string();
        }
        (UciSection::TgProxy, "fallback_cfproxy") => {
            cfg.tg_proxy.fallback_cfproxy = parse_bool(val, line_no)?;
        }
        (UciSection::TgProxy, "tcp_fallback") => {
            cfg.tg_proxy.tcp_fallback = parse_bool(val, line_no)?;
        }
        (UciSection::TgProxy, "auto_reserve_mib" | "auto_max_requests") => {
            let value = val.trim().parse().map_err(|_| ShumError::UciParse {
                line: line_no,
                message: format!("invalid {key} '{val}'"),
            })?;
            if key == "auto_reserve_mib" {
                cfg.tg_proxy.auto_reserve_mib = value;
            } else {
                cfg.tg_proxy.auto_max_requests = value;
            }
        }
        (UciSection::TgProxy, "media_boost_mode") => {
            cfg.tg_proxy.media_boost_mode =
                val.parse::<MediaBoostMode>().map_err(|e| ShumError::UciParse {
                line: line_no,
                message: e.to_string(),
            })?;
        }
        (UciSection::TgProxy, "bypass_mark") => {
            cfg.tg_proxy.bypass_mark = parse_u32_hex_or_dec(val, line_no)?;
        }
        _ => {
            return Err(ShumError::UciParse {
                line: line_no,
                message: format!("unknown UCI option '{key}'"),
            });
        }
    }
    Ok(())
}

/// Accepts every MTProto secret form understood by `parse_secret`:
/// 32 hex chars (dd, or ee when a fake-TLS domain is configured),
/// `dd<32hex>`, and `ee<32hex><domainhex>`.
fn is_valid_mtproto_secret(secret: &str) -> bool {
    fn hex16(value: &str) -> bool {
        value.len() == 32 && value.bytes().all(|b| b.is_ascii_hexdigit())
    }

    if hex16(secret) {
        return true;
    }
    if secret.len() >= 2 && secret.as_bytes()[..2].eq_ignore_ascii_case(b"dd") {
        return hex16(&secret[2..]);
    }
    if secret.len() >= 2 && secret.as_bytes()[..2].eq_ignore_ascii_case(b"ee") {
        let rest = &secret[2..];
        return rest.len() >= 34
            && rest.len() % 2 == 0
            && rest.bytes().all(|b| b.is_ascii_hexdigit());
    }
    false
}

const BACKUP_LISTS: &[ListKind] = &[
    ListKind::ListGeneralUser,
    ListKind::ListAuto,
    ListKind::ListExcludeUser,
    ListKind::IpsetExcludeUser,
    ListKind::TgCidrs,
];

/// Portable JSON snapshot of `/etc/config/shum` and user-editable domain/IP lists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShumBackupBundle {
    pub format_version: u32,
    pub shum_version: String,
    pub uci_config: String,
    pub lists: BTreeMap<String, String>,
}

impl ShumBackupBundle {
    pub fn export(uci_path: &Path, lists_dir: &Path, shum_version: &str) -> Result<Self> {
        let uci_config = fs::read_to_string(uci_path)?;
        let cfg = ShumConfig::from_uci_str(&uci_config)?;
        cfg.validate()?;

        let lm = ListManager::new(lists_dir);
        let mut lists = BTreeMap::new();
        for kind in BACKUP_LISTS {
            let path = lm.path_for(*kind);
            if path.is_file() {
                lists.insert(kind.filename().to_string(), fs::read_to_string(path)?);
            }
        }

        Ok(Self {
            format_version: 1,
            shum_version: shum_version.to_string(),
            uci_config,
            lists,
        })
    }

    pub fn validate(&self) -> Result<ShumConfig> {
        if self.format_version != 1 {
            return Err(ShumError::Validation(format!(
                "unsupported backup format_version {}",
                self.format_version
            )));
        }
        let cfg = ShumConfig::from_uci_str(&self.uci_config)?;
        cfg.validate()?;
        for (name, content) in &self.lists {
            let kind = ListKind::from_name(name).ok_or_else(|| {
                ShumError::Validation(format!("unknown backup list name '{name}'"))
            })?;
            ListManager::validate_list(kind, content)?;
        }
        Ok(cfg)
    }

    pub fn restore(&self, uci_path: &Path, lists_dir: Option<&Path>) -> Result<ShumConfig> {
        let cfg = self.validate()?;
        let target_lists_dir = lists_dir.unwrap_or(&cfg.global.lists_dir);
        let lm = ListManager::new(target_lists_dir);
        lm.ensure_defaults()?;
        for (name, content) in &self.lists {
            if let Some(kind) = ListKind::from_name(name) {
                lm.write_list(kind, content)?;
            }
        }
        atomic_write_bytes(uci_path, self.uci_config.as_bytes())?;
        Ok(cfg)
    }
}
