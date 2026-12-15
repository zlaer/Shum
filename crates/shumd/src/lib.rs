use std::collections::HashSet;
use std::fmt::Write as _;
use std::fs;
use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use shum_core::{
    normalize_mac, ClientFilterMode, CompiledNfqws2Plan, GameFilterMode, ListKind, ListManager,
    PathLayout, PresetCatalog, PresetCompiler, ShumConfig,
};

pub mod ctl;
pub mod tester;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

fn default_version() -> String {
    VERSION.to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DaemonStatus {
    #[serde(default = "default_version")]
    pub version: String,
    pub running: bool,
    pub nfqws2_running: bool,
    pub nfqws2_pid: Option<u32>,
    pub tg_proxy_running: bool,
    pub preset: String,
    pub ipset_mode: String,
    pub game_filter: String,
    pub fw4_active: bool,
    pub tg_stats: serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl DaemonStatus {
    pub fn stopped(cfg: &ShumConfig) -> Self {
        Self {
            version: VERSION.to_string(),
            running: false,
            nfqws2_running: false,
            nfqws2_pid: None,
            tg_proxy_running: false,
            preset: cfg.zapret.preset.clone(),
            ipset_mode: cfg.zapret.ipset_mode.to_string(),
            game_filter: cfg.zapret.game_filter.to_string(),
            fw4_active: false,
            tg_stats: serde_json::json!({}),
            error: None,
        }
    }
}

pub fn load_config(path: &Path) -> Result<ShumConfig> {
    let cfg =
        ShumConfig::from_uci(path).with_context(|| format!("reading config {}", path.display()))?;
    cfg.validate().context("validating Shum configuration")?;
    Ok(cfg)
}

pub fn layout_for(cfg: &ShumConfig) -> PathLayout {
    PathLayout::from_config(&cfg.global)
}

pub fn compile_plan(cfg: &ShumConfig) -> Result<CompiledNfqws2Plan> {
    Ok(PresetCompiler::compile(cfg, &layout_for(cfg))?)
}

pub fn render_nft(cfg: &ShumConfig) -> Result<String> {
    validate_config(cfg).context("validating configuration for nftables")?;
    let layout = layout_for(cfg);
    layout.validate()?;
    let plan = PresetCompiler::compile_validated(cfg, &layout)?;
    render_nft_with_plan(cfg, &plan)
}

#[derive(Default)]
struct ClientMatchers {
    mode: ClientFilterMode,
    v4: String,
    v6: String,
    mac: String,
}

impl ClientMatchers {
    fn from_config(cfg: &ShumConfig) -> Self {
        if cfg.global.client_filter_mode == ClientFilterMode::All {
            return Self::default();
        }
        let mut v4_list = Vec::new();
        let mut v6_list = Vec::new();
        for raw in &cfg.global.client_ips {
            let s = raw.trim();
            if s.is_empty() {
                continue;
            }
            if let Ok(ip) = s.parse::<std::net::IpAddr>() {
                match ip {
                    std::net::IpAddr::V4(a) => v4_list.push(a.to_string()),
                    std::net::IpAddr::V6(a) => v6_list.push(a.to_string()),
                }
            } else if let Ok(net) = s.parse::<IpNet>() {
                match net {
                    IpNet::V4(_) => v4_list.push(net.to_string()),
                    IpNet::V6(_) => v6_list.push(net.to_string()),
                }
            }
        }
        let mut mac_list = Vec::new();
        for raw in &cfg.global.client_macs {
            if let Some(m) = normalize_mac(raw) {
                if !mac_list.contains(&m) {
                    mac_list.push(m);
                }
            }
        }
        if v4_list.is_empty() && v6_list.is_empty() && mac_list.is_empty() {
            return Self::default();
        }
        Self {
            mode: cfg.global.client_filter_mode,
            v4: v4_list.join(", "),
            v6: v6_list.join(", "),
            mac: mac_list.join(", "),
        }
    }

    fn is_include(&self) -> bool {
        self.mode == ClientFilterMode::Include
    }

    fn is_exclude(&self) -> bool {
        self.mode == ClientFilterMode::Exclude
    }

    fn emit_exclude_returns(&self, out: &mut String, indent: &str) {
        if !self.v4.is_empty() {
            let _ = writeln!(out, "{indent}ip saddr {{ {} }} return comment \"shum_client_exclude_v4\"", self.v4);
        }
        if !self.v6.is_empty() {
            let _ = writeln!(out, "{indent}ip6 saddr {{ {} }} return comment \"shum_client_exclude_v6\"", self.v6);
        }
        if !self.mac.is_empty() {
            let _ = writeln!(out, "{indent}ether saddr {{ {} }} return comment \"shum_client_exclude_mac\"", self.mac);
        }
    }

    fn emit_include_dispatch(&self, out: &mut String, indent: &str, target_chain: &str) {
        if !self.v4.is_empty() {
            let _ = writeln!(out, "{indent}ip saddr {{ {} }} goto {target_chain}", self.v4);
        }
        if !self.v6.is_empty() {
            let _ = writeln!(out, "{indent}ip6 saddr {{ {} }} goto {target_chain}", self.v6);
        }
        if !self.mac.is_empty() {
            let _ = writeln!(out, "{indent}ether saddr {{ {} }} goto {target_chain}", self.mac);
        }
        let _ = writeln!(out, "{indent}return");
    }
}

pub fn render_nft_with_plan(cfg: &ShumConfig, plan: &CompiledNfqws2Plan) -> Result<String> {
    let mut out = String::with_capacity(2048);
    out.push_str("# Generated by shumd; managed atomically.\n");
    let clients = ClientMatchers::from_config(cfg);
    if cfg.global.enabled && cfg.zapret.enabled {
        let tcp_ports_str = if !plan.nft_ports.tcp_ports.is_empty() {
            Some(fmt_ports(&plan.nft_ports.tcp_ports, &plan.nft_ports.tcp_ranges))
        } else {
            None
        };
        let udp_ports_str = if !plan.nft_ports.udp_ports.is_empty() {
            Some(fmt_ports(&plan.nft_ports.udp_ports, &plan.nft_ports.udp_ranges))
        } else {
            None
        };
        out.push_str("table inet shum_zapret {\n");
        out.push_str(
            "  chain predefrag {\n    type filter hook prerouting priority mangle; policy accept;\n",
        );
        if clients.is_include() {
            clients.emit_include_dispatch(&mut out, "    ", "zapret_queue");
            out.push_str("  }\n  chain zapret_queue {\n");
        } else if clients.is_exclude() {
            clients.emit_exclude_returns(&mut out, "    ");
        }
        if cfg.zapret.flow_offload_exempt {
            let _ = writeln!(
                out,
                "    meta mark 0x{:08x} return comment \"flow offload exemption\"",
                cfg.zapret.fwmark
            );
        }
        if cfg.zapret.nfq_packet_cutoff > 0 {
            let _ = writeln!(
                out,
                "    ct original packets > {} return comment \"skip userspace queue for established flows\"",
                cfg.zapret.nfq_packet_cutoff
            );
        }
        if let Some(ref tcp_ports) = tcp_ports_str {
            let _ = writeln!(
                out,
                "    meta mark != 0x{:08x} tcp dport {{ {} }} queue num {} bypass",
                cfg.zapret.fwmark, tcp_ports, cfg.zapret.qnum
            );
        }
        if let Some(ref udp_ports) = udp_ports_str {
            let _ = writeln!(
                out,
                "    meta mark != 0x{:08x} udp dport {{ {} }} queue num {} bypass",
                cfg.zapret.fwmark, udp_ports, cfg.zapret.qnum
            );
        }
        out.push_str("  }\n");
        if let Some(ref tcp_ports) = tcp_ports_str {
            out.push_str(
                "  chain local_out {\n    type filter hook postrouting priority mangle; policy accept;\n",
            );
            if cfg.zapret.flow_offload_exempt {
                let _ = writeln!(
                    out,
                    "    meta mark 0x{:08x} return comment \"flow offload exemption\"",
                    cfg.zapret.fwmark
                );
            }
            let _ = writeln!(
                out,
                "    meta mark != {{ 0x{:08x}, 0x{:08x} }} return comment \"fast-path non-shum local traffic\"",
                tester::TEST_PROBE_MARK,
                cfg.tg_proxy.bypass_mark
            );
            if cfg.zapret.nfq_packet_cutoff > 0 {
                let _ = writeln!(
                    out,
                    "    ct original packets > {} return comment \"skip userspace queue for established flows\"",
                    cfg.zapret.nfq_packet_cutoff
                );
            }
            let _ = writeln!(
                out,
                "    meta mark 0x{:08x} tcp dport {{ {} }} queue num {} bypass",
                tester::TEST_PROBE_MARK,
                tcp_ports,
                cfg.zapret.qnum
            );
            let _ = writeln!(
                out,
                "    meta mark 0x{:08x} tcp dport {{ {} }} queue num {} bypass",
                cfg.tg_proxy.bypass_mark, tcp_ports, cfg.zapret.qnum
            );
            out.push_str("  }\n");
        }
        out.push_str("}\n");
    }
    if cfg.global.enabled && cfg.tg_proxy.transparent_enabled {
        let (tg_cidrs_v4, tg_cidrs_v6) = effective_tg_cidrs(cfg)?;
        let addr: SocketAddr = cfg.tg_proxy.transparent_listen_v4.parse()?;
        let v4_set = fmt_cidrs(&tg_cidrs_v4);
        let addr6 = cfg.tg_proxy.transparent_listen_v6.parse::<SocketAddr>().ok();
        let v6_set = addr6.map(|_| fmt_cidrs(&tg_cidrs_v6));

        out.push_str("table inet shum_tg {\n");
        out.push_str(
            "  chain dstnat {\n    type nat hook prerouting priority dstnat - 5; policy accept;\n",
        );
        if clients.is_include() {
            clients.emit_include_dispatch(&mut out, "    ", "dstnat_do");
            out.push_str("  }\n  chain dstnat_do {\n");
        } else if clients.is_exclude() {
            clients.emit_exclude_returns(&mut out, "    ");
        }
        let _ = writeln!(
            out,
            "    ip daddr {{ {} }} tcp dport {{ 80, 443, 5222, 8443 }} meta mark != 0x{:08x} redirect to :{} comment \"shum_tg_v4\"",
            v4_set,
            cfg.tg_proxy.bypass_mark,
            addr.port()
        );
        if let (Some(a6), Some(v6s)) = (addr6, &v6_set) {
            let _ = writeln!(
                out,
                "    ip6 daddr {{ {} }} tcp dport {{ 80, 443, 5222, 8443 }} meta mark != 0x{:08x} redirect to :{} comment \"shum_tg_v6\"",
                v6s,
                cfg.tg_proxy.bypass_mark,
                a6.port()
            );
        }
        out.push_str("  }\n");
        out.push_str(
            "  chain forward_guard {\n    type filter hook forward priority filter - 5; policy accept;\n",
        );
        if clients.is_include() {
            clients.emit_include_dispatch(&mut out, "    ", "forward_guard_do");
            out.push_str("  }\n  chain forward_guard_do {\n");
        } else if clients.is_exclude() {
            clients.emit_exclude_returns(&mut out, "    ");
        }
        let _ = writeln!(
            out,
            "    ip daddr {{ {} }} tcp dport {{ 80, 443, 5222, 8443 }} meta mark != 0x{:08x} ct status != dnat reject with tcp reset comment \"shum_tg_stale_v4\"",
            v4_set, cfg.tg_proxy.bypass_mark
        );
        if let Some(v6s) = &v6_set {
            let _ = writeln!(
                out,
                "    ip6 daddr {{ {} }} tcp dport {{ 80, 443, 5222, 8443 }} meta mark != 0x{:08x} ct status != dnat reject with tcp reset comment \"shum_tg_stale_v6\"",
                v6s, cfg.tg_proxy.bypass_mark
            );
        }
        out.push_str("  }\n}\n");

        let emit_fw4_v4 = |buf: &mut String, extra: &str| {
            let _ = writeln!(
                buf,
                "add rule inet fw4 dstnat {extra}ip daddr {{ {} }} tcp dport {{ 80, 443, 5222, 8443 }} meta mark != 0x{:08x} redirect to :{} comment \"shum_tg_v4\"",
                v4_set,
                cfg.tg_proxy.bypass_mark,
                addr.port()
            );
        };
        let emit_fw4_v6 = |buf: &mut String, extra: &str, a6: SocketAddr, v6s: &str| {
            let _ = writeln!(
                buf,
                "add rule inet fw4 dstnat {extra}ip6 daddr {{ {} }} tcp dport {{ 80, 443, 5222, 8443 }} meta mark != 0x{:08x} redirect to :{} comment \"shum_tg_v6\"",
                v6s,
                cfg.tg_proxy.bypass_mark,
                a6.port()
            );
        };
        if clients.is_include() {
            if !clients.v4.is_empty() {
                emit_fw4_v4(&mut out, &format!("ip saddr {{ {} }} ", clients.v4));
            }
            if !clients.mac.is_empty() {
                emit_fw4_v4(&mut out, &format!("ether saddr {{ {} }} ", clients.mac));
            }
            if let (Some(a6), Some(v6s)) = (addr6, &v6_set) {
                if !clients.v6.is_empty() {
                    emit_fw4_v6(&mut out, &format!("ip6 saddr {{ {} }} ", clients.v6), a6, v6s);
                }
                if !clients.mac.is_empty() {
                    emit_fw4_v6(&mut out, &format!("ether saddr {{ {} }} ", clients.mac), a6, v6s);
                }
            }
        } else if clients.is_exclude() {
            let mut ex_v4 = String::new();
            if !clients.v4.is_empty() {
                let _ = write!(ex_v4, "ip saddr != {{ {} }} ", clients.v4);
            }
            if !clients.mac.is_empty() {
                let _ = write!(ex_v4, "ether saddr != {{ {} }} ", clients.mac);
            }
            emit_fw4_v4(&mut out, &ex_v4);
            if let (Some(a6), Some(v6s)) = (addr6, &v6_set) {
                let mut ex_v6 = String::new();
                if !clients.v6.is_empty() {
                    let _ = write!(ex_v6, "ip6 saddr != {{ {} }} ", clients.v6);
                }
                if !clients.mac.is_empty() {
                    let _ = write!(ex_v6, "ether saddr != {{ {} }} ", clients.mac);
                }
                emit_fw4_v6(&mut out, &ex_v6, a6, v6s);
            }
        } else {
            emit_fw4_v4(&mut out, "");
            if let (Some(a6), Some(v6s)) = (addr6, &v6_set) {
                emit_fw4_v6(&mut out, "", a6, v6s);
            }
        }
    }
    if !cfg.global.enabled || (!cfg.zapret.enabled && !cfg.tg_proxy.transparent_enabled) {
        out.push_str(
            "table inet shum_disabled {\n  chain noop {\n    type filter hook prerouting priority raw; policy accept;\n  }\n}\n",
        );
    }
    Ok(out)
}

fn effective_tg_cidrs(cfg: &ShumConfig) -> Result<(Vec<IpNet>, Vec<IpNet>)> {
    let mut v4: Vec<IpNet> = Vec::with_capacity(cfg.tg_proxy.telegram_cidrs_v4.len() + 4);
    let mut v6: Vec<IpNet> = Vec::with_capacity(cfg.tg_proxy.telegram_cidrs_v6.len() + 4);
    let mut seen: HashSet<IpNet> = HashSet::new();

    for c in &cfg.tg_proxy.telegram_cidrs_v4 {
        let net = c
            .parse::<IpNet>()
            .with_context(|| format!("invalid Telegram CIDR {c:?}"))?;
        if seen.insert(net) {
            v4.push(net);
        }
    }
    for c in &cfg.tg_proxy.telegram_cidrs_v6 {
        let net = c
            .parse::<IpNet>()
            .with_context(|| format!("invalid Telegram CIDR {c:?}"))?;
        if seen.insert(net) {
            v6.push(net);
        }
    }

    let tg_file = ListManager::new(&cfg.global.lists_dir).path_for(ListKind::TgCidrs);
    if let Ok(content) = fs::read_to_string(&tg_file) {
        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty()
                || line.starts_with('#')
                || line.starts_with(';')
                || line.starts_with('/')
            {
                continue;
            }
            let net: IpNet = if let Ok(ip) = line.parse::<std::net::IpAddr>() {
                IpNet::from(ip)
            } else {
                line.parse::<IpNet>()
                    .with_context(|| format!("invalid Telegram CIDR {line:?} in tg-cidrs.txt"))?
            };
            if seen.insert(net) {
                match net {
                    IpNet::V4(_) => v4.push(net),
                    IpNet::V6(_) => v6.push(net),
                }
            }
        }
    }

    Ok((v4, v6))
}

fn fmt_ports(ports: &[u16], ranges: &[shum_core::PortRange]) -> String {
    let mut intervals: Vec<(u16, u16)> = Vec::with_capacity(ports.len() + ranges.len());
    for &p in ports {
        intervals.push((p, p));
    }
    for r in ranges {
        intervals.push((r.start.min(r.end), r.start.max(r.end)));
    }
    if intervals.is_empty() {
        return String::new();
    }
    intervals.sort_unstable();
    let mut merged: Vec<(u16, u16)> = Vec::with_capacity(intervals.len());
    for (start, end) in intervals {
        if let Some(last) = merged.last_mut() {
            if start <= last.1.saturating_add(1) {
                last.1 = last.1.max(end);
                continue;
            }
        }
        merged.push((start, end));
    }
    let mut out = String::with_capacity(merged.len() * 8);
    for (idx, (start, end)) in merged.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        if start == end {
            let _ = write!(out, "{start}");
        } else {
            let _ = write!(out, "{start}-{end}");
        }
    }
    out
}

fn fmt_cidrs(items: &[IpNet]) -> String {
    let mut out = String::with_capacity(items.len() * 20);
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "{item}");
    }
    out
}

pub fn validate_config(cfg: &ShumConfig) -> Result<()> {
    cfg.validate()?;
    if cfg.tg_proxy.transparent_enabled {
        for (name, value) in [
            ("transparent_listen_v4", &cfg.tg_proxy.transparent_listen_v4),
            ("transparent_listen_v6", &cfg.tg_proxy.transparent_listen_v6),
        ] {
            if value.parse::<SocketAddr>()?.port() == 0 {
                anyhow::bail!("tg_proxy.{name} port must be between 1 and 65535");
            }
        }
    }
    for cidr in cfg
        .tg_proxy
        .telegram_cidrs_v4
        .iter()
        .chain(cfg.tg_proxy.telegram_cidrs_v6.iter())
    {
        cidr.parse::<IpNet>()
            .with_context(|| format!("invalid Telegram CIDR {cidr:?}"))?;
    }
    Ok(())
}

pub fn prepare_check(cfg: &ShumConfig) -> Result<(PathBuf, PathBuf)> {
    let (_, conf_path, nft_path) = prepare_check_plan(cfg, true)?;
    Ok((conf_path, nft_path))
}

pub fn prepare_check_plan(
    cfg: &ShumConfig,
    write_initial_status: bool,
) -> Result<(CompiledNfqws2Plan, PathBuf, PathBuf)> {
    validate_config(cfg)?;
    let layout = layout_for(cfg);
    layout.validate()?;
    fs::create_dir_all(&layout.run_dir)?;
    let lm = ListManager::new(&layout.lists_dir);
    lm.ensure_defaults()?;
    seed_auto_hostlist_live(cfg)?;
    let plan = PresetCompiler::compile_validated(cfg, &layout)?;
    shum_core::ensure_required_bin_assets(
        &layout.bin_dir,
        &cfg.zapret.discord_udp_fake,
        &cfg.zapret.game_udp_fake,
        &plan.required_blobs,
    )?;
    for path in &plan.required_blobs {
        if !path.is_file() {
            anyhow::bail!("required fake blob is missing: {}", path.display());
        }
    }
    if cfg.zapret.enabled {
        for name in [
            "zapret-lib.lua",
            "zapret-antidpi.lua",
            "zapret-auto.lua",
            "shum-extras.lua",
        ] {
            let path = layout.lua_dir.join(name);
            if !path.is_file() {
                anyhow::bail!("required Lua asset is missing: {}", path.display());
            }
        }
    }
    if plan.conf_content.len() > shum_core::MAX_NFQWS2_CONF_BYTES {
        anyhow::bail!(
            "generated nfqws2.conf exceeds {} bytes",
            shum_core::MAX_NFQWS2_CONF_BYTES
        );
    }
    let conf_path = layout.run_dir.join("nfqws2.conf");
    let nft_path = layout.run_dir.join("shum.nft");
    atomic_write_nosync(&conf_path, plan.conf_content.as_bytes())?;
    atomic_write_nosync(&nft_path, render_nft_with_plan(cfg, &plan)?.as_bytes())?;
    if write_initial_status {
        let status = DaemonStatus::stopped(cfg);
        atomic_write_nosync(
            &layout.run_dir.join("status.json"),
            serde_json::to_string_pretty(&status)?.as_bytes(),
        )?;
    }
    Ok((plan, conf_path, nft_path))
}

pub fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    Ok(shum_core::assets::atomic_write_bytes(path, bytes)?)
}

pub fn atomic_write_nosync(path: &Path, bytes: &[u8]) -> Result<()> {
    Ok(shum_core::assets::atomic_write_bytes_nosync(path, bytes)?)
}

pub fn nfqueue_ready_in(text: &str, qnum: u16) -> bool {
    let target = qnum.to_string();
    text.lines().any(|line| {
        line.split_whitespace()
            .next()
            .is_some_and(|col| col == target)
    })
}

pub fn nfqueue_ready(qnum: u16) -> bool {
    let Ok(mut file) = fs::File::open("/proc/net/netfilter/nfnetlink_queue") else {
        return false;
    };
    let mut buf = [0u8; 512];
    let n = file.read(&mut buf).unwrap_or(0);
    if n == 0 {
        return false;
    }
    nfqueue_ready_in(&String::from_utf8_lossy(&buf[..n]), qnum)
}

pub fn list_payload(cfg: &ShumConfig) -> Result<serde_json::Value> {
    let lm = ListManager::new(&cfg.global.lists_dir);
    let mut lists = Vec::new();
    for kind in ListKind::all() {
        let path = lm.path_for(*kind);
        let exists = path.is_file();
        lists.push(serde_json::json!({"name": kind.filename().trim_end_matches(".txt"), "file": kind.filename(), "exists": exists, "path": path}));
    }
    Ok(serde_json::json!({"lists": lists}))
}

pub fn detect_flow_offloading_in_uci(firewall_uci: &str) -> (bool, bool) {
    let mut sw = false;
    let mut hw = false;
    for raw in firewall_uci.lines() {
        let line = raw.trim();
        if line.starts_with('#') {
            continue;
        }
        if line.contains("flow_offloading_hw") && (line.contains("'1'") || line.ends_with(" 1")) {
            hw = true;
            sw = true;
        } else if line.contains("flow_offloading") && (line.contains("'1'") || line.ends_with(" 1")) {
            sw = true;
        }
    }
    (sw, hw)
}

pub fn doctor(cfg: &ShumConfig) -> serde_json::Value {
    let mut checks = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    for (name, path, required) in [
        (
            "bin_dir",
            &cfg.global.bin_dir,
            [
                "quic_initial_4pda_to.bin",
                "quic_initial_steamcommunity_com.bin",
            ]
            .as_slice(),
        ),
        (
            "lua_dir",
            &cfg.global.lua_dir,
            ["zapret-lib.lua", "shum-extras.lua"].as_slice(),
        ),
        (
            "lists_dir",
            &cfg.global.lists_dir,
            ["list-general.txt", "tg-cidrs.txt"].as_slice(),
        ),
    ] {
        let ok = path.is_dir() && required.iter().all(|name| path.join(name).is_file());
        checks.push(serde_json::json!({"name": name, "ok": ok, "path": path, "required": true}));
    }
    let all_ok = checks
        .iter()
        .all(|c| c.get("ok").and_then(|v| v.as_bool()).unwrap_or(false));

    let nfqws2_bin = std::env::var_os("SHUM_NFQWS2")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/usr/bin/nfqws2"));
    let nfqws2_ok = nfqws2_bin.is_file();
    checks.push(serde_json::json!({"name": "nfqws2", "ok": nfqws2_ok, "path": nfqws2_bin, "required": false}));
    if cfg.zapret.enabled && Path::new("/etc/openwrt_release").is_file() && !nfqws2_ok {
        warnings.push("nfqws2 binary not found at /usr/bin/nfqws2".to_string());
    }

    let nft_ok = Path::new("/usr/sbin/nft").is_file()
        || Path::new("/sbin/nft").is_file()
        || std::process::Command::new("nft")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success());
    checks.push(serde_json::json!({"name": "nft", "ok": nft_ok, "required": false}));

    let status = read_status(cfg);
    let nfqueue_ok = nfqueue_ready(cfg.zapret.qnum);
    if Path::new("/proc/net/netfilter/nfnetlink_queue").is_file() || status.running {
        checks.push(serde_json::json!({
            "name": "nfqueue",
            "ok": if status.nfqws2_running { nfqueue_ok } else { true },
            "qnum": cfg.zapret.qnum,
            "bound": nfqueue_ok,
            "required": false,
        }));
        if status.nfqws2_running && !nfqueue_ok {
            warnings.push(format!(
                "nfqws2 reported running, but netfilter queue {} is not bound",
                cfg.zapret.qnum
            ));
        }
    }

    let mut flow_sw = false;
    let mut flow_hw = false;
    if let Ok(fw_uci) = fs::read_to_string("/etc/config/firewall") {
        (flow_sw, flow_hw) = detect_flow_offloading_in_uci(&fw_uci);
    }
    let mut nft_tables = Vec::new();
    let mut flowtable_detected = false;
    if nft_ok {
        if let Ok(out) = std::process::Command::new("nft").args(["list", "tables"]).output() {
            if out.status.success() {
                for line in String::from_utf8_lossy(&out.stdout).lines() {
                    let trimmed = line.trim();
                    if trimmed.contains("shum_") || trimmed.contains("fw4") {
                        nft_tables.push(trimmed.to_string());
                    }
                }
            }
        }
        if let Ok(out) = std::process::Command::new("nft")
            .args(["list", "flowtables", "inet", "fw4"])
            .output()
        {
            if out.status.success() && !String::from_utf8_lossy(&out.stdout).trim().is_empty() {
                flowtable_detected = true;
            }
        }
    }
    let flow_offloading_active = flow_sw || flow_hw || flowtable_detected;
    if flow_offloading_active && cfg.zapret.enabled {
        warnings.push(
            "OpenWrt Flow Offloading is active (firewall.@defaults[0].flow_offloading); hardware/software offload can bypass nfqws2 packets if DPI fails"
                .to_string(),
        );
    }

    serde_json::json!({
        "ok": all_ok,
        "version": VERSION,
        "checks": checks,
        "warnings": warnings,
        "nfqws2_ok": nfqws2_ok,
        "nft_ok": nft_ok,
        "nfqueue_ready": nfqueue_ok,
        "nft_tables": nft_tables,
        "flow_offloading_active": flow_offloading_active,
        "flow_offloading_hw": flow_hw,
        "preset": cfg.zapret.preset,
        "presets": PresetCatalog::all().len()
    })
}

pub fn read_status(cfg: &ShumConfig) -> DaemonStatus {
    let path = cfg.global.run_dir.join("status.json");
    match fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str::<DaemonStatus>(&s).ok())
    {
        Some(status) => status,
        None => DaemonStatus::stopped(cfg),
    }
}

pub fn human_presets() -> String {
    PresetCatalog::all()
        .iter()
        .map(|p| format!("{}\t{}", p.id, p.description))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n"
}

pub fn seed_auto_hostlist_live(cfg: &ShumConfig) -> Result<()> {
    if !cfg.zapret.auto_hostlist {
        return Ok(());
    }
    fs::create_dir_all(&cfg.global.run_dir)?;
    let persist_auto = ListManager::new(&cfg.global.lists_dir).path_for(ListKind::ListAuto);
    let live_auto = cfg.global.run_dir.join("list-auto.txt");
    let need_seed = match (fs::metadata(&persist_auto), fs::metadata(&live_auto)) {
        (Ok(pm), Ok(lm_meta)) => {
            pm.modified().ok() > lm_meta.modified().ok() && pm.len() != lm_meta.len()
        }
        (Ok(_), Err(_)) => true,
        _ => false,
    };
    if need_seed {
        let bytes = fs::read(&persist_auto).unwrap_or_default();
        atomic_write_nosync(&live_auto, &bytes)?;
    }
    Ok(())
}

pub fn auto_hostlist_file_sig(path: &Path) -> Option<(u64, std::time::SystemTime)> {
    let meta = fs::metadata(path).ok()?;
    let mtime = meta.modified().ok()?;
    Some((meta.len(), mtime))
}

pub fn sync_auto_hostlist_to_flash(
    cfg: &ShumConfig,
    last_sig: &mut Option<(u64, std::time::SystemTime)>,
) -> Result<bool> {
    if !cfg.zapret.auto_hostlist {
        return Ok(false);
    }
    let live_auto = cfg.global.run_dir.join("list-auto.txt");
    let Some(sig) = auto_hostlist_file_sig(&live_auto) else {
        return Ok(false);
    };
    if *last_sig == Some(sig) {
        return Ok(false);
    }
    let raw = fs::read_to_string(&live_auto)?;
    let normalized: String = raw
        .lines()
        .map(str::trim)
        .filter(|l| {
            !l.is_empty()
                && !l.eq_ignore_ascii_case("googlevideo.com")
                && !l.to_ascii_lowercase().ends_with(".googlevideo.com")
                && (l.starts_with('#')
                    || l.starts_with(';')
                    || l.starts_with('/')
                    || ListManager::validate_list(ListKind::ListAuto, l).is_ok())
        })
        .fold(String::with_capacity(raw.len()), |mut acc, line| {
            acc.push_str(line);
            acc.push('\n');
            acc
        });
    let lm = ListManager::new(&cfg.global.lists_dir);
    let persist_auto = lm.path_for(ListKind::ListAuto);
    let current = fs::read_to_string(&persist_auto).unwrap_or_default();
    let changed = current != normalized;
    if changed {
        lm.write_list(ListKind::ListAuto, &normalized)?;
    }
    *last_sig = Some(sig);
    Ok(changed)
}

pub fn list_text(cfg: &ShumConfig, name: &str) -> Result<String> {
    let kind = ListKind::from_name(name).context("unknown list name")?;
    if kind == ListKind::ListAuto && cfg.zapret.auto_hostlist {
        let live_auto = cfg.global.run_dir.join("list-auto.txt");
        if live_auto.is_file() {
            return Ok(fs::read_to_string(live_auto)?);
        }
    }
    Ok(ListManager::new(&cfg.global.lists_dir).read_list(kind)?)
}

pub fn save_list(cfg: &ShumConfig, name: &str, text: &str) -> Result<()> {
    let kind = ListKind::from_name(name).context("unknown list name")?;
    ListManager::new(&cfg.global.lists_dir).write_list(kind, text)?;
    if kind == ListKind::ListAuto {
        let live_auto = cfg.global.run_dir.join("list-auto.txt");
        if cfg.global.run_dir.is_dir() && (cfg.zapret.auto_hostlist || live_auto.exists()) {
            atomic_write_nosync(&live_auto, text.as_bytes())?;
        }
    }
    Ok(())
}

pub fn lists_dump_payload(cfg: &ShumConfig) -> Result<serde_json::Value> {
    let lm = ListManager::new(&cfg.global.lists_dir);
    if !lm.path_for(ListKind::ListGeneral).is_file() {
        lm.ensure_defaults()?;
    }
    let mut out = Vec::with_capacity(5);
    for kind in [
        ListKind::ListGeneralUser,
        ListKind::ListAuto,
        ListKind::ListExcludeUser,
        ListKind::IpsetExcludeUser,
        ListKind::TgCidrs,
    ] {
        let short = kind.filename().trim_end_matches(".txt");
        let content = list_text(cfg, short).unwrap_or_default();
        let line_count = content.lines().filter(|l| !l.trim().is_empty()).count();
        out.push(serde_json::json!({
            "name": short,
            "file": kind.filename(),
            "path": lm.path_for(kind),
            "line_count": line_count,
            "content": content,
        }));
    }
    Ok(serde_json::json!({ "lists": out }))
}

pub fn edit_list_entry(cfg: &ShumConfig, name: &str, entry: &str, add: bool) -> Result<bool> {
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        anyhow::bail!("list entry cannot be empty");
    }
    let kind = ListKind::from_name(name).context("unknown list name")?;
    let current = list_text(cfg, name).unwrap_or_default();
    let mut lines: Vec<String> = current.lines().map(str::to_string).collect();
    let changed = if add {
        if lines
            .iter()
            .any(|l| l.trim().eq_ignore_ascii_case(trimmed))
        {
            false
        } else {
            lines.push(trimmed.to_string());
            true
        }
    } else {
        let before = lines.len();
        lines.retain(|l| !l.trim().eq_ignore_ascii_case(trimmed));
        lines.len() != before
    };
    if changed {
        let mut next = lines.join("\n");
        if !next.is_empty() {
            next.push('\n');
        }
        ListManager::validate_list(kind, &next)?;
        save_list(cfg, name, &next)?;
    }
    Ok(changed)
}

/// Sends `SIGUSR2` to a live `shumd` process so list edits apply in place without restart.
pub fn notify_shumd_reload(cfg: &ShumConfig) -> bool {
    #[cfg(unix)]
    {
        let status = read_status(cfg);
        if !status.running {
            return false;
        }
        let my_pid = std::process::id();
        if let Ok(entries) = fs::read_dir("/proc") {
            for ent in entries.flatten() {
                let Some(pid_str) = ent.file_name().to_str().map(str::to_string) else {
                    continue;
                };
                if !pid_str.bytes().all(|b| b.is_ascii_digit()) {
                    continue;
                }
                let Ok(pid) = pid_str.parse::<u32>() else {
                    continue;
                };
                if pid == my_pid {
                    continue;
                }
                let comm_ok = fs::read_to_string(ent.path().join("comm"))
                    .is_ok_and(|c| c.trim() == "shumd");
                if !comm_ok {
                    continue;
                }
                let cmdline = fs::read(ent.path().join("cmdline")).unwrap_or_default();
                let is_ctl = cmdline.split(|&b| b == 0).any(|arg| arg == b"ctl");
                if !is_ctl {
                    let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGUSR2) };
                    if rc == 0 {
                        return true;
                    }
                }
            }
        }
        false
    }
    #[cfg(not(unix))]
    {
        let _ = cfg;
        false
    }
}

pub fn game_filter_name(value: GameFilterMode) -> &'static str {
    match value {
        GameFilterMode::Disabled => "disabled",
        GameFilterMode::All => "all",
        GameFilterMode::Tcp => "tcp",
        GameFilterMode::Udp => "udp",
    }
}

pub fn tester_top_path(cfg: &ShumConfig) -> std::path::PathBuf {
    cfg.global
        .lists_dir
        .parent()
        .unwrap_or(&cfg.global.lists_dir)
        .join("tester-top.json")
}

pub fn save_tester_top(cfg: &ShumConfig, presets: &[String]) -> Result<()> {
    let path = tester_top_path(cfg);
    let payload = serde_json::json!({ "presets": presets });
    atomic_write(&path, serde_json::to_string_pretty(&payload)?.as_bytes())
}

pub fn load_tester_top(cfg: &ShumConfig) -> Vec<String> {
    let path = tester_top_path(cfg);
    let Ok(raw) = fs::read_to_string(&path) else {
        return Vec::new();
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return Vec::new();
    };
    val.get("presets")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

pub fn backup_export(config_path: &Path) -> Result<shum_core::ShumBackupBundle> {
    let cfg = load_config(config_path)?;
    Ok(shum_core::ShumBackupBundle::export(
        config_path,
        &cfg.global.lists_dir,
        VERSION,
    )?)
}

pub fn backup_import(config_path: &Path, json_str: &str) -> Result<ShumConfig> {
    let bundle: shum_core::ShumBackupBundle =
        serde_json::from_str(json_str).context("invalid backup JSON")?;
    let validated = bundle.validate()?;
    Ok(bundle.restore(config_path, Some(&validated.global.lists_dir))?)
}

pub fn normalize_upstream_list(raw: &str) -> String {
    let lines: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with(';'))
        .collect();
    if lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", lines.join("\n"))
    }
}

fn fetch_url_text(url: &str) -> Result<String> {
    if let Some(file_path) = url.strip_prefix("file://") {
        let local = if cfg!(windows) {
            file_path.trim_start_matches('/')
        } else {
            file_path
        };
        return fs::read_to_string(local).with_context(|| format!("reading {local}"));
    }

    let attempts: &[(&str, &[&str])] = &[
        ("uclient-fetch", &["-qO", "-", "-T", "15", url]),
        ("curl", &["-fsSL", "--max-time", "15", url]),
    ];
    let mut last_err = None;
    for (bin, args) in attempts {
        match std::process::Command::new(bin).args(*args).output() {
            Ok(out) if out.status.success() => {
                return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
            }
            Ok(out) => {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                last_err = Some(anyhow::anyhow!("{bin} failed ({}): {err}", out.status));
            }
            Err(e) => {
                last_err = Some(anyhow::anyhow!("{bin}: {e}"));
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("failed to fetch {url}")))
}

pub fn update_lists_from_upstream(cfg: &ShumConfig) -> Result<serde_json::Value> {
    let lm = ListManager::new(&cfg.global.lists_dir);

    let tg_url = std::env::var("SHUM_TG_CIDRS_URL")
        .unwrap_or_else(|_| "https://core.telegram.org/resources/cidr.txt".to_string());
    let general_url = std::env::var("SHUM_LIST_GENERAL_URL").unwrap_or_else(|_| {
        "https://raw.githubusercontent.com/Flowseal/zapret-discord-youtube/main/lists/list-general.txt"
            .to_string()
    });
    let google_url = std::env::var("SHUM_LIST_GOOGLE_URL").unwrap_or_else(|_| {
        "https://raw.githubusercontent.com/Flowseal/zapret-discord-youtube/main/lists/list-google.txt"
            .to_string()
    });

    let sources = [
        ("tg-cidrs", ListKind::TgCidrs, tg_url),
        ("list-general", ListKind::ListGeneral, general_url),
        ("list-google", ListKind::ListGoogle, google_url),
    ];

    let mut results = Vec::with_capacity(sources.len());
    let mut updated_count = 0usize;
    for (name, kind, url) in sources {
        match fetch_url_text(&url) {
            Ok(raw) => {
                let mut normalized = normalize_upstream_list(&raw);
                if normalized.trim().is_empty() {
                    results.push(serde_json::json!({
                        "name": name,
                        "ok": false,
                        "error": "empty list from upstream"
                    }));
                    continue;
                }
                if kind == ListKind::ListGoogle {
                    for required in ["youtube.com", "googlevideo.com", "ytimg.com", "ggpht.com"] {
                        if !normalized.lines().any(|l| l.eq_ignore_ascii_case(required)) {
                            normalized.push_str(required);
                            normalized.push('\n');
                        }
                    }
                }
                match lm.write_list(kind, &normalized) {
                    Ok(()) => {
                        let entries = normalized.lines().filter(|l| !l.trim().is_empty()).count();
                        updated_count += 1;
                        results.push(serde_json::json!({
                            "name": name,
                            "ok": true,
                            "entries": entries
                        }));
                    }
                    Err(e) => {
                        results.push(serde_json::json!({
                            "name": name,
                            "ok": false,
                            "error": e.to_string()
                        }));
                    }
                }
            }
            Err(e) => {
                results.push(serde_json::json!({
                    "name": name,
                    "ok": false,
                    "error": e.to_string()
                }));
            }
        }
    }

    lm.ensure_defaults()?;
    if updated_count == 0 {
        anyhow::bail!("failed to update any list: {:?}", results);
    }

    Ok(serde_json::json!({
        "ok": true,
        "updated": updated_count,
        "results": results
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_render_nft_local_out_shum_tg_and_tg_cidrs_sync() {
        let tmp = std::env::temp_dir().join(format!("shumd_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let mut cfg = ShumConfig::default();
        cfg.global.lists_dir = tmp.clone();
        ListManager::new(&tmp).ensure_defaults().unwrap();
        save_list(&cfg, "tg-cidrs", "149.154.160.0/20\n203.0.113.0/24\n").unwrap();

        let nft = render_nft(&cfg).unwrap();
        // Router-originated bypass_mark WSS traffic is queued in postrouting mangle (post-SNAT/conntrack) for nfqws2 desync
        assert!(nft.contains("type filter hook prerouting priority mangle; policy accept;"));
        assert!(nft.contains("chain local_out"));
        assert!(nft.contains("type filter hook postrouting priority mangle; policy accept;"));
        assert!(nft.contains("meta mark 0x08000000 tcp dport"));
        assert!(nft.contains("meta mark 0x10000000 tcp dport"));
        assert!(nft.contains("meta mark != { 0x10000000, 0x08000000 } return"));
        assert!(nft.contains("ct original packets > 20 return"));

        cfg.zapret.nfq_packet_cutoff = 0;
        let nft_uncapped = render_nft(&cfg).unwrap();
        assert!(!nft_uncapped.contains("ct original packets >"));
        // Standalone shum_tg nat + stale non-DNAT TCP reset guard + port 8443 + tg-cidrs.txt sync
        assert!(nft.contains("table inet shum_tg"));
        assert!(nft.contains("tcp dport { 80, 443, 5222, 8443 }"));
        assert!(nft.contains("ct status != dnat reject with tcp reset"));
        assert!(nft.contains("203.0.113.0/24"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_tester_top_and_normalize_upstream_list() {
        let tmp = std::env::temp_dir().join(format!("shumd_top_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("lists")).unwrap();

        let mut cfg = ShumConfig::default();
        cfg.global.lists_dir = tmp.join("lists");

        let top = vec!["alt11".to_string(), "alt6".to_string(), "general".to_string()];
        save_tester_top(&cfg, &top).unwrap();
        assert_eq!(load_tester_top(&cfg), top);

        let cleaned = normalize_upstream_list("# comment\r\n\nyoutube.com\r\n; note\ndiscord.com \n");
        assert_eq!(cleaned, "youtube.com\ndiscord.com\n");

        let merged = fmt_ports(
            &[443, 1400, 3478],
            &[
                shum_core::PortRange::new(19294, 19344).unwrap(),
                shum_core::PortRange::new(1024, 65535).unwrap(),
            ],
        );
        assert_eq!(merged, "443, 1024-65535");
        assert!(nfqueue_ready_in("  200  1234     0 2 65535\n", 200));
        assert!(!nfqueue_ready_in("  200  1234     0 2 65535\n", 201));

        let mut auto_cfg = cfg.clone();
        auto_cfg.global.run_dir = tmp.join("run");
        auto_cfg.zapret.auto_hostlist = true;
        ListManager::new(&auto_cfg.global.lists_dir).ensure_defaults().unwrap();
        seed_auto_hostlist_live(&auto_cfg).unwrap();
        let live_auto = auto_cfg.global.run_dir.join("list-auto.txt");
        assert!(live_auto.is_file());
        fs::write(&live_auto, "blocked.example\n").unwrap();
        let mut sig = None;
        assert!(sync_auto_hostlist_to_flash(&auto_cfg, &mut sig).unwrap());
        assert!(!sync_auto_hostlist_to_flash(&auto_cfg, &mut sig).unwrap());
        assert_eq!(list_text(&auto_cfg, "list-auto").unwrap(), "blocked.example\n");
        save_list(&auto_cfg, "list-auto", "").unwrap();
        assert_eq!(list_text(&auto_cfg, "list-auto").unwrap(), "");

        // Client filter include/exclude mixed IPv4 + IPv6 + MAC nft generation + flow offloading doctor + list helpers
        let mut cf_cfg = cfg.clone();
        cf_cfg.global.client_filter_mode = ClientFilterMode::Include;
        cf_cfg.global.client_ips = vec!["192.168.1.50".to_string(), "fd00::1".to_string()];
        cf_cfg.global.client_macs = vec!["aa:bb:cc:dd:ee:ff".to_string()];
        let inc_nft = render_nft(&cf_cfg).unwrap();
        assert!(inc_nft.contains("goto zapret_queue"));
        assert!(inc_nft.contains("ip saddr { 192.168.1.50 } goto zapret_queue"));
        assert!(inc_nft.contains("ip6 saddr { fd00::1 } goto zapret_queue"));
        assert!(inc_nft.contains("ether saddr { aa:bb:cc:dd:ee:ff } goto zapret_queue"));
        assert!(inc_nft.contains("goto dstnat_do"));
        assert!(inc_nft.contains("goto forward_guard_do"));

        cf_cfg.global.client_filter_mode = ClientFilterMode::Exclude;
        let exc_nft = render_nft(&cf_cfg).unwrap();
        assert!(exc_nft.contains("ip saddr { 192.168.1.50 } return"));
        assert!(exc_nft.contains("ether saddr { aa:bb:cc:dd:ee:ff } return"));
        assert!(exc_nft.contains("ip saddr != { 192.168.1.50 } ether saddr != { aa:bb:cc:dd:ee:ff }"));

        assert_eq!(detect_flow_offloading_in_uci("config defaults\n\toption flow_offloading '1'\n"), (true, false));
        assert_eq!(detect_flow_offloading_in_uci("config defaults\n\toption flow_offloading_hw '1'\n"), (true, true));
        assert_eq!(detect_flow_offloading_in_uci("config defaults\n\toption flow_offloading '0'\n"), (false, false));

        assert!(edit_list_entry(&auto_cfg, "list-general-user", "example.org", true).unwrap());
        assert!(!edit_list_entry(&auto_cfg, "list-general-user", "example.org", true).unwrap());
        let dump = lists_dump_payload(&auto_cfg).unwrap();
        let dump_arr = dump["lists"].as_array().unwrap();
        assert!(dump_arr
            .iter()
            .any(|v| v["name"] == "list-general-user" && v["content"].as_str().unwrap().contains("example.org")));
        assert!(edit_list_entry(&auto_cfg, "list-general-user", "example.org", false).unwrap());

        let _ = fs::remove_dir_all(&tmp);
    }
}
