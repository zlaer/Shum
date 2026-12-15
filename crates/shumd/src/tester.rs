use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::ServerName;
use serde::{Deserialize, Serialize};
use shum_core::{GameFilterMode, ListManager, PathLayout, PresetCatalog, PresetCompiler, ShumConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpSocket;
use tokio::process::{Child, Command};
use tokio::task::JoinSet;
use tokio_rustls::TlsConnector;

use crate::{atomic_write, atomic_write_nosync, nfqueue_ready, validate_config};

pub const TEST_PROBE_MARK: u32 = 0x1000_0000;
const TEST_PROBE_MARK_ALT: u32 = 0x2000_0000;
const TEST_TABLE_NAME: &str = "shum_test";
const CDN_CACHE_TTL_SECS: u64 = 600;
const MAX_TESTER_WORKERS: usize = 2;

#[derive(serde::Serialize, serde::Deserialize)]
struct CdnCacheEntry {
    host: String,
    ts_epoch_s: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeTargetSpec {
    pub id: String,
    pub label: String,
    pub host: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetProbeResult {
    pub id: String,
    pub label: String,
    pub host: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    pub latency_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PresetTestResult {
    pub id: String,
    pub name: String,
    pub description: String,
    pub rank: usize,
    pub passed: usize,
    pub total: usize,
    pub avg_latency_ms: u64,
    pub targets: Vec<TargetProbeResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestRunReport {
    pub state: String,
    pub ok: bool,
    pub completed: usize,
    pub total: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_preset: Option<String>,
    pub current_active_preset: String,
    pub targets: Vec<ProbeTargetSpec>,
    pub top3: Vec<PresetTestResult>,
    pub results: Vec<PresetTestResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct TestPresetsOptions {
    pub state_file: Option<PathBuf>,
    pub timeout_ms: u64,
    pub preset_filter: Option<Vec<String>>,
    pub extra_targets: Vec<String>,
    pub nfqws2_bin: PathBuf,
    pub test_run_dir: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeHostReport {
    pub host: String,
    pub shum_running: bool,
    pub direct_ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub direct_code: Option<u16>,
    pub direct_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub direct_error: Option<String>,
    pub shum_ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shum_code: Option<u16>,
    pub shum_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shum_error: Option<String>,
    pub in_lists: bool,
    pub needed_in_list: bool,
}

#[derive(Debug, Clone)]
pub struct TgTestOptions {
    pub state_file: Option<PathBuf>,
    pub timeout_ms: u64,
    pub dc: u16,
}

pub fn parse_extra_target(raw: &str) -> Result<ProbeTargetSpec> {
    let trimmed = raw
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://");
    let (host_part, path_part) = match trimmed.split_once('/') {
        Some((h, p)) => (h.trim(), format!("/{}", p.trim_start_matches('/'))),
        None => (trimmed.trim(), "/".to_string()),
    };
    let host = host_part.split(':').next().unwrap_or("").trim();
    if host.is_empty()
        || !host.contains('.')
        || host.chars().any(char::is_whitespace)
        || host.len() > 253
    {
        anyhow::bail!("invalid target host {raw:?}");
    }
    Ok(ProbeTargetSpec {
        id: format!("custom-{host}"),
        label: host.to_string(),
        host: host.to_string(),
        path: path_part,
    })
}

pub async fn probe_default_targets_async(timeout_ms: u64) -> Result<(usize, usize)> {
    let connector = shared_tls_connector()?;
    let targets = default_targets();
    let total = targets.len();
    let timeout = Duration::from_millis(timeout_ms.max(1000));
    let mut set = JoinSet::new();
    for tgt in targets {
        let c = connector.clone();
        set.spawn(async move {
            let (r, _) = probe_https(&c, &tgt, None, 0, timeout).await;
            r.ok
        });
    }
    let mut ok_count = 0usize;
    while let Some(joined) = set.join_next().await {
        if matches!(joined, Ok(true)) {
            ok_count += 1;
        }
    }
    Ok((ok_count, total))
}

pub fn run_test_tg(cfg: &ShumConfig, opts: &TgTestOptions) -> Result<shum_tg_proxy::TgTransportReport> {
    if let Some(ref state_path) = opts.state_file {
        if let Some(parent) = state_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let initial = serde_json::json!({
            "running": true,
            "dc": opts.dc,
        });
        let _ = crate::atomic_write(state_path, serde_json::to_string(&initial)?.as_bytes());
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let report = rt.block_on(async {
        let connector = Arc::new(shum_tg_proxy::Socket2OutboundConnector::default());
        let tls = shum_tg_proxy::TlsContexts::new(&[])?;
        let metrics = Arc::new(shum_tg_proxy::TgProxyMetrics::new(64));
        let tm = shum_tg_proxy::TransportManager::new(
            cfg.tg_proxy.clone(),
            shum_tg_proxy::TgProxyRuntimeOverrides::default(),
            connector,
            tls,
            metrics,
        );
        Ok::<_, anyhow::Error>(
            tm.probe_tg_transports(opts.dc, Duration::from_millis(opts.timeout_ms))
                .await,
        )
    })?;

    if let Some(ref state_path) = opts.state_file {
        let finished = serde_json::json!({
            "running": false,
            "dc": opts.dc,
            "report": &report,
        });
        crate::atomic_write(state_path, serde_json::to_string(&finished)?.as_bytes())?;
    }
    Ok(report)
}

pub fn default_targets() -> Vec<ProbeTargetSpec> {
    vec![
        ProbeTargetSpec {
            id: "youtube".to_string(),
            label: "YouTube".to_string(),
            host: "www.youtube.com".to_string(),
            path: "/generate_204".to_string(),
        },
        ProbeTargetSpec {
            id: "youtubei".to_string(),
            label: "YT API".to_string(),
            host: "youtubei.googleapis.com".to_string(),
            path: "/generate_204".to_string(),
        },
        ProbeTargetSpec {
            id: "ytimg".to_string(),
            label: "YT Player".to_string(),
            host: "i.ytimg.com".to_string(),
            path: "/generate_204".to_string(),
        },
        ProbeTargetSpec {
            id: "ggpht".to_string(),
            label: "YT Media".to_string(),
            host: "yt3.ggpht.com".to_string(),
            path: "/generate_204".to_string(),
        },
        ProbeTargetSpec {
            id: "googlevideo".to_string(),
            label: "Video CDN".to_string(),
            host: "r1---sn-4g5ednsl.googlevideo.com".to_string(),
            path: "/generate_204".to_string(),
        },
        ProbeTargetSpec {
            id: "discord".to_string(),
            label: "Discord".to_string(),
            host: "discord.com".to_string(),
            path: "/api/v10/gateway".to_string(),
        },
    ]
}

pub fn render_test_nft_workers(fwmark: u32, workers: &[(u16, u32)]) -> String {
    let mut worker_rules = String::new();
    for &(qnum, probe_mark) in workers {
        worker_rules.push_str(&format!(
            "    meta mark & 0x{probe_mark:08x} == 0x{probe_mark:08x} tcp dport {{ 80, 443, 8443 }} queue num {qnum} bypass\n"
        ));
    }
    format!(
        "table inet {TEST_TABLE_NAME} {{\n  chain out {{\n    type filter hook postrouting priority mangle - 5; policy accept;\n    meta mark & 0x{fwmark:08x} == 0x{fwmark:08x} return\n{worker_rules}  }}\n}}\n"
    )
}

pub fn render_test_nft(qnum: u16, fwmark: u32, probe_mark: u32) -> String {
    render_test_nft_workers(fwmark, &[(qnum, probe_mark)])
}

pub fn build_isolated_test_config(base: &ShumConfig, preset_id: &str, test_qnum: u16, test_run_dir: &Path) -> ShumConfig {
    let mut cfg = base.clone();
    cfg.global.enabled = true;
    cfg.global.run_dir = test_run_dir.to_path_buf();
    cfg.zapret.enabled = true;
    cfg.zapret.preset = preset_id.to_string();
    cfg.zapret.qnum = test_qnum;
    cfg.zapret.game_filter = GameFilterMode::Disabled;
    cfg.zapret.auto_hostlist = false;
    cfg.tg_proxy.transparent_enabled = false;
    cfg.tg_proxy.explicit_enabled = false;
    cfg
}

pub fn rank_results(results: &mut [PresetTestResult], current_preset: &str) -> Vec<PresetTestResult> {
    results.sort_by(|a, b| {
        b.passed
            .cmp(&a.passed)
            .then_with(|| {
                let a_lat = if a.passed == 0 { u64::MAX } else { a.avg_latency_ms };
                let b_lat = if b.passed == 0 { u64::MAX } else { b.avg_latency_ms };
                a_lat.cmp(&b_lat)
            })
            .then_with(|| {
                let a_cur = a.id == current_preset;
                let b_cur = b.id == current_preset;
                b_cur.cmp(&a_cur)
            })
            .then_with(|| a.id.cmp(&b.id))
    });
    for (idx, item) in results.iter_mut().enumerate() {
        item.rank = idx + 1;
    }
    results.iter().take(3).cloned().collect()
}

pub fn extract_googlevideo_host(html: &str) -> Option<String> {
    let mut rest = html;
    while let Some(pos) = rest.find(".googlevideo.com") {
        let prefix = &rest[..pos];
        if let Some(start) = prefix.rfind("https://") {
            let candidate = &rest[start + "https://".len()..pos + ".googlevideo.com".len()];
            if candidate.starts_with("rr")
                && candidate.len() <= 128
                && candidate
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
            {
                return Some(candidate.to_string());
            }
        }
        rest = &rest[pos + ".googlevideo.com".len()..];
    }
    None
}

struct NftGuard;

impl NftGuard {
    fn install(nft_rules: &str, rules_path: &Path) -> Result<Self> {
        cleanup_test_nft();
        atomic_write(rules_path, nft_rules.as_bytes())?;
        let status = StdCommand::new("nft")
            .arg("-f")
            .arg(rules_path)
            .status()
            .context("applying shum_test nftables table")?;
        if !status.success() {
            anyhow::bail!("nft -f {} failed with {status}", rules_path.display());
        }
        Ok(Self)
    }
}

impl Drop for NftGuard {
    fn drop(&mut self) {
        cleanup_test_nft();
    }
}

fn cleanup_test_nft() {
    let _ = StdCommand::new("nft")
        .args(["delete", "table", "inet", TEST_TABLE_NAME])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

struct ChildGuard(Option<Child>);

impl ChildGuard {
    async fn shutdown(mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.start_kill();
        }
    }
}

static SHARED_TLS_CONNECTOR: OnceLock<Arc<TlsConnector>> = OnceLock::new();

fn make_tls_connector() -> Result<TlsConnector> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsConnector::from(Arc::new(tls_cfg)))
}

fn shared_tls_connector() -> Result<Arc<TlsConnector>> {
    if let Some(cached) = SHARED_TLS_CONNECTOR.get() {
        return Ok(cached.clone());
    }
    let created = Arc::new(make_tls_connector()?);
    Ok(SHARED_TLS_CONNECTOR.get_or_init(|| created).clone())
}

async fn resolve_v4_or_any(host: &str) -> Result<SocketAddr> {
    let mut fallback = None;
    for addr in tokio::net::lookup_host((host, 443)).await? {
        if addr.is_ipv4() {
            return Ok(addr);
        }
        if fallback.is_none() {
            fallback = Some(addr);
        }
    }
    fallback.with_context(|| format!("DNS returned no addresses for {host}"))
}

async fn connect_marked(
    addr: SocketAddr,
    probe_mark: u32,
    timeout: Duration,
) -> Result<tokio::net::TcpStream> {
    let _ = probe_mark;
    let sock = match addr.ip() {
        IpAddr::V4(_) => TcpSocket::new_v4()?,
        IpAddr::V6(_) => TcpSocket::new_v6()?,
    };
    #[cfg(target_os = "linux")]
    if probe_mark != 0 {
        socket2::SockRef::from(&sock)
            .set_mark(probe_mark)
            .context("setting SO_MARK on probe socket")?;
    }
    let stream = tokio::time::timeout(timeout, sock.connect(addr))
        .await
        .context("TCP connect timed out")?
        .context("TCP connect failed")?;
    Ok(stream)
}

fn parse_status_code(head: &str) -> Option<u16> {
    let line = head.lines().next()?;
    let mut parts = line.split_whitespace();
    let proto = parts.next()?;
    if !proto.starts_with("HTTP/") {
        return None;
    }
    parts.next()?.parse::<u16>().ok()
}

#[inline(never)]
async fn read_watch_cdn_response(
    tls: &mut tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
) -> Result<(u16, String)> {
    // Stream watch HTML in a bounded rolling window (YouTube embeds CDN URLs ~860KB+ in).
    let mut chunk = vec![0u8; 32_768];
    let mut head = String::new();
    let mut rolling = String::new();
    let mut total = 0usize;
    while total < 2_097_152 {
        match tls.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => {
                total += n;
                let piece = String::from_utf8_lossy(&chunk[..n]);
                if head.len() < 4096 {
                    let need = (4096 - head.len()).min(piece.len());
                    head.push_str(&piece[..need]);
                }
                rolling.push_str(&piece);
                if let Some(cdn) = extract_googlevideo_host(&rolling) {
                    let status_line = head.lines().next().unwrap_or("HTTP/1.1 200 OK");
                    let code = parse_status_code(status_line).unwrap_or(200);
                    return Ok((code, format!("https://{cdn}")));
                }
                if rolling.len() > 256 {
                    let keep_from = rolling.len() - 256;
                    let aligned = rolling
                        .char_indices()
                        .find(|(i, _)| *i >= keep_from)
                        .map(|(i, _)| i)
                        .unwrap_or(rolling.len());
                    rolling.drain(..aligned);
                }
            }
            Err(e) if !head.is_empty() => {
                let _ = e;
                break;
            }
            Err(e) => return Err(e).context("HTTP read failed"),
        }
    }
    let code = parse_status_code(&head).context("missing HTTP status line")?;
    Ok((code, head))
}

async fn probe_https(
    connector: &TlsConnector,
    target: &ProbeTargetSpec,
    addr: Option<SocketAddr>,
    probe_mark: u32,
    timeout: Duration,
) -> (TargetProbeResult, Option<String>) {
    let started = Instant::now();
    let res = tokio::time::timeout(timeout, async {
        let resolved = match addr {
            Some(a) => a,
            None => resolve_v4_or_any(&target.host).await?,
        };
        let tcp = connect_marked(resolved, probe_mark, timeout).await?;
        let sni = ServerName::try_from(target.host.clone())
            .map_err(|_| anyhow::anyhow!("invalid SNI {}", target.host))?;
        let mut tls = connector.connect(sni, tcp).await.context("TLS handshake failed")?;
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            target.path, target.host
        );
        tls.write_all(req.as_bytes()).await.context("HTTP write failed")?;
        if target.path.starts_with("/watch") {
            return read_watch_cdn_response(&mut tls).await;
        }

        let mut buf = [0u8; 4096];
        let mut total = 0usize;
        while total < buf.len() {
            match tls.read(&mut buf[total..]).await {
                Ok(0) => break,
                Ok(n) => {
                    let scan_from = total.saturating_sub(3);
                    total += n;
                    if buf[scan_from..total].windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                Err(e) if total > 0 => {
                    let _ = e;
                    break;
                }
                Err(e) => return Err(e).context("HTTP read failed"),
            }
        }
        let line_end = buf[..total]
            .iter()
            .position(|&b| b == b'\r' || b == b'\n')
            .unwrap_or(total);
        let status_line = std::str::from_utf8(&buf[..line_end]).unwrap_or("");
        let code = parse_status_code(status_line).context("missing HTTP status line")?;
        Ok::<(u16, String), anyhow::Error>((code, String::new()))
    })
    .await;

    let latency_ms = started.elapsed().as_millis() as u64;
    match res {
        Ok(Ok((code, body))) if (200..500).contains(&code) => (
            TargetProbeResult {
                id: target.id.clone(),
                label: target.label.clone(),
                host: target.host.clone(),
                ok: true,
                status_code: Some(code),
                latency_ms,
                error: None,
            },
            Some(body),
        ),
        Ok(Ok((code, _))) => (
            TargetProbeResult {
                id: target.id.clone(),
                label: target.label.clone(),
                host: target.host.clone(),
                ok: false,
                status_code: Some(code),
                latency_ms,
                error: Some(format!("HTTP {code}")),
            },
            None,
        ),
        Ok(Err(e)) => (
            TargetProbeResult {
                id: target.id.clone(),
                label: target.label.clone(),
                host: target.host.clone(),
                ok: false,
                status_code: None,
                latency_ms,
                error: Some(e.to_string()),
            },
            None,
        ),
        Err(_) => (
            TargetProbeResult {
                id: target.id.clone(),
                label: target.label.clone(),
                host: target.host.clone(),
                ok: false,
                status_code: None,
                latency_ms,
                error: Some("timeout".to_string()),
            },
            None,
        ),
    }
}

async fn wait_for_nfqueue_async(qnum: u16, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if nfqueue_ready(qnum) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    false
}

fn write_state(path: Option<&Path>, report: &TestRunReport) {
    if let Some(p) = path {
        if let Ok(bytes) = serde_json::to_vec(report) {
            let _ = atomic_write_nosync(p, &bytes);
        }
    }
}

async fn spawn_nfqws2_async(bin: &Path, conf_path: &Path, qnum: u16) -> Result<ChildGuard> {
    let conf_arg = format!("@{}", conf_path.display());
    let mut command = Command::new(bin);
    command
        .arg(&conf_arg)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    #[cfg(target_os = "linux")]
    unsafe {
        command.pre_exec(|| {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = command
        .spawn()
        .with_context(|| format!("spawning {}", bin.display()))?;
    let mut guard = ChildGuard(Some(child));
    if !wait_for_nfqueue_async(qnum, Duration::from_millis(1500)).await {
        if let Some(ch) = guard.0.as_mut() {
            if let Ok(Some(st)) = ch.try_wait() {
                anyhow::bail!("nfqws2 exited prematurely with {st}");
            }
        }
    }
    Ok(guard)
}

fn current_epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn load_cached_cdn_at(path: &Path, now_epoch_s: u64) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let entry: CdnCacheEntry = serde_json::from_str(&raw).ok()?;
    if entry.host.is_empty() || now_epoch_s.saturating_sub(entry.ts_epoch_s) > CDN_CACHE_TTL_SECS {
        return None;
    }
    Some(entry.host)
}

fn save_cached_cdn_at(path: &Path, host: &str, now_epoch_s: u64) -> Result<()> {
    let entry = CdnCacheEntry {
        host: host.to_string(),
        ts_epoch_s: now_epoch_s,
    };
    atomic_write(path, serde_json::to_string(&entry)?.as_bytes())
}

fn pick_test_workers(cfg: &ShumConfig, count: usize) -> Vec<(u16, u32)> {
    let qnums: Vec<u16> = [201u16, 202, 203, 204]
        .into_iter()
        .filter(|&q| q != cfg.zapret.qnum)
        .collect();
    let used_mask = cfg.zapret.fwmark | cfg.tg_proxy.bypass_mark;
    let marks: Vec<u32> = [
        TEST_PROBE_MARK,
        TEST_PROBE_MARK_ALT,
        0x0800_0000,
        0x0400_0000,
        0x0200_0000,
    ]
    .into_iter()
    .filter(|&m| (m & used_mask) == 0)
    .collect();
    (0..count)
        .map(|i| {
            let q = *qnums.get(i).unwrap_or(&(201 + i as u16));
            let m = *marks
                .get(i)
                .unwrap_or(if i == 0 { &TEST_PROBE_MARK } else { &TEST_PROBE_MARK_ALT });
            (q, m)
        })
        .collect()
}

async fn run_single_preset_worker(
    cfg: &ShumConfig,
    opts: &TestPresetsOptions,
    layout: &PathLayout,
    connector: &Arc<TlsConnector>,
    targets: &[ProbeTargetSpec],
    resolved_addrs: &[Option<SocketAddr>],
    probe_timeout: Duration,
    worker_idx: usize,
    worker_qnum: u16,
    worker_mark: u32,
    preset: &shum_core::PresetInfo,
) -> PresetTestResult {
    let worker_dir = opts.test_run_dir.join(format!("worker-{worker_idx}"));
    let mut target_results = Vec::new();
    let mut preset_err = fs::create_dir_all(&worker_dir).err().map(|e| e.to_string());

    if preset_err.is_none() {
        let tcfg = build_isolated_test_config(cfg, preset.id, worker_qnum, &worker_dir);
        match PresetCompiler::compile(&tcfg, layout) {
            Ok(plan) => {
                let conf_path = worker_dir.join("nfqws2.conf");
                if let Err(e) = atomic_write_nosync(&conf_path, plan.conf_content.as_bytes()) {
                    preset_err = Some(e.to_string());
                } else {
                    match spawn_nfqws2_async(&opts.nfqws2_bin, &conf_path, worker_qnum).await {
                        Ok(proc_guard) => {
                            let mut set = JoinSet::new();
                            for (idx, (tgt, addr)) in
                                targets.iter().zip(resolved_addrs.iter()).enumerate()
                            {
                                let c = connector.clone();
                                let t = tgt.clone();
                                let a = *addr;
                                set.spawn(async move {
                                    let (r, _) =
                                        probe_https(&c, &t, a, worker_mark, probe_timeout).await;
                                    (idx, r)
                                });
                            }
                            let mut ordered: Vec<Option<TargetProbeResult>> =
                                vec![None; targets.len()];
                            while let Some(joined) = set.join_next().await {
                                if let Ok((idx, r)) = joined {
                                    ordered[idx] = Some(r);
                                }
                            }
                            proc_guard.shutdown().await;
                            for item in ordered.into_iter().flatten() {
                                target_results.push(item);
                            }
                        }
                        Err(e) => preset_err = Some(e.to_string()),
                    }
                }
            }
            Err(e) => preset_err = Some(e.to_string()),
        }
    }

    let passed = target_results.iter().filter(|r| r.ok).count();
    let sum_lat: u64 = target_results
        .iter()
        .filter(|r| r.ok)
        .map(|r| r.latency_ms)
        .sum();
    let avg_latency_ms = if passed > 0 {
        sum_lat / (passed as u64)
    } else {
        0
    };

    PresetTestResult {
        id: preset.id.to_string(),
        name: preset.name.to_string(),
        description: preset.description.to_string(),
        rank: 0,
        passed,
        total: targets.len(),
        avg_latency_ms,
        targets: target_results,
        error: preset_err,
    }
}

async fn discover_live_cdn(
    connector: &TlsConnector,
    cfg: &ShumConfig,
    workers: &[(u16, u32)],
    opts: &TestPresetsOptions,
    layout_base: &PathLayout,
) -> Option<String> {
    let mut candidates = Vec::with_capacity(2);
    for preset_id in [cfg.zapret.preset.as_str(), "alt12", "general", "alt11"] {
        if !candidates.contains(&preset_id) {
            candidates.push(preset_id);
        }
        if candidates.len() >= workers.len().max(1).min(2) {
            break;
        }
    }

    let mut set = JoinSet::new();
    for (idx, preset_id) in candidates.into_iter().enumerate() {
        let (test_qnum, probe_mark) = workers[idx];
        let worker_dir = opts.test_run_dir.join(format!("worker-{idx}"));
        let _ = fs::create_dir_all(&worker_dir);
        let tcfg = build_isolated_test_config(cfg, preset_id, test_qnum, &worker_dir);
        let Ok(plan) = PresetCompiler::compile_validated(&tcfg, layout_base) else {
            continue;
        };
        let conf_path = worker_dir.join("nfqws2.conf");
        if atomic_write_nosync(&conf_path, plan.conf_content.as_bytes()).is_err() {
            continue;
        }
        let nfqws2_bin = opts.nfqws2_bin.clone();
        let conn = connector.clone();
        set.spawn(async move {
            let Ok(proc_guard) = spawn_nfqws2_async(&nfqws2_bin, &conf_path, test_qnum).await else {
                return None;
            };
            let watch_target = ProbeTargetSpec {
                id: "yt-watch".to_string(),
                label: "Watch".to_string(),
                host: "www.youtube.com".to_string(),
                path: "/watch?v=dQw4w9WgXcQ".to_string(),
            };
            let (res, body) =
                probe_https(&conn, &watch_target, None, probe_mark, Duration::from_millis(4500))
                    .await;
            proc_guard.shutdown().await;
            if res.ok {
                body.as_deref().and_then(extract_googlevideo_host)
            } else {
                None
            }
        });
    }

    while let Some(joined) = set.join_next().await {
        if let Ok(Some(cdn)) = joined {
            set.abort_all();
            return Some(cdn);
        }
    }
    None
}

pub fn probe_host(cfg: &ShumConfig, raw_host: &str, timeout_ms: u64) -> Result<ProbeHostReport> {
    let cleaned = raw_host
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if cleaned.is_empty() || cleaned.chars().any(char::is_whitespace) {
        anyhow::bail!("invalid host '{raw_host}'");
    }

    let timeout = Duration::from_millis(timeout_ms.clamp(500, 15_000));
    let connector = shared_tls_connector()?;
    let status = crate::read_status(cfg);
    let shum_running = status.running && status.nfqws2_running;

    let check_lists = ["list-general", "list-general-user", "list-google", "list-auto"];
    let mut in_lists = false;
    for lname in check_lists {
        if let Ok(txt) = crate::list_text(cfg, lname) {
            if txt.lines().any(|l| {
                let t = l.trim().trim_start_matches(['^', '!']);
                !t.is_empty()
                    && !t.starts_with('#')
                    && (cleaned.eq_ignore_ascii_case(t)
                        || cleaned.ends_with(&format!(".{}", t.to_ascii_lowercase())))
            }) {
                in_lists = true;
                break;
            }
        }
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;

    let spec = ProbeTargetSpec {
        id: "probe".to_string(),
        label: cleaned.clone(),
        host: cleaned.clone(),
        path: "/".to_string(),
    };
    let (direct_res, shum_res) = rt.block_on(async {
        let addr = resolve_v4_or_any(&cleaned).await.ok();
        let d_fut = probe_https(&connector, &spec, addr, 0, timeout);
        if shum_running {
            let s_fut = probe_https(&connector, &spec, addr, TEST_PROBE_MARK, timeout);
            let (d, s) = tokio::join!(d_fut, s_fut);
            (d.0, Some(s.0))
        } else {
            let (d, _) = d_fut.await;
            (d, None)
        }
    });

    let (shum_ok, shum_code, shum_ms, shum_error) = match shum_res {
        Some(r) => (r.ok, r.status_code, r.latency_ms, r.error),
        None => (false, None, 0, Some("shumd/nfqws2 is not running".to_string())),
    };

    Ok(ProbeHostReport {
        host: cleaned,
        shum_running,
        direct_ok: direct_res.ok,
        direct_code: direct_res.status_code,
        direct_ms: direct_res.latency_ms,
        direct_error: direct_res.error,
        shum_ok,
        shum_code,
        shum_ms,
        shum_error,
        in_lists,
        needed_in_list: !direct_res.ok && !in_lists,
    })
}

pub fn run_test_presets(cfg: &ShumConfig, opts: &TestPresetsOptions) -> Result<TestRunReport> {
    validate_config(cfg)?;
    fs::create_dir_all(&opts.test_run_dir)?;
    let layout = PathLayout::from_config(&cfg.global);
    ListManager::new(&layout.lists_dir).ensure_defaults()?;
    shum_core::ensure_bin_assets(
        &layout.bin_dir,
        &cfg.zapret.discord_udp_fake,
        &cfg.zapret.game_udp_fake,
    )?;

    let all_presets = PresetCatalog::all();
    let presets: Vec<_> = match &opts.preset_filter {
        Some(filter) => all_presets
            .iter()
            .filter(|p| filter.iter().any(|f| f.eq_ignore_ascii_case(p.id)))
            .collect(),
        None => all_presets.iter().collect(),
    };
    if presets.is_empty() {
        anyhow::bail!("no matching presets selected for testing");
    }

    let worker_count = presets.len().min(MAX_TESTER_WORKERS);
    let workers = pick_test_workers(cfg, worker_count);
    let nft_rules = render_test_nft_workers(cfg.zapret.fwmark, &workers);
    let _nft_guard = NftGuard::install(&nft_rules, &opts.test_run_dir.join("shum_test.nft"))?;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_count.max(1))
        .enable_all()
        .build()?;
    let connector = shared_tls_connector()?;
    let mut targets = default_targets();
    for raw in &opts.extra_targets {
        let extra = parse_extra_target(raw)?;
        if !targets.iter().any(|t| t.host == extra.host && t.path == extra.path) {
            targets.push(extra);
        }
    }

    let mut report = TestRunReport {
        state: "running".to_string(),
        ok: true,
        completed: 0,
        total: presets.len(),
        current_preset: Some("discovering CDN".to_string()),
        current_active_preset: cfg.zapret.preset.clone(),
        targets: targets.clone(),
        top3: Vec::new(),
        results: Vec::new(),
        error: None,
    };
    write_state(opts.state_file.as_deref(), &report);

    rt.block_on(async {
        let cdn_cache_path = opts.test_run_dir.join("cdn_cache.json");
        let cached_cdn = load_cached_cdn_at(&cdn_cache_path, current_epoch_secs());
        let resolved_cdn = match cached_cdn {
            Some(cdn) => Some(cdn),
            None => {
                let discovered = discover_live_cdn(
                    &connector,
                    cfg,
                    &workers,
                    opts,
                    &layout,
                )
                .await;
                if let Some(ref cdn) = discovered {
                    let _ = save_cached_cdn_at(&cdn_cache_path, cdn, current_epoch_secs());
                }
                discovered
            }
        };
        if let Some(cdn) = resolved_cdn {
            if let Some(slot) = targets.iter_mut().find(|t| t.id == "googlevideo") {
                slot.host = cdn;
            }
        }
        report.targets = targets.clone();

        // Pre-resolve target IPs in parallel once so every preset tests identical endpoints cleanly.
        let mut resolved_addrs: Vec<Option<SocketAddr>> = vec![None; targets.len()];
        let mut dns_set = JoinSet::new();
        for (idx, t) in targets.iter().enumerate() {
            let host = t.host.clone();
            dns_set.spawn(async move { (idx, resolve_v4_or_any(&host).await.ok()) });
        }
        while let Some(joined) = dns_set.join_next().await {
            if let Ok((idx, addr)) = joined {
                resolved_addrs[idx] = addr;
            }
        }

        let probe_timeout = Duration::from_millis(opts.timeout_ms.max(1000));
        report.results.reserve(presets.len());

        report.current_preset = Some(
            presets
                .iter()
                .take(worker_count)
                .map(|p| p.id)
                .collect::<Vec<_>>()
                .join(", "),
        );
        write_state(opts.state_file.as_deref(), &report);

        let next_idx = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let presets_arc: Arc<Vec<&'static shum_core::PresetInfo>> = Arc::new(presets.clone());
        let targets_arc = Arc::new(targets.clone());
        let addrs_arc = Arc::new(resolved_addrs);
        let cfg_arc = Arc::new(cfg.clone());
        let opts_arc = Arc::new(opts.clone());
        let layout_arc = Arc::new(layout.clone());

        let mut worker_set = JoinSet::new();
        for (w_idx, &(w_qnum, w_mark)) in workers.iter().enumerate() {
            let next_idx = next_idx.clone();
            let tx = tx.clone();
            let presets_arc = presets_arc.clone();
            let targets_arc = targets_arc.clone();
            let addrs_arc = addrs_arc.clone();
            let cfg_arc = cfg_arc.clone();
            let opts_arc = opts_arc.clone();
            let layout_arc = layout_arc.clone();
            let connector = connector.clone();
            worker_set.spawn(async move {
                loop {
                    let idx = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(&preset) = presets_arc.get(idx) else {
                        break;
                    };
                    let res = run_single_preset_worker(
                        &cfg_arc,
                        &opts_arc,
                        &layout_arc,
                        &connector,
                        &targets_arc,
                        &addrs_arc,
                        probe_timeout,
                        w_idx,
                        w_qnum,
                        w_mark,
                        preset,
                    )
                    .await;
                    let _ = tx.send(res);
                }
            });
        }
        drop(tx);

        while let Some(res) = rx.recv().await {
            report.results.push(res);
            let top3 = rank_results(&mut report.results, &cfg.zapret.preset);
            report.completed = report.results.len();
            let remaining: Vec<&str> = presets
                .iter()
                .map(|p| p.id)
                .filter(|id| !report.results.iter().any(|r| r.id == *id))
                .take(worker_count)
                .collect();
            report.current_preset = if remaining.is_empty() {
                None
            } else {
                Some(remaining.join(", "))
            };
            report.top3 = top3;
            write_state(opts.state_file.as_deref(), &report);
        }
        while worker_set.join_next().await.is_some() {}
    });

    let top_ids: Vec<String> = report.top3.iter().map(|r| r.id.clone()).collect();
    if !top_ids.is_empty() {
        let _ = crate::save_tester_top(cfg, &top_ids);
    }

    report.state = "done".to_string();
    report.current_preset = None;
    write_state(opts.state_file.as_deref(), &report);
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rank_results_prefers_higher_passed_then_lower_latency() {
        let make = |id: &str, passed: usize, lat: u64| PresetTestResult {
            id: id.to_string(),
            name: id.to_string(),
            description: String::new(),
            rank: 0,
            passed,
            total: 6,
            avg_latency_ms: lat,
            targets: Vec::new(),
            error: None,
        };
        let mut list = vec![
            make("alt11", 4, 150),
            make("alt12", 6, 420),
            make("general", 6, 180),
            make("exp", 5, 110),
            make("alt13", 0, 0),
        ];
        let top3 = rank_results(&mut list, "alt11");
        assert_eq!(top3.len(), 3);
        assert_eq!(top3[0].id, "general");
        assert_eq!(top3[0].rank, 1);
        assert_eq!(top3[1].id, "alt12");
        assert_eq!(top3[1].rank, 2);
        assert_eq!(top3[2].id, "exp");
        assert_eq!(top3[2].rank, 3);
    }

    #[test]
    fn extract_googlevideo_host_finds_rr_cdn() {
        let html = r#"foo "url":"https://rr4---sn-jvhnu5g-n8ve7.googlevideo.com/videoplayback?expire=1""#;
        assert_eq!(
            extract_googlevideo_host(html).as_deref(),
            Some("rr4---sn-jvhnu5g-n8ve7.googlevideo.com")
        );
        assert_eq!(extract_googlevideo_host("no cdn here"), None);
    }

    #[test]
    fn render_test_nft_uses_isolated_queue_and_bypass_mark() {
        let nft = render_test_nft(201, 0x4000_0000, TEST_PROBE_MARK);
        assert!(nft.contains("table inet shum_test"));
        assert!(nft.contains("queue num 201 bypass"));
        assert!(nft.contains("0x40000000"));
        assert!(nft.contains("0x10000000"));
    }

    #[test]
    fn render_test_nft_workers_emits_distinct_worker_queues_and_marks() {
        let cfg = ShumConfig::default();
        let workers = pick_test_workers(&cfg, 2);
        assert_eq!(workers.len(), 2);
        assert_ne!(workers[0].0, cfg.zapret.qnum);
        assert_ne!(workers[1].0, cfg.zapret.qnum);
        assert_ne!(workers[0].0, workers[1].0);
        assert_ne!(workers[0].1, workers[1].1);

        let nft = render_test_nft_workers(cfg.zapret.fwmark, &workers);
        assert!(nft.contains(&format!("queue num {} bypass", workers[0].0)));
        assert!(nft.contains(&format!("queue num {} bypass", workers[1].0)));
        assert!(nft.contains(&format!("0x{:08x}", workers[0].1)));
        assert!(nft.contains(&format!("0x{:08x}", workers[1].1)));
    }

    #[test]
    fn cdn_cache_roundtrip_and_ttl_expiry() {
        let dir = std::env::temp_dir().join(format!("shum-cdn-cache-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let cache_file = dir.join("cdn_cache.json");

        save_cached_cdn_at(&cache_file, "rr3---sn-test.googlevideo.com", 1_000).unwrap();
        assert_eq!(
            load_cached_cdn_at(&cache_file, 1_300).as_deref(),
            Some("rr3---sn-test.googlevideo.com")
        );
        assert_eq!(load_cached_cdn_at(&cache_file, 1_601), None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_isolated_test_config_overrides_qnum_and_disables_game_filter() {
        let cfg = ShumConfig::default();
        let test_cfg = build_isolated_test_config(&cfg, "alt12", 201, Path::new("/var/run/shum-test"));
        assert_eq!(test_cfg.zapret.preset, "alt12");
        assert_eq!(test_cfg.zapret.qnum, 201);
        assert_eq!(test_cfg.zapret.game_filter, GameFilterMode::Disabled);
        assert!(!test_cfg.tg_proxy.transparent_enabled);
    }

    #[test]
    fn parse_extra_target_strips_scheme_and_validates() {
        let spec = parse_extra_target("https://rutracker.org/forum").unwrap();
        assert_eq!(spec.host, "rutracker.org");
        assert_eq!(spec.path, "/forum");

        let with_port = parse_extra_target("example.org:8443").unwrap();
        assert_eq!(with_port.host, "example.org");
        assert_eq!(with_port.path, "/");

        assert!(parse_extra_target("invalid").is_err());
        assert!(parse_extra_target("bad host.com").is_err());
    }
}
