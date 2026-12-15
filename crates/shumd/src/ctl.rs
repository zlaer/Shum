use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::path::PathBuf;
use std::process::Command as StdCommand;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use serde_json::json;
use shum_core::{IpSetMode, ListKind, ListManager, PresetCatalog, ShumConfig};

#[derive(Debug, Parser)]
#[command(
    name = "shumctl",
    version,
    about = "Manage Shum services and configuration"
)]
struct Cli {
    #[arg(long, global = true, default_value = "/etc/config/shum")]
    config: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    Apply {
        #[arg(long)]
        dry_run: bool,
    },
    Reload,
    Status {
        #[arg(long)]
        json: bool,
    },
    Presets {
        #[arg(long)]
        json: bool,
    },
    Lists {
        #[command(subcommand)]
        action: Option<ListAction>,
        #[arg(long)]
        json: bool,
    },
    Logs {
        #[arg(long)]
        json: bool,
        #[arg(long, default_value_t = 100)]
        limit: usize,
        #[arg(long)]
        source: Option<String>,
    },
    NftGen,
    Doctor {
        #[arg(long)]
        json: bool,
    },
    Version {
        #[arg(long)]
        json: bool,
    },
    Update {
        #[arg(long)]
        check: bool,
        #[arg(long)]
        yes: bool,
        #[arg(long)]
        version: Option<String>,
        #[arg(long)]
        json: bool,
    },
    TestPresets {
        #[arg(long)]
        json: bool,
        #[arg(long)]
        state_file: Option<PathBuf>,
        #[arg(long, default_value_t = 3500)]
        timeout_ms: u64,
        #[arg(long)]
        presets: Option<String>,
        #[arg(long)]
        target_host: Option<String>,
    },
    TestTg {
        #[arg(long)]
        json: bool,
        #[arg(long)]
        state_file: Option<PathBuf>,
        #[arg(long, default_value_t = 3500)]
        timeout_ms: u64,
        #[arg(long, default_value_t = 2)]
        dc: u16,
    },
    Backup {
        #[command(subcommand)]
        action: BackupAction,
    },
    TgLink {
        #[arg(long)]
        host: Option<String>,
        #[arg(long, default_value = "ee")]
        mode: String,
        #[arg(long)]
        generate: bool,
        #[arg(long)]
        json: bool,
    },
    Probe {
        host: String,
        #[arg(long, default_value_t = 3500)]
        timeout_ms: u64,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum ListAction {
    Get {
        name: String,
        #[arg(long)]
        json: bool,
    },
    Set {
        name: String,
        #[arg(long)]
        file: PathBuf,
    },
    Add {
        name: String,
        entry: String,
    },
    Remove {
        name: String,
        entry: String,
    },
    Dump {
        #[arg(long)]
        json: bool,
    },
    IpsetMode {
        mode: String,
    },
    Update {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum BackupAction {
    Export {
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    Import {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        json: bool,
    },
}

pub fn run() -> Result<()> {
    run_from_args(std::env::args_os())
}

pub fn run_from_args<I, T>(args: I) -> Result<()>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let cli = Cli::parse_from(args);
    match cli.command {
        Command::Presets { json: as_json } => {
            if as_json {
                let fakes = shum_core::FAKE_BLOBS
                    .iter()
                    .map(|b| json!({"name": b.filename, "size": b.bytes.len()}))
                    .collect::<Vec<_>>();
                println!(
                    "{}",
                    serde_json::to_string(
                        &json!({"presets": PresetCatalog::all(), "fakes": fakes})
                    )?
                );
            } else {
                print!("{}", crate::human_presets());
            }
        }
        Command::Status { json: as_json } => {
            let cfg = ShumConfig::from_uci(&cli.config)
                .with_context(|| format!("reading config {}", cli.config.display()))?;
            let path = cfg.global.run_dir.join("status.json");
            let mut value = if path.is_file() {
                match fs::read_to_string(&path)
                    .ok()
                    .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
                {
                    Some(v) => v,
                    None => json!({"version": crate::VERSION, "running": false, "error": "status.json is malformed"}),
                }
            } else {
                serde_json::to_value(crate::DaemonStatus::stopped(&cfg))?
            };
            if let Some(obj) = value.as_object_mut() {
                obj.entry("version")
                    .or_insert_with(|| json!(crate::VERSION));
            }
            if as_json {
                println!("{}", serde_json::to_string(&value)?);
            } else {
                println!("{}", value);
            }
        }
        Command::Doctor { json: as_json } => {
            let cfg = crate::load_config(&cli.config)?;
            let report = crate::doctor(&cfg);
            if as_json {
                println!("{}", serde_json::to_string(&report)?);
            } else {
                println!("{}", serde_json::to_string_pretty(&report)?);
            }
        }
        Command::NftGen => {
            let cfg = crate::load_config(&cli.config)?;
            print!("{}", crate::render_nft(&cfg)?);
        }
        Command::Apply { dry_run } => {
            let cfg = crate::load_config(&cli.config)?;
            if dry_run {
                let (conf_path, nft_path) = crate::prepare_check(&cfg)?;
                println!(
                    "configuration valid; generated {} and {}",
                    conf_path.display(),
                    nft_path.display()
                );
            } else {
                run_service("reload")?;
            }
        }
        Command::Reload => run_service("reload")?,
        Command::Lists {
            action,
            json: as_json,
        } => {
            let cfg = crate::load_config(&cli.config)?;
            let lm = ListManager::new(&cfg.global.lists_dir);
            match action {
                Some(ListAction::Get {
                    name,
                    json: as_json,
                }) => {
                    let content = match crate::list_text(&cfg, &name) {
                        Ok(s) => s,
                        Err(_) => {
                            lm.ensure_defaults()?;
                            crate::list_text(&cfg, &name)?
                        }
                    };
                    if as_json {
                        let line_count = content
                            .lines()
                            .filter(|line| !line.trim().is_empty())
                            .count();
                        println!(
                            "{}",
                            serde_json::to_string(
                                &json!({"name": name, "content": content, "line_count": line_count})
                            )?
                        );
                    } else {
                        print!("{content}");
                    }
                }
                Some(ListAction::Set { name, file }) => {
                    lm.ensure_defaults()?;
                    let mut text = String::new();
                    fs::File::open(&file)?.read_to_string(&mut text)?;
                    crate::save_list(&cfg, &name, &text)?;
                    let reloaded = crate::notify_shumd_reload(&cfg);
                    println!("saved {name}{}", if reloaded { " (live reloaded)" } else { "" });
                }
                Some(ListAction::Add { name, entry }) => {
                    lm.ensure_defaults()?;
                    let changed = crate::edit_list_entry(&cfg, &name, &entry, true)?;
                    if changed {
                        let _ = crate::notify_shumd_reload(&cfg);
                    }
                    if as_json {
                        println!("{}", serde_json::to_string(&json!({"ok": true, "changed": changed}))?);
                    } else {
                        println!("{}", if changed { "added" } else { "already present" });
                    }
                }
                Some(ListAction::Remove { name, entry }) => {
                    lm.ensure_defaults()?;
                    let changed = crate::edit_list_entry(&cfg, &name, &entry, false)?;
                    if changed {
                        let _ = crate::notify_shumd_reload(&cfg);
                    }
                    if as_json {
                        println!("{}", serde_json::to_string(&json!({"ok": true, "changed": changed}))?);
                    } else {
                        println!("{}", if changed { "removed" } else { "not found" });
                    }
                }
                Some(ListAction::Dump { json: dump_json }) => {
                    let payload = crate::lists_dump_payload(&cfg)?;
                    let _ = dump_json;
                    println!("{}", serde_json::to_string(&payload)?);
                }
                Some(ListAction::IpsetMode { mode }) => {
                    let mode = mode.parse::<IpSetMode>()?;
                    lm.set_ipset_mode(mode)?;
                    let _ = crate::notify_shumd_reload(&cfg);
                    println!("ipset mode set to {mode}");
                }
                Some(ListAction::Update { json: update_json }) => {
                    let summary = crate::update_lists_from_upstream(&cfg)?;
                    let _ = crate::notify_shumd_reload(&cfg);
                    if update_json || as_json {
                        println!("{}", serde_json::to_string(&summary)?);
                    } else {
                        println!("updated {} list(s)", summary["updated"]);
                    }
                }
                None if as_json => {
                    if !lm.path_for(ListKind::ListGeneral).is_file() {
                        lm.ensure_defaults()?;
                    }
                    println!("{}", serde_json::to_string(&crate::list_payload(&cfg)?)?)
                }
                None => {
                    for kind in ListKind::all() {
                        println!("{}", kind.filename());
                    }
                }
            }
        }
        Command::Logs {
            json: as_json,
            limit,
            source,
        } => {
            let cfg = crate::load_config(&cli.config)?;
            // Clamp instead of rejecting: the LuCI RPC already caps at 10000 and
            // automation commonly passes an unbounded sentinel value.
            let limit = limit.min(10_000);
            let source = source.as_deref().unwrap_or("all");
            if !["all", "shumd", "nfqws2", "tg", "logread"].contains(&source) {
                anyhow::bail!("unknown log source {source:?}");
            }
            let matches_source = |line: &str| match source {
                "all" | "logread" => true,
                "shumd" => line.contains("shumd"),
                "nfqws2" => line.contains("nfqws2"),
                "tg" => line.contains("[tg]") || line.contains("tg_proxy"),
                _ => false,
            };
            let push_bounded = |ring: &mut std::collections::VecDeque<String>, line: &str| {
                if limit == 0 {
                    return;
                }
                if ring.len() >= limit {
                    ring.pop_front();
                }
                ring.push_back(line.to_string());
            };
            let path = cfg.global.run_dir.join("shum.log");
            let mut ring = std::collections::VecDeque::with_capacity(limit.min(256));
            let mut used_logread = false;
            if let Ok(output) = StdCommand::new("logread").output() {
                if output.status.success() {
                    used_logread = true;
                    let text = String::from_utf8_lossy(&output.stdout);
                    for line in text.lines() {
                        if (contains_ascii_ci(line, "shum") || contains_ascii_ci(line, "nfqws2"))
                            && matches_source(line)
                        {
                            push_bounded(&mut ring, line);
                        }
                    }
                }
            }
            if !used_logread && path.is_file() {
                let text = fs::read_to_string(path)?;
                for line in text.lines() {
                    if matches_source(line) {
                        push_bounded(&mut ring, line);
                    }
                }
            }
            if as_json {
                let lines: Vec<String> = ring.into_iter().collect();
                println!("{}", serde_json::to_string(&json!({"lines": lines}))?);
            } else {
                for line in ring {
                    println!("{line}");
                }
            }
        }
        Command::Version { json: as_json } => {
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string(&json!({
                        "version": crate::VERSION,
                        "repository": env!("CARGO_PKG_REPOSITORY"),
                    }))?
                );
            } else {
                println!("{}", crate::VERSION);
            }
        }
        Command::Update {
            check,
            yes,
            version,
            json: as_json,
        } => {
            run_updater(check, yes, version.as_deref(), as_json)?;
        }
        Command::TestPresets {
            json: as_json,
            state_file,
            timeout_ms,
            presets,
            target_host,
        } => {
            let cfg = crate::load_config(&cli.config)?;
            let nfqws2_bin = std::env::var_os("SHUM_NFQWS2")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/usr/bin/nfqws2"));
            let test_run_dir = state_file
                .as_ref()
                .and_then(|p| p.parent().map(PathBuf::from))
                .unwrap_or_else(|| PathBuf::from("/var/run/shum-test"));
            let preset_filter = presets.map(|s| {
                s.split(',')
                    .map(|p| p.trim().to_string())
                    .filter(|p| !p.is_empty())
                    .collect()
            });
            let extra_targets = target_host
                .map(|s| {
                    s.split(',')
                        .map(|h| h.trim().to_string())
                        .filter(|h| !h.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            let opts = crate::tester::TestPresetsOptions {
                state_file,
                timeout_ms,
                preset_filter,
                extra_targets,
                nfqws2_bin,
                test_run_dir,
            };
            let report = crate::tester::run_test_presets(&cfg, &opts)?;
            if as_json {
                println!("{}", serde_json::to_string(&report)?);
            } else {
                for item in &report.top3 {
                    println!(
                        "#{} {} ({}) - {}/{} avg {}ms",
                        item.rank, item.id, item.name, item.passed, item.total, item.avg_latency_ms
                    );
                }
            }
        }
        Command::TestTg {
            json: as_json,
            state_file,
            timeout_ms,
            dc,
        } => {
            let cfg = crate::load_config(&cli.config)?;
            let opts = crate::tester::TgTestOptions {
                state_file,
                timeout_ms,
                dc,
            };
            let report = crate::tester::run_test_tg(&cfg, &opts)?;
            if as_json {
                println!("{}", serde_json::to_string(&report)?);
            } else {
                println!(
                    "WS: {}  Front: {}  CF H2: {}  CF WS: {}  Best CF: {}",
                    report.ws_ok,
                    report.front_ok,
                    report.cf_h2_ok,
                    report.cf_ws_ok,
                    report.best_cf_domain.as_deref().unwrap_or("none")
                );
                for item in &report.items {
                    println!(
                        "  {:<8} {:<28} {} {}ms {}",
                        item.tier,
                        item.target,
                        if item.ok { "OK" } else { "FAIL" },
                        item.latency_ms,
                        item.error.as_deref().unwrap_or("")
                    );
                }
            }
        }
        Command::TgLink {
            host,
            mode,
            generate,
            json: as_json,
        } => {
            let cfg = crate::load_config(&cli.config)?;
            let secret = if generate || cfg.tg_proxy.secret_hex.trim().is_empty() {
                shum_tg_proxy::mtproto::generate_secret(&mode, &cfg.tg_proxy.fake_tls_domain)?
            } else {
                cfg.tg_proxy.secret_hex.trim().to_string()
            };
            let resolved_host = host
                .filter(|h| !h.trim().is_empty())
                .unwrap_or_else(detect_lan_ip);
            let port = cfg
                .tg_proxy
                .explicit_listen
                .parse::<std::net::SocketAddr>()
                .map(|a| a.port())
                .unwrap_or(1080);
            let (tg_link, tme_link) =
                shum_tg_proxy::mtproto::tg_proxy_links(&resolved_host, port, &secret);
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string(&json!({
                        "host": resolved_host,
                        "port": port,
                        "secret": secret,
                        "explicit_enabled": cfg.tg_proxy.explicit_enabled,
                        "tg_link": tg_link,
                        "tme_link": tme_link,
                    }))?
                );
            } else {
                println!("Secret: {secret}");
                println!("tg://  {tg_link}");
                println!("t.me:  {tme_link}");
            }
        }
        Command::Probe {
            host,
            timeout_ms,
            json: as_json,
        } => {
            let cfg = crate::load_config(&cli.config)?;
            let report = crate::tester::probe_host(&cfg, &host, timeout_ms)?;
            if as_json {
                println!("{}", serde_json::to_string(&report)?);
            } else {
                println!(
                    "{} | direct: {} ({}ms) | shum: {} ({}ms) | in_lists={}",
                    report.host,
                    if report.direct_ok { "OK" } else { "FAIL" },
                    report.direct_ms,
                    if report.shum_ok { "OK" } else { "FAIL" },
                    report.shum_ms,
                    report.in_lists
                );
            }
        }
        Command::Backup { action } => match action {
            BackupAction::Export { out, json: _ } => {
                let bundle = crate::backup_export(&cli.config)?;
                let encoded = serde_json::to_string_pretty(&bundle)?;
                if let Some(path) = out {
                    crate::atomic_write(&path, encoded.as_bytes())?;
                    println!("{}", json!({"ok": true, "path": path}));
                } else {
                    println!("{encoded}");
                }
            }
            BackupAction::Import { file, json: as_json } => {
                let mut raw = String::new();
                if file.as_os_str() == "-" {
                    std::io::stdin().read_to_string(&mut raw)?;
                } else {
                    fs::File::open(&file)?.read_to_string(&mut raw)?;
                }
                let restored = crate::backup_import(&cli.config, &raw)?;
                if as_json {
                    println!(
                        "{}",
                        serde_json::to_string(&json!({
                            "ok": true,
                            "preset": restored.zapret.preset,
                        }))?
                    );
                } else {
                    println!("restored preset {}", restored.zapret.preset);
                }
            }
        },
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_multicall_and_new_subcommands() {
        let c1 = Cli::try_parse_from(["shumctl", "test-tg", "--json", "--dc", "4"]).unwrap();
        assert!(matches!(c1.command, Command::TestTg { json: true, dc: 4, .. }));

        let c2 = Cli::try_parse_from([
            "shumctl",
            "test-presets",
            "--target-host",
            "rutracker.org",
            "--json",
        ])
        .unwrap();
        assert!(matches!(
            c2.command,
            Command::TestPresets { target_host: Some(_), json: true, .. }
        ));

        let c3 = Cli::try_parse_from(["shumctl", "lists", "update", "--json"]).unwrap();
        assert!(matches!(
            c3.command,
            Command::Lists {
                action: Some(ListAction::Update { json: true }),
                ..
            }
        ));

        let c4 = Cli::try_parse_from(["shumctl", "backup", "export", "--json"]).unwrap();
        assert!(matches!(
            c4.command,
            Command::Backup {
                action: BackupAction::Export { .. }
            }
        ));
        let c5 = Cli::try_parse_from(["shumctl", "tg-link", "--generate", "--json"]).unwrap();
        assert!(matches!(c5.command, Command::TgLink { generate: true, json: true, .. }));
        let c6 = Cli::try_parse_from(["shumctl", "probe", "youtube.com", "--json"]).unwrap();
        assert!(matches!(c6.command, Command::Probe { .. }));
        let c7 = Cli::try_parse_from(["shumctl", "lists", "dump", "--json"]).unwrap();
        assert!(matches!(c7.command, Command::Lists { action: Some(ListAction::Dump { .. }), .. }));
        assert!(contains_ascii_ci("INFO SHUMD[12]: ready", "shum"));
        assert!(!contains_ascii_ci("kernel: link up", "nfqws2"));
    }
}

fn detect_lan_ip() -> String {
    if let Ok(out) = StdCommand::new("uci")
        .args(["-q", "get", "network.lan.ipaddr"])
        .output()
    {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout);
            let first = s.split(['/', ' ', '\n', '\r']).next().unwrap_or("").trim();
            if !first.is_empty() && first.parse::<std::net::IpAddr>().is_ok() {
                return first.to_string();
            }
        }
    }
    "192.168.1.1".to_string()
}

#[inline]
fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() {
        return true;
    }
    h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

fn run_updater(
    check: bool,
    yes: bool,
    target_version: Option<&str>,
    as_json: bool,
) -> Result<()> {
    use anyhow::Context;

    let script = std::env::var_os("SHUM_UPDATE_SCRIPT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/usr/bin/shum-update"));
    let mut cmd = StdCommand::new(&script);
    if check {
        cmd.arg("--check");
    } else if yes {
        cmd.arg("--yes");
    }
    if let Some(ver) = target_version {
        cmd.arg("--version").arg(ver);
    }
    if as_json {
        cmd.arg("--json");
    }
    let status = cmd
        .status()
        .with_context(|| format!("calling {}", script.display()))?;
    if !status.success() {
        anyhow::bail!("{} exited with {status}", script.display());
    }
    Ok(())
}

fn run_service(action: &str) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        use anyhow::Context;

        let status = StdCommand::new("/etc/init.d/shum")
            .arg(action)
            .status()
            .context("calling /etc/init.d/shum")?;
        if !status.success() {
            anyhow::bail!("service command exited with {status}");
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = action;
        anyhow::bail!(
            "service control is available on OpenWrt only; use --dry-run for offline validation"
        );
    }
}
