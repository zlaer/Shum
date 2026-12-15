use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::config::{GameFilterMode, GlobalConfig, PortRange, ShumConfig};
use crate::error::{Result, ShumError};
use crate::presets::PresetCatalog;

pub const MAX_NFQWS2_CONF_BYTES: usize = 16381;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathLayout {
    pub lists_dir: PathBuf,
    pub bin_dir: PathBuf,
    pub lua_dir: PathBuf,
    pub run_dir: PathBuf,
}

impl PathLayout {
    pub fn openwrt_default() -> Self {
        Self {
            lists_dir: PathBuf::from("/etc/shum/lists"),
            bin_dir: PathBuf::from("/usr/share/shum/bin"),
            lua_dir: PathBuf::from("/usr/share/shum/lua"),
            run_dir: PathBuf::from("/var/run/shum"),
        }
    }

    pub fn from_config(cfg: &GlobalConfig) -> Self {
        Self {
            lists_dir: cfg.lists_dir.clone(),
            bin_dir: cfg.bin_dir.clone(),
            lua_dir: cfg.lua_dir.clone(),
            run_dir: cfg.run_dir.clone(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        for (label, path) in [
            ("lists_dir", &self.lists_dir),
            ("bin_dir", &self.bin_dir),
            ("lua_dir", &self.lua_dir),
            ("run_dir", &self.run_dir),
        ] {
            let s = path.to_string_lossy();
            if s.trim().is_empty() {
                return Err(ShumError::Validation(format!(
                    "PathLayout.{label} cannot be empty or whitespace-only"
                )));
            }
            if s.chars().any(|c| c.is_control() || c == '#') {
                return Err(ShumError::Validation(format!(
                    "PathLayout.{label} cannot contain control characters or '#'"
                )));
            }
        }
        Ok(())
    }
}

impl Default for PathLayout {
    fn default() -> Self {
        Self::openwrt_default()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NftPortSpec {
    pub tcp_ports: Vec<u16>,
    pub tcp_ranges: Vec<PortRange>,
    pub udp_ports: Vec<u16>,
    pub udp_ranges: Vec<PortRange>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledNfqws2Plan {
    pub preset_id: String,
    pub args: Vec<String>,
    pub conf_content: String,
    pub required_blobs: Vec<PathBuf>,
    pub required_lists: Vec<PathBuf>,
    pub nft_ports: NftPortSpec,
}

pub struct PresetCompiler;

impl PresetCompiler {
    pub fn compile(cfg: &ShumConfig, layout: &PathLayout) -> Result<CompiledNfqws2Plan> {
        cfg.validate()?;
        layout.validate()?;
        Self::compile_validated(cfg, layout)
    }

    pub fn compile_validated(cfg: &ShumConfig, layout: &PathLayout) -> Result<CompiledNfqws2Plan> {

        let preset_info = PresetCatalog::get(&cfg.zapret.preset)
            .ok_or_else(|| ShumError::UnknownPreset(cfg.zapret.preset.clone()))?;
        let preset_id = preset_info.id.to_string();

        let gf_tcp_ranges = PortRange::parse_list(&cfg.zapret.game_filter_tcp_ports)?;
        let gf_udp_ranges = PortRange::parse_list(&cfg.zapret.game_filter_udp_ports)?;

        let gf_tcp_active = matches!(
            cfg.zapret.game_filter,
            GameFilterMode::All | GameFilterMode::Tcp
        );
        let gf_udp_active = matches!(
            cfg.zapret.game_filter,
            GameFilterMode::All | GameFilterMode::Udp
        );

        let mut udp_ranges = vec![
            PortRange {
                start: 19294,
                end: 19344,
            },
            PortRange {
                start: 50000,
                end: 50100,
            },
        ];
        if gf_udp_active {
            udp_ranges.extend(gf_udp_ranges.iter().copied());
        }

        let nft_ports = NftPortSpec {
            tcp_ports: vec![80, 443, 2053, 2083, 2087, 2096, 8443],
            tcp_ranges: if gf_tcp_active {
                gf_tcp_ranges.clone()
            } else {
                Vec::new()
            },
            udp_ports: vec![443],
            udp_ranges,
        };

        let mut builder = PlanBuilder::new(cfg, layout);
        let gf_tcp_str = if gf_tcp_active {
            Some(PortRange::format_list(&gf_tcp_ranges))
        } else {
            None
        };
        let gf_udp_str = if gf_udp_active {
            Some(PortRange::format_list(&gf_udp_ranges))
        } else {
            None
        };

        emit_preset(
            &mut builder,
            &preset_id,
            gf_tcp_str.as_deref(),
            gf_udp_str.as_deref(),
        )?;
        // Isolate googlevideo.com from fake/ip_id=zero presets so ISP GGC nodes
        // (which drop fake/ip_id=zero ClientHellos) use pure multidisorder.
        builder.add_profile(vec![
            "--filter-tcp=443".to_string(),
            "--hostlist-domains=googlevideo.com".to_string(),
            "--payload=tls_client_hello".to_string(),
            "--lua-desync=multidisorder:pos=1,midsld".to_string(),
        ]);
        if cfg.zapret.auto_hostlist {
            // Place --hostlist-auto after googlevideo.com so nfqws2's autohostlist
            // fast-match rule (desync.c:274) cannot intercept googlevideo segments
            // or pollute list-auto.txt before the isolated multidisorder profile runs.
            let live_auto = layout.run_dir.join("list-auto.txt");
            let mut auto_prof = vec![
                "--filter-tcp=80,443".to_string(),
                format!("--hostlist-auto={}", fmt_path(&live_auto)),
                format!(
                    "--hostlist-auto-fail-threshold={}",
                    cfg.zapret.auto_hostlist_fail_threshold
                ),
                format!(
                    "--hostlist-auto-fail-time={}",
                    cfg.zapret.auto_hostlist_fail_time
                ),
            ];
            builder.exclude_all(&mut auto_prof);
            auto_prof.push(builder.list_arg("--hostlist-exclude", "list-google.txt"));
            auto_prof.push("--hostlist-exclude-domains=googlevideo.com".to_string());
            auto_prof.push("--payload=tls_client_hello,http_req".to_string());
            auto_prof.push("--lua-desync=multidisorder:pos=1,midsld".to_string());
            builder.add_profile(auto_prof);
        }
        if cfg.zapret.block_google_quic {
            let google_list = builder.list_arg("--hostlist", "list-google.txt");
            builder.add_profile(vec![
                "--filter-udp=443".to_string(),
                google_list,
                "--payload=quic_initial".to_string(),
                "--lua-desync=drop".to_string(),
            ]);
        }

        let mut args = Vec::new();
        args.push(format!("--qnum={}", cfg.zapret.qnum));
        args.push(format!("--fwmark=0x{:08x}", cfg.zapret.fwmark));
        if cfg.zapret.bind_fix4 {
            args.push("--bind-fix4".to_string());
        }
        if cfg.zapret.bind_fix6 {
            args.push("--bind-fix6".to_string());
        }
        if cfg.zapret.debug {
            args.push("--debug".to_string());
        }

        for lua_name in [
            "zapret-lib.lua",
            "zapret-antidpi.lua",
            "zapret-auto.lua",
            "shum-extras.lua",
        ] {
            let p = layout.lua_dir.join(lua_name);
            args.push(format!("--lua-init=@{}", fmt_path(&p)));
        }

        let mut required_blobs = Vec::new();
        for (blob_name, path) in &builder.used_blobs {
            args.push(format!("--blob={blob_name}:@{}", fmt_path(path)));
            if !required_blobs.contains(path) {
                required_blobs.push(path.clone());
            }
        }

        if !cfg.zapret.extra_args.trim().is_empty() {
            let extra = split_shell_tokens(&cfg.zapret.extra_args)?;
            args.extend(extra);
        }

        for (idx, profile) in builder.profiles.into_iter().enumerate() {
            if idx > 0 {
                args.push("--new".to_string());
            }
            args.extend(profile);
        }

        for custom in &cfg.zapret.custom_profiles {
            let tokens = split_shell_tokens(custom)?;
            let mut slice = tokens.as_slice();
            while slice.first().map(String::as_str) == Some("--new") {
                slice = &slice[1..];
            }
            if slice.is_empty() {
                continue;
            }
            args.push("--new".to_string());
            args.extend_from_slice(slice);
        }

        let conf_content = render_conf(&args);
        if conf_content.len() > MAX_NFQWS2_CONF_BYTES {
            return Err(ShumError::ConfigTooLarge(conf_content.len()));
        }

        Ok(CompiledNfqws2Plan {
            preset_id,
            args,
            conf_content,
            required_blobs,
            required_lists: builder.used_lists,
            nft_ports,
        })
    }
}

struct PlanBuilder<'a> {
    cfg: &'a ShumConfig,
    layout: &'a PathLayout,
    used_blobs: BTreeMap<&'static str, PathBuf>,
    used_lists: Vec<PathBuf>,
    profiles: Vec<Vec<String>>,
}

impl<'a> PlanBuilder<'a> {
    fn new(cfg: &'a ShumConfig, layout: &'a PathLayout) -> Self {
        Self {
            cfg,
            layout,
            used_blobs: BTreeMap::new(),
            used_lists: Vec::new(),
            profiles: Vec::new(),
        }
    }

    fn use_blob(&mut self, id: &'static str) -> &'static str {
        let filename: &str = match id {
            "b_quic_google" => "quic_initial_www_google_com.bin",
            "b_quic_4pda" => "quic_initial_4pda_to.bin",
            "b_discord_udp" => &self.cfg.zapret.discord_udp_fake,
            "b_game_udp" => &self.cfg.zapret.game_udp_fake,
            "b_stun" => "stun.bin",
            "b_stun2" => "stun2.bin",
            "b_tls_google" => "tls_clienthello_www_google_com.bin",
            "b_tls_4pda" => "tls_clienthello_4pda_to.bin",
            "b_tls_sferum" => "tls_clienthello_www_sferum_ru.bin",
            "b_tls_sochi" => "tls_clienthello_sochi_park.bin",
            _ => return id,
        };
        self.used_blobs
            .entry(id)
            .or_insert_with(|| self.layout.bin_dir.join(filename));
        id
    }

    fn list_arg(&mut self, flag: &str, filename: &str) -> String {
        let path = self.layout.lists_dir.join(filename);
        if !self.used_lists.contains(&path) {
            self.used_lists.push(path.clone());
        }
        format!("{flag}={}", fmt_path(&path))
    }

    fn hostlist_gen_with_auto(&mut self, prof: &mut Vec<String>) {
        prof.push(self.list_arg("--hostlist", "list-general.txt"));
        prof.push(self.list_arg("--hostlist", "list-general-user.txt"));
        if self.cfg.zapret.auto_hostlist {
            let persist_auto = self.layout.lists_dir.join("list-auto.txt");
            if !self.used_lists.contains(&persist_auto) {
                self.used_lists.push(persist_auto);
            }
            let live_auto = self.layout.run_dir.join("list-auto.txt");
            prof.push(format!("--hostlist={}", fmt_path(&live_auto)));
        } else {
            prof.push(self.list_arg("--hostlist", "list-auto.txt"));
        }
        // Built-in workerless Telegram transport SNIs (`WsPool` fronting SNI `sprinthost.ru`
        // and `CfH2`/`CfWs` `*.co.uk` domains) so `shum-tg-proxy` outbound TLS/HTTP traffic
        // queued via `local_out` is desynced by `nfqws2` out-of-the-box without editing lists.
        prof.push("--hostlist-domains=sprinthost.ru,co.uk".to_string());
    }

    fn exclude_all(&mut self, prof: &mut Vec<String>) {
        prof.push(self.list_arg("--hostlist-exclude", "list-exclude.txt"));
        prof.push(self.list_arg("--hostlist-exclude", "list-exclude-user.txt"));
        prof.push(self.list_arg("--ipset-exclude", "ipset-exclude.txt"));
        prof.push(self.list_arg("--ipset-exclude", "ipset-exclude-user.txt"));
    }

    fn exclude_quic_google(&mut self, prof: &mut Vec<String>) {
        if self.cfg.zapret.block_google_quic {
            prof.push(self.list_arg("--hostlist-exclude", "list-google.txt"));
        }
    }

    fn exclude_ip(&mut self, prof: &mut Vec<String>) {
        prof.push(self.list_arg("--ipset-exclude", "ipset-exclude.txt"));
        prof.push(self.list_arg("--ipset-exclude", "ipset-exclude-user.txt"));
    }

    fn add_profile(&mut self, prof: Vec<String>) {
        self.profiles.push(prof);
    }

    fn add_quic_p1(&mut self, repeats: u32, l7_quic: bool) {
        let mut p = Vec::new();
        if l7_quic {
            p.push("--filter-l7=quic".to_string());
        } else {
            p.push("--filter-udp=443".to_string());
        }
        self.hostlist_gen_with_auto(&mut p);
        self.exclude_all(&mut p);
        self.exclude_quic_google(&mut p);
        let blob = self.use_blob("b_quic_google");
        p.push("--payload=quic_initial".to_string());
        p.push(format!("--lua-desync=fake:blob={blob}:repeats={repeats}"));
        self.add_profile(p);
    }

    fn add_quic_p6(&mut self, repeats: u32) {
        let mut p = Vec::new();
        p.push("--filter-udp=443".to_string());
        p.push(self.list_arg("--ipset", "ipset-all.txt"));
        self.exclude_all(&mut p);
        self.exclude_quic_google(&mut p);
        let blob = self.use_blob("b_quic_google");
        p.push("--payload=quic_initial".to_string());
        p.push(format!("--lua-desync=fake:blob={blob}:repeats={repeats}"));
        self.add_profile(p);
    }

    fn add_discord_udp_std(&mut self, repeats: u32) {
        let mut p = Vec::new();
        p.push("--filter-udp=19294-19344,50000-50100".to_string());
        p.push("--filter-l7=discord,stun".to_string());
        let blob = self.use_blob("b_discord_udp");
        p.push("--payload=discord_ip_discovery".to_string());
        p.push(format!("--lua-desync=fake:blob={blob}:repeats={repeats}"));
        p.push("--payload=stun".to_string());
        p.push(format!("--lua-desync=fake:blob={blob}:repeats={repeats}"));
        self.add_profile(p);
    }

    fn add_game_udp_std(&mut self, gf_udp: Option<&str>, repeats: u32, cutoff: &str) {
        let Some(ports) = gf_udp else {
            return;
        };
        let mut p = Vec::new();
        p.push(format!("--filter-udp={ports}"));
        p.push(self.list_arg("--ipset", "ipset-all.txt"));
        self.exclude_ip(&mut p);
        p.push(format!("--out-range=-{cutoff}"));
        let blob = self.use_blob("b_game_udp");
        p.push("--payload=unknown".to_string());
        p.push(format!(
            "--lua-desync=fake:blob={blob}:repeats={repeats}:payload=unknown"
        ));
        self.add_profile(p);
    }

    fn tcp_p3_header(&self) -> Vec<String> {
        vec![
            "--filter-tcp=2053,2083,2087,2096,8443".to_string(),
            "--hostlist-domains=discord.media".to_string(),
        ]
    }

    fn tcp_p4_header(&mut self) -> Vec<String> {
        vec![
            "--filter-tcp=443".to_string(),
            self.list_arg("--hostlist", "list-google.txt"),
            "--hostlist-exclude-domains=googlevideo.com".to_string(),
        ]
    }

    fn tcp_p5_header(&mut self) -> Vec<String> {
        let mut p = vec!["--filter-tcp=80,443".to_string()];
        self.hostlist_gen_with_auto(&mut p);
        self.exclude_all(&mut p);
        p.push(self.list_arg("--hostlist-exclude", "list-google.txt"));
        p.push("--hostlist-exclude-domains=googlevideo.com".to_string());
        p
    }

    fn tcp_p7_header(&mut self, extra_exclude_domain: Option<&str>) -> Vec<String> {
        let mut p = vec![
            "--filter-tcp=80,443,8443".to_string(),
            self.list_arg("--ipset", "ipset-all.txt"),
        ];
        p.push(self.list_arg("--hostlist-exclude", "list-exclude.txt"));
        p.push(self.list_arg("--hostlist-exclude", "list-exclude-user.txt"));
        if let Some(dom) = extra_exclude_domain {
            p.push(format!("--hostlist-exclude-domains={dom},googlevideo.com"));
        } else {
            p.push("--hostlist-exclude-domains=googlevideo.com".to_string());
        }
        p.push(self.list_arg("--ipset-exclude", "ipset-exclude.txt"));
        p.push(self.list_arg("--ipset-exclude", "ipset-exclude-user.txt"));
        p
    }

    fn tcp_p8_header(&mut self, ports: &str, cutoff: &str) -> Vec<String> {
        let mut p = vec![
            format!("--filter-tcp={ports}"),
            self.list_arg("--ipset", "ipset-all.txt"),
        ];
        self.exclude_ip(&mut p);
        p.push(format!("--out-range=-{cutoff}"));
        p
    }
}

fn ip_id_suffix(ip_id_zero: bool) -> &'static str {
    if ip_id_zero {
        ":ip_id=zero"
    } else {
        ""
    }
}

fn emit_multisplit_seqovl(
    b: &mut PlanBuilder<'_>,
    p: &mut Vec<String>,
    payload: &str,
    pos: &str,
    seqovl: u32,
    pat_blob: &'static str,
    ip_id_zero: bool,
) {
    let pat = b.use_blob(pat_blob);
    let cli_payload = if payload == "~empty" {
        "known,unknown"
    } else {
        payload
    };
    p.push(format!("--payload={cli_payload}"));
    let lp = if payload == "~empty" {
        ":payload=~empty"
    } else {
        ""
    };
    p.push(format!(
        "--lua-desync=multisplit:pos={pos}:seqovl={seqovl}:seqovl_pattern={pat}{}{lp}",
        ip_id_suffix(ip_id_zero)
    ));
}

struct FakeArgs<'a> {
    blob: &'static str,
    repeats: Option<u32>,
    fooling: &'a str,
    tls_mod: Option<&'a str>,
    ip_id_zero: bool,
    lua_payload: Option<&'a str>,
}

fn emit_fake(
    b: &mut PlanBuilder<'_>,
    p: &mut Vec<String>,
    blob: &'static str,
    repeats: Option<u32>,
    fooling: &str,
    ip_id_zero: bool,
    lua_payload: Option<&str>,
) {
    emit_fake_inner(
        b,
        p,
        FakeArgs {
            blob,
            repeats,
            fooling,
            tls_mod: None,
            ip_id_zero,
            lua_payload,
        },
    );
}

fn emit_fake_tls(
    b: &mut PlanBuilder<'_>,
    p: &mut Vec<String>,
    blob: &'static str,
    repeats: Option<u32>,
    fooling: &str,
    tls_mod: &str,
    ip_id_zero: bool,
) {
    emit_fake_inner(
        b,
        p,
        FakeArgs {
            blob,
            repeats,
            fooling,
            tls_mod: Some(tls_mod),
            ip_id_zero,
            lua_payload: None,
        },
    );
}

fn emit_fake_inner(b: &mut PlanBuilder<'_>, p: &mut Vec<String>, args: FakeArgs<'_>) {
    use std::fmt::Write;
    let blob_ref = b.use_blob(args.blob);
    let mut act = String::with_capacity(64);
    let _ = write!(act, "--lua-desync=fake:blob={blob_ref}");
    if let Some(tm) = args.tls_mod {
        let _ = write!(act, ":tls_mod={tm}");
    }
    if let Some(r) = args.repeats {
        let _ = write!(act, ":repeats={r}");
    }
    if !args.fooling.is_empty() {
        let _ = write!(act, ":{}", args.fooling);
    }
    if args.ip_id_zero {
        act.push_str(":ip_id=zero");
    }
    if let Some(lp) = args.lua_payload {
        let _ = write!(act, ":payload={lp}");
    }
    p.push(act);
}

fn emit_preset(
    b: &mut PlanBuilder<'_>,
    preset_id: &str,
    gf_tcp: Option<&str>,
    gf_udp: Option<&str>,
) -> Result<()> {
    match preset_id {
        "general" => {
            b.add_quic_p1(6, false);
            b.add_discord_udp_std(6);

            let mut p3 = b.tcp_p3_header();
            emit_multisplit_seqovl(b, &mut p3, "tls_client_hello", "1", 681, "b_tls_google", false);
            b.add_profile(p3);

            let mut p4 = b.tcp_p4_header();
            emit_multisplit_seqovl(b, &mut p4, "tls_client_hello", "1", 681, "b_tls_google", true);
            b.add_profile(p4);

            let mut p5 = b.tcp_p5_header();
            emit_multisplit_seqovl(b, &mut p5, "tls_client_hello,http_req", "1", 568, "b_tls_4pda", false);
            b.add_profile(p5);

            b.add_quic_p6(6);

            let mut p7 = b.tcp_p7_header(None);
            emit_multisplit_seqovl(b, &mut p7, "tls_client_hello,http_req", "1", 568, "b_tls_4pda", false);
            b.add_profile(p7);

            if let Some(ports) = gf_tcp {
                let mut p8 = b.tcp_p8_header(ports, "n3");
                emit_multisplit_seqovl(b, &mut p8, "~empty", "1", 568, "b_tls_4pda", false);
                b.add_profile(p8);
            }
            b.add_game_udp_std(gf_udp, 12, "n2");
        }

        "alt" => {
            b.add_quic_p1(6, false);
            b.add_discord_udp_std(6);

            for (mut p, ip_id) in [(b.tcp_p3_header(), false), (b.tcp_p4_header(), true)] {
                p.push("--payload=tls_client_hello".to_string());
                emit_fake(b, &mut p, "b_tls_google", Some(6), "tcp_ts=-1000", ip_id, None);
                p.push(format!(
                    "--lua-desync=fakedsplit:pattern=0x00:repeats=6:tcp_ts=-1000{}",
                    ip_id_suffix(ip_id)
                ));
                b.add_profile(p);
            }

            let add_p5_p7 = |b: &mut PlanBuilder<'_>, p: &mut Vec<String>| {
                p.push("--payload=tls_client_hello".to_string());
                emit_fake(b, p, "b_stun", Some(6), "tcp_ts=-1000", false, None);
                emit_fake(b, p, "b_tls_google", Some(6), "tcp_ts=-1000", false, None);
                p.push("--payload=http_req".to_string());
                emit_fake(b, p, "b_tls_sferum", Some(6), "tcp_ts=-1000", false, None);
                p.push("--payload=tls_client_hello,http_req".to_string());
                p.push("--lua-desync=fakedsplit:pattern=0x00:repeats=6:tcp_ts=-1000".to_string());
            };
            let mut p5 = b.tcp_p5_header();
            add_p5_p7(b, &mut p5);
            b.add_profile(p5);

            b.add_quic_p6(6);

            let mut p7 = b.tcp_p7_header(None);
            add_p5_p7(b, &mut p7);
            b.add_profile(p7);

            if let Some(ports) = gf_tcp {
                let mut p8 = b.tcp_p8_header(ports, "n4");
                p8.push("--payload=tls_client_hello".to_string());
                emit_fake(b, &mut p8, "b_stun", Some(6), "tcp_ts=-1000", false, None);
                emit_fake(b, &mut p8, "b_tls_google", Some(6), "tcp_ts=-1000", false, None);
                p8.push("--payload=http_req".to_string());
                emit_fake(b, &mut p8, "b_tls_sferum", Some(6), "tcp_ts=-1000", false, None);
                p8.push("--payload=unknown".to_string());
                emit_fake(b, &mut p8, "b_stun", Some(6), "tcp_ts=-1000", false, Some("unknown"));
                emit_fake(b, &mut p8, "b_tls_google", Some(6), "tcp_ts=-1000", false, Some("unknown"));
                p8.push("--payload=known,unknown".to_string());
                p8.push("--lua-desync=fakedsplit:pattern=0x00:repeats=6:tcp_ts=-1000:payload=~empty".to_string());
                b.add_profile(p8);
            }
            b.add_game_udp_std(gf_udp, 12, "n3");
        }

        "alt2" => {
            b.add_quic_p1(6, false);
            b.add_discord_udp_std(6);

            let mut p3 = b.tcp_p3_header();
            emit_multisplit_seqovl(b, &mut p3, "tls_client_hello", "2", 652, "b_tls_google", false);
            b.add_profile(p3);

            let mut p4 = b.tcp_p4_header();
            emit_multisplit_seqovl(b, &mut p4, "tls_client_hello", "2", 652, "b_tls_google", true);
            b.add_profile(p4);

            let mut p5 = b.tcp_p5_header();
            emit_multisplit_seqovl(b, &mut p5, "tls_client_hello,http_req", "2", 652, "b_tls_google", false);
            b.add_profile(p5);

            b.add_quic_p6(6);

            let mut p7 = b.tcp_p7_header(None);
            emit_multisplit_seqovl(b, &mut p7, "tls_client_hello,http_req", "2", 652, "b_tls_google", false);
            b.add_profile(p7);

            if let Some(ports) = gf_tcp {
                let mut p8 = b.tcp_p8_header(ports, "n3");
                emit_multisplit_seqovl(b, &mut p8, "~empty", "2", 652, "b_tls_google", false);
                b.add_profile(p8);
            }
            b.add_game_udp_std(gf_udp, 12, "n2");
        }

        "alt3" => {
            b.add_quic_p1(6, false);
            b.add_discord_udp_std(6);

            for (mut p, ip_id) in [(b.tcp_p3_header(), false), (b.tcp_p4_header(), true)] {
                p.push("--payload=tls_client_hello".to_string());
                emit_fake_tls(
                    b,
                    &mut p,
                    "fake_default_tls",
                    None,
                    "tcp_ts=-1000",
                    "rnd,dupsid,sni=www.google.com",
                    ip_id,
                );
                p.push(format!(
                    "--lua-desync=hostfakesplit_altorder:host=www.google.com:tcp_ts=-1000{}",
                    ip_id_suffix(ip_id)
                ));
                b.add_profile(p);
            }

            let add_p5_p7 = |b: &mut PlanBuilder<'_>, p: &mut Vec<String>| {
                p.push("--payload=tls_client_hello".to_string());
                emit_fake_tls(
                    b,
                    p,
                    "fake_default_tls",
                    None,
                    "tcp_ts=-1000",
                    "rnd,dupsid,sni=ya.ru",
                    false,
                );
                p.push("--payload=http_req".to_string());
                emit_fake(b, p, "b_tls_sferum", None, "tcp_ts=-1000", false, None);
                p.push("--payload=tls_client_hello,http_req".to_string());
                p.push("--lua-desync=hostfakesplit_altorder:host=ya.ru:tcp_ts=-1000".to_string());
            };
            let mut p5 = b.tcp_p5_header();
            add_p5_p7(b, &mut p5);
            b.add_profile(p5);

            b.add_quic_p6(6);

            let mut p7 = b.tcp_p7_header(None);
            add_p5_p7(b, &mut p7);
            b.add_profile(p7);

            if let Some(ports) = gf_tcp {
                let mut p8 = b.tcp_p8_header(ports, "n4");
                p8.push("--payload=tls_client_hello".to_string());
                emit_fake_tls(
                    b,
                    &mut p8,
                    "fake_default_tls",
                    None,
                    "tcp_ts=-1000",
                    "rnd,dupsid,sni=ya.ru",
                    false,
                );
                p8.push("--payload=http_req".to_string());
                emit_fake(b, &mut p8, "b_tls_sferum", None, "tcp_ts=-1000", false, None);
                p8.push("--payload=unknown".to_string());
                emit_fake(b, &mut p8, "b_tls_sferum", None, "tcp_ts=-1000", false, Some("unknown"));
                p8.push("--payload=known,unknown".to_string());
                p8.push("--lua-desync=hostfakesplit_altorder:host=ya.ru:tcp_ts=-1000:payload=~empty".to_string());
                b.add_profile(p8);
            }
            b.add_game_udp_std(gf_udp, 10, "n4");
        }

        "alt4" => {
            b.add_quic_p1(6, false);
            b.add_discord_udp_std(6);

            for (mut p, ip_id) in [(b.tcp_p3_header(), false), (b.tcp_p4_header(), true)] {
                p.push("--payload=tls_client_hello".to_string());
                emit_fake(b, &mut p, "b_tls_google", Some(6), "tcp_seq=1000", ip_id, None);
                p.push(format!("--lua-desync=multisplit:pos=2{}", ip_id_suffix(ip_id)));
                b.add_profile(p);
            }

            let add_p5_p7 = |b: &mut PlanBuilder<'_>, p: &mut Vec<String>| {
                p.push("--payload=tls_client_hello".to_string());
                emit_fake(b, p, "b_stun", Some(6), "tcp_seq=1000", false, None);
                emit_fake(b, p, "b_tls_google", Some(6), "tcp_seq=1000", false, None);
                p.push("--payload=http_req".to_string());
                emit_fake(b, p, "b_tls_sferum", Some(6), "tcp_seq=1000", false, None);
                p.push("--payload=tls_client_hello,http_req".to_string());
                p.push("--lua-desync=multisplit:pos=2".to_string());
            };
            let mut p5 = b.tcp_p5_header();
            add_p5_p7(b, &mut p5);
            b.add_profile(p5);

            b.add_quic_p6(6);

            let mut p7 = b.tcp_p7_header(None);
            add_p5_p7(b, &mut p7);
            b.add_profile(p7);

            if let Some(ports) = gf_tcp {
                let mut p8 = b.tcp_p8_header(ports, "n3");
                p8.push("--payload=tls_client_hello".to_string());
                emit_fake(b, &mut p8, "b_stun", Some(6), "tcp_seq=1000", false, None);
                emit_fake(b, &mut p8, "b_tls_google", Some(6), "tcp_seq=1000", false, None);
                p8.push("--payload=http_req".to_string());
                emit_fake(b, &mut p8, "b_tls_sferum", Some(6), "tcp_seq=1000", false, None);
                p8.push("--payload=unknown".to_string());
                emit_fake(b, &mut p8, "b_stun", Some(6), "tcp_seq=1000", false, Some("unknown"));
                emit_fake(b, &mut p8, "b_tls_google", Some(6), "tcp_seq=1000", false, Some("unknown"));
                p8.push("--payload=known,unknown".to_string());
                p8.push("--lua-desync=multisplit:pos=2:payload=~empty".to_string());
                b.add_profile(p8);
            }
            b.add_game_udp_std(gf_udp, 10, "n2");
        }

        "alt5" => {
            b.add_quic_p1(6, false);
            b.add_discord_udp_std(6);

            let mut p3 = vec![
                "--filter-l3=ipv4".to_string(),
                "--filter-tcp=80,443,2053,2083,2087,2096,8443".to_string(),
                "--hostlist-exclude-domains=googlevideo.com".to_string(),
            ];
            b.exclude_ip(&mut p3);
            p3.push("--payload=empty".to_string());
            p3.push("--lua-desync=syndata".to_string());
            p3.push("--payload=tls_client_hello,http_req".to_string());
            p3.push("--lua-desync=multidisorder:pos=2".to_string());
            b.add_profile(p3);

            if let Some(ports) = gf_tcp {
                let mut p4 = b.tcp_p8_header(ports, "n4");
                p4.push("--payload=empty".to_string());
                p4.push("--lua-desync=syndata".to_string());
                p4.push("--payload=known,unknown".to_string());
                p4.push("--lua-desync=multidisorder:pos=2:payload=~empty".to_string());
                b.add_profile(p4);
            }

            b.add_quic_p6(6);
            b.add_game_udp_std(gf_udp, 14, "n3");
        }

        "alt6" => {
            b.add_quic_p1(6, false);
            b.add_discord_udp_std(6);

            let mut p3 = b.tcp_p3_header();
            emit_multisplit_seqovl(b, &mut p3, "tls_client_hello", "1", 681, "b_tls_google", false);
            b.add_profile(p3);

            let mut p4 = b.tcp_p4_header();
            emit_multisplit_seqovl(b, &mut p4, "tls_client_hello", "1", 681, "b_tls_google", true);
            b.add_profile(p4);

            let mut p5 = b.tcp_p5_header();
            emit_multisplit_seqovl(b, &mut p5, "tls_client_hello,http_req", "1", 681, "b_tls_google", false);
            b.add_profile(p5);

            b.add_quic_p6(6);

            let mut p7 = b.tcp_p7_header(None);
            emit_multisplit_seqovl(b, &mut p7, "tls_client_hello,http_req", "1", 681, "b_tls_google", false);
            b.add_profile(p7);

            if let Some(ports) = gf_tcp {
                let mut p8 = b.tcp_p8_header(ports, "n3");
                emit_multisplit_seqovl(b, &mut p8, "~empty", "1", 681, "b_tls_google", false);
                b.add_profile(p8);
            }
            b.add_game_udp_std(gf_udp, 12, "n2");
        }

        "alt7" => {
            b.add_quic_p1(6, false);
            b.add_discord_udp_std(6);

            let mut p3 = b.tcp_p3_header();
            emit_multisplit_seqovl(b, &mut p3, "tls_client_hello", "2,sniext+1", 679, "b_tls_google", false);
            b.add_profile(p3);

            let mut p4 = b.tcp_p4_header();
            emit_multisplit_seqovl(b, &mut p4, "tls_client_hello", "2,sniext+1", 679, "b_tls_google", true);
            b.add_profile(p4);

            let mut p5 = b.tcp_p5_header();
            emit_multisplit_seqovl(b, &mut p5, "tls_client_hello,http_req", "2,sniext+1", 679, "b_tls_google", false);
            b.add_profile(p5);

            b.add_quic_p6(6);

            let mut p7 = b.tcp_p7_header(None);
            p7.push("--payload=empty".to_string());
            p7.push("--lua-desync=syndata".to_string());
            b.add_profile(p7);

            if let Some(ports) = gf_tcp {
                let mut p8 = b.tcp_p8_header(ports, "n4");
                p8.push("--payload=empty".to_string());
                p8.push("--lua-desync=syndata".to_string());
                b.add_profile(p8);
            }
            b.add_game_udp_std(gf_udp, 12, "n2");
        }

        "alt8" => {
            b.add_quic_p1(6, false);
            b.add_discord_udp_std(6);

            for (mut p, ip_id) in [(b.tcp_p3_header(), false), (b.tcp_p4_header(), true)] {
                p.push("--payload=tls_client_hello".to_string());
                emit_fake(b, &mut p, "fake_default_tls", Some(6), "tcp_seq=2", ip_id, None);
                b.add_profile(p);
            }

            let add_p5_p7 = |b: &mut PlanBuilder<'_>, p: &mut Vec<String>| {
                p.push("--payload=tls_client_hello".to_string());
                emit_fake(b, p, "fake_default_tls", Some(6), "tcp_seq=2", false, None);
                p.push("--payload=http_req".to_string());
                emit_fake(b, p, "b_tls_sferum", Some(6), "tcp_seq=2", false, None);
            };
            let mut p5 = b.tcp_p5_header();
            add_p5_p7(b, &mut p5);
            b.add_profile(p5);

            b.add_quic_p6(6);

            let mut p7 = b.tcp_p7_header(None);
            add_p5_p7(b, &mut p7);
            b.add_profile(p7);

            if let Some(ports) = gf_tcp {
                let mut p8 = b.tcp_p8_header(ports, "n3");
                add_p5_p7(b, &mut p8);
                p8.push("--payload=unknown".to_string());
                emit_fake(b, &mut p8, "b_tls_sferum", Some(6), "tcp_seq=2", false, Some("unknown"));
                b.add_profile(p8);
            }
            b.add_game_udp_std(gf_udp, 12, "n2");
        }

        "alt9" => {
            b.add_quic_p1(6, false);
            b.add_discord_udp_std(6);

            for (mut p, ip_id) in [(b.tcp_p3_header(), false), (b.tcp_p4_header(), true)] {
                p.push("--payload=tls_client_hello".to_string());
                p.push(format!(
                    "--lua-desync=hostfakesplit:host=www.google.com:repeats=4:tcp_ts=-1000{}",
                    ip_id_suffix(ip_id)
                ));
                b.add_profile(p);
            }

            let mut p5 = b.tcp_p5_header();
            p5.push("--payload=tls_client_hello,http_req".to_string());
            p5.push("--lua-desync=hostfakesplit:host=ozon.ru:repeats=4:tcp_ts=-1000:tcp_md5".to_string());
            b.add_profile(p5);

            b.add_quic_p6(6);

            let mut p7 = b.tcp_p7_header(None);
            p7.push("--payload=tls_client_hello,http_req".to_string());
            p7.push("--lua-desync=hostfakesplit:host=ozon.ru:repeats=4:tcp_ts=-1000".to_string());
            b.add_profile(p7);

            if let Some(ports) = gf_tcp {
                let mut p8 = b.tcp_p8_header(ports, "n3");
                p8.push("--payload=known,unknown".to_string());
                p8.push("--lua-desync=hostfakesplit:host=ozon.ru:repeats=4:tcp_ts=-1000:payload=~empty".to_string());
                b.add_profile(p8);
            }
            b.add_game_udp_std(gf_udp, 12, "n2");
        }

        "alt10" => {
            b.add_quic_p1(6, false);
            b.add_discord_udp_std(6);

            for (mut p, ip_id) in [(b.tcp_p3_header(), false), (b.tcp_p4_header(), true)] {
                p.push("--payload=tls_client_hello".to_string());
                emit_fake(b, &mut p, "b_tls_google", Some(6), "tcp_ts=-1000", ip_id, None);
                b.add_profile(p);
            }

            let add_p5_p7 = |b: &mut PlanBuilder<'_>, p: &mut Vec<String>| {
                p.push("--payload=tls_client_hello".to_string());
                emit_fake(b, p, "b_stun", Some(6), "tcp_ts=-1000", false, None);
                emit_fake(b, p, "b_tls_4pda", Some(6), "tcp_ts=-1000", false, None);
                p.push("--payload=http_req".to_string());
                emit_fake(b, p, "b_tls_sferum", Some(6), "tcp_ts=-1000", false, None);
            };
            let mut p5 = b.tcp_p5_header();
            add_p5_p7(b, &mut p5);
            b.add_profile(p5);

            b.add_quic_p6(6);

            let mut p7 = b.tcp_p7_header(None);
            add_p5_p7(b, &mut p7);
            b.add_profile(p7);

            if let Some(ports) = gf_tcp {
                let mut p8 = b.tcp_p8_header(ports, "n3");
                add_p5_p7(b, &mut p8);
                p8.push("--payload=unknown".to_string());
                emit_fake(b, &mut p8, "b_stun", Some(6), "tcp_ts=-1000", false, Some("unknown"));
                emit_fake(b, &mut p8, "b_tls_4pda", Some(6), "tcp_ts=-1000", false, Some("unknown"));
                b.add_profile(p8);
            }
            b.add_game_udp_std(gf_udp, 12, "n2");
        }

        "alt11" | "alt12" => {
            let tls_alt_blob = if preset_id == "alt11" { "b_stun2" } else { "b_stun" };

            b.add_quic_p1(11, false);
            if preset_id == "alt11" {
                b.add_discord_udp_std(6);
            } else {
                let mut p2 = Vec::new();
                p2.push("--filter-udp=19294-19344,50000-50100".to_string());
                p2.push("--filter-l7=discord,stun".to_string());
                let stun_b = b.use_blob("b_stun");
                let disc_b = b.use_blob("b_discord_udp");
                p2.push("--payload=discord_ip_discovery".to_string());
                p2.push(format!("--lua-desync=fake:blob={stun_b}:repeats=3"));
                p2.push(format!("--lua-desync=fake:blob={disc_b}:repeats=3"));
                p2.push("--payload=stun".to_string());
                p2.push(format!("--lua-desync=fake:blob={disc_b}:repeats=3"));
                b.add_profile(p2);
            }

            let mut p3 = b.tcp_p3_header();
            p3.push("--payload=tls_client_hello".to_string());
            emit_fake(b, &mut p3, "b_tls_google", Some(8), "tcp_ts=-1000", false, None);
            emit_multisplit_seqovl(b, &mut p3, "tls_client_hello", "1", 681, "b_tls_google", false);
            // avoid duplicate --payload=tls_client_hello emitted by helper
            b.add_profile(dedup_consecutive_payload(p3));

            let mut p4 = b.tcp_p4_header();
            if preset_id == "alt11" {
                p4.push("--payload=tls_client_hello".to_string());
                emit_fake(b, &mut p4, "b_tls_google", Some(8), "tcp_ts=-1000", true, None);
                emit_multisplit_seqovl(b, &mut p4, "tls_client_hello", "1", 681, "b_tls_google", true);
                b.add_profile(dedup_consecutive_payload(p4));
            } else {
                p4.push("--payload=tls_client_hello".to_string());
                p4.push("--lua-desync=hostfakesplit:host=www.google.com:tcp_ts=-1000:ip_id=zero".to_string());
                b.add_profile(p4);
            }

            let add_p5_p7 = |b: &mut PlanBuilder<'_>, p: &mut Vec<String>| {
                p.push("--payload=tls_client_hello".to_string());
                emit_fake(b, p, tls_alt_blob, Some(8), "tcp_ts=-1000", false, None);
                emit_fake(b, p, "b_tls_sferum", Some(8), "tcp_ts=-1000", false, None);
                p.push("--payload=http_req".to_string());
                emit_fake(b, p, "b_tls_sferum", Some(8), "tcp_ts=-1000", false, None);
                emit_multisplit_seqovl(b, p, "tls_client_hello,http_req", "1", 664, "b_tls_sferum", false);
            };
            let mut p5 = b.tcp_p5_header();
            add_p5_p7(b, &mut p5);
            b.add_profile(p5);

            b.add_quic_p6(11);

            let mut p7 = b.tcp_p7_header(None);
            add_p5_p7(b, &mut p7);
            b.add_profile(p7);

            if let Some(ports) = gf_tcp {
                let mut p8 = b.tcp_p8_header(ports, "n4");
                p8.push("--payload=tls_client_hello".to_string());
                emit_fake(b, &mut p8, tls_alt_blob, Some(8), "tcp_ts=-1000", false, None);
                emit_fake(b, &mut p8, "b_tls_sferum", Some(8), "tcp_ts=-1000", false, None);
                p8.push("--payload=http_req".to_string());
                emit_fake(b, &mut p8, "b_tls_sferum", Some(8), "tcp_ts=-1000", false, None);
                p8.push("--payload=unknown".to_string());
                emit_fake(b, &mut p8, tls_alt_blob, Some(8), "tcp_ts=-1000", false, Some("unknown"));
                emit_fake(b, &mut p8, "b_tls_sferum", Some(8), "tcp_ts=-1000", false, Some("unknown"));
                emit_multisplit_seqovl(b, &mut p8, "~empty", "1", 664, "b_tls_sferum", false);
                b.add_profile(p8);
            }
            b.add_game_udp_std(gf_udp, 10, "n4");
        }

        "alt13" => {
            b.add_quic_p1(11, false);
            b.add_discord_udp_std(5);

            let mut p3 = b.tcp_p3_header();
            p3.push("--payload=tls_client_hello".to_string());
            emit_fake(b, &mut p3, "b_tls_google", Some(7), "tcp_ts=-1000", false, None);
            emit_multisplit_seqovl(b, &mut p3, "tls_client_hello", "1", 681, "b_tls_google", false);
            b.add_profile(dedup_consecutive_payload(p3));

            let mut p4 = b.tcp_p4_header();
            p4.push("--payload=tls_client_hello".to_string());
            // Note: ALT13 P4 intentionally omits :ip_id=zero per upstream general (ALT13).bat
            p4.push("--lua-desync=hostfakesplit:host=www.google.com:tcp_ts=-1000".to_string());
            b.add_profile(p4);

            let add_p5_p7 = |b: &mut PlanBuilder<'_>, p: &mut Vec<String>| {
                p.push("--payload=tls_client_hello".to_string());
                emit_fake(b, p, "b_tls_sochi", Some(5), "tcp_ts=-1000", false, None);
                emit_fake(b, p, "b_stun2", Some(5), "tcp_ts=-1000", false, None);
                p.push("--payload=http_req".to_string());
                emit_fake(b, p, "b_tls_sochi", Some(5), "tcp_ts=-1000", false, None);
                p.push("--payload=tls_client_hello,http_req".to_string());
                p.push("--lua-desync=hostfakesplit_altorder:host=mail.ru:repeats=5:tcp_ts=-1000".to_string());
            };
            let mut p5 = b.tcp_p5_header();
            add_p5_p7(b, &mut p5);
            b.add_profile(p5);

            b.add_quic_p6(11);

            let mut p7 = b.tcp_p7_header(None);
            add_p5_p7(b, &mut p7);
            b.add_profile(p7);

            if let Some(ports) = gf_tcp {
                let mut p8 = b.tcp_p8_header(ports, "n4");
                p8.push("--payload=tls_client_hello".to_string());
                emit_fake(b, &mut p8, "b_tls_sochi", Some(5), "tcp_ts=-1000", false, None);
                emit_fake(b, &mut p8, "b_stun2", Some(5), "tcp_ts=-1000", false, None);
                p8.push("--payload=http_req".to_string());
                emit_fake(b, &mut p8, "b_tls_sochi", Some(5), "tcp_ts=-1000", false, None);
                p8.push("--payload=unknown".to_string());
                emit_fake(b, &mut p8, "b_tls_sochi", Some(5), "tcp_ts=-1000", false, Some("unknown"));
                emit_fake(b, &mut p8, "b_stun2", Some(5), "tcp_ts=-1000", false, Some("unknown"));
                p8.push("--payload=known,unknown".to_string());
                p8.push("--lua-desync=hostfakesplit_altorder:host=mail.ru:repeats=5:tcp_ts=-1000:payload=~empty".to_string());
                b.add_profile(p8);
            }
            b.add_game_udp_std(gf_udp, 10, "n4");
        }

        "exp" => {
            b.add_quic_p1(11, true);

            let mut p2 = Vec::new();
            p2.push("--filter-udp=19294-19344,50000-50100".to_string());
            p2.push("--filter-l7=discord,stun,unknown".to_string());
            p2.push("--out-range=-n4".to_string());
            let qg = b.use_blob("b_quic_google");
            let disc = b.use_blob("b_discord_udp");
            p2.push("--payload=discord_ip_discovery".to_string());
            p2.push(format!("--lua-desync=fake:blob={qg}:repeats=4"));
            p2.push(format!("--lua-desync=fake:blob={disc}:repeats=4"));
            p2.push("--payload=stun".to_string());
            p2.push(format!("--lua-desync=fake:blob={disc}:repeats=4"));
            p2.push("--payload=unknown".to_string());
            p2.push(format!("--lua-desync=fake:blob={qg}:repeats=4:payload=unknown"));
            p2.push(format!("--lua-desync=fake:blob={disc}:repeats=4:payload=unknown"));
            b.add_profile(p2);

            let mut p3 = b.tcp_p3_header();
            p3.push("--payload=tls_client_hello".to_string());
            emit_fake(b, &mut p3, "b_tls_google", Some(8), "tcp_ts=-1000", false, None);
            emit_multisplit_seqovl(b, &mut p3, "tls_client_hello", "1", 681, "b_tls_google", false);
            b.add_profile(dedup_consecutive_payload(p3));

            let mut p4 = b.tcp_p4_header();
            p4.push("--payload=tls_client_hello".to_string());
            p4.push("--lua-desync=hostfakesplit:host=www.google.com:tcp_ts=-1000:ip_id=zero".to_string());
            b.add_profile(p4);

            let add_p5_p7 = |b: &mut PlanBuilder<'_>, p: &mut Vec<String>| {
                p.push("--payload=tls_client_hello".to_string());
                emit_fake(b, p, "b_tls_sferum", Some(4), "tcp_ts=-1000", false, None);
                p.push("--payload=http_req".to_string());
                emit_fake(b, p, "b_tls_sferum", Some(4), "tcp_ts=-1000", false, None);
                emit_multisplit_seqovl(b, p, "tls_client_hello,http_req", "1", 480, "b_stun2", false);
            };
            let mut p5 = b.tcp_p5_header();
            add_p5_p7(b, &mut p5);
            b.add_profile(p5);

            b.add_quic_p6(11);

            let mut p7 = b.tcp_p7_header(Some("fonts.googleapis.com"));
            add_p5_p7(b, &mut p7);
            b.add_profile(p7);

            if let Some(ports) = gf_tcp {
                let mut p8 = b.tcp_p8_header(ports, "n4");
                p8.push("--payload=tls_client_hello".to_string());
                emit_fake(b, &mut p8, "b_stun2", Some(8), "tcp_ts=-1000", false, None);
                emit_fake(b, &mut p8, "b_tls_sferum", Some(8), "tcp_ts=-1000", false, None);
                p8.push("--payload=http_req".to_string());
                emit_fake(b, &mut p8, "b_tls_sferum", Some(8), "tcp_ts=-1000", false, None);
                emit_multisplit_seqovl(b, &mut p8, "~empty", "1", 664, "b_tls_sferum", false);
                b.add_profile(p8);
            }

            if let Some(ports) = gf_udp {
                let mut p9 = Vec::new();
                p9.push(format!("--filter-udp={ports}"));
                p9.push(b.list_arg("--ipset", "ipset-all.txt"));
                b.exclude_ip(&mut p9);
                p9.push("--out-range=-n4".to_string());
                p9.push("--payload=unknown".to_string());
                let q4 = b.use_blob("b_quic_4pda");
                let gu = b.use_blob("b_game_udp");
                p9.push(format!("--lua-desync=fake:blob={q4}:repeats=5:payload=unknown"));
                p9.push(format!("--lua-desync=fake:blob={gu}:repeats=5:payload=unknown"));
                b.add_profile(p9);
            }
        }

        "fake_tls_auto" => {
            b.add_quic_p1(11, false);
            b.add_discord_udp_std(6);

            let add_tls_clone = |b: &mut PlanBuilder<'_>, p: &mut Vec<String>, ip_id: bool| {
                p.push("--payload=tls_client_hello".to_string());
                p.push("--lua-desync=tls_client_hello_clone:blob=cloned_tls:fallback=fake_default_tls".to_string());
                emit_fake(b, p, "0x00000000", Some(11), "tcp_seq=-10000", ip_id, None);
                emit_fake_tls(
                    b,
                    p,
                    "cloned_tls",
                    Some(11),
                    "tcp_seq=-10000",
                    "rnd,dupsid,sni=www.google.com",
                    ip_id,
                );
            };

            let mut p3 = b.tcp_p3_header();
            add_tls_clone(b, &mut p3, false);
            p3.push("--lua-desync=multidisorder:pos=1,midsld".to_string());
            b.add_profile(p3);

            let mut p4 = b.tcp_p4_header();
            add_tls_clone(b, &mut p4, true);
            p4.push("--lua-desync=multidisorder:pos=1,midsld:ip_id=zero".to_string());
            b.add_profile(p4);

            let add_p5_p7 = |b: &mut PlanBuilder<'_>, p: &mut Vec<String>| {
                add_tls_clone(b, p, false);
                p.push("--payload=http_req".to_string());
                emit_fake(b, p, "b_tls_sferum", Some(11), "tcp_seq=-10000", false, None);
                p.push("--payload=tls_client_hello,http_req".to_string());
                p.push("--lua-desync=multidisorder:pos=1,midsld".to_string());
            };
            let mut p5 = b.tcp_p5_header();
            add_p5_p7(b, &mut p5);
            b.add_profile(p5);

            b.add_quic_p6(11);

            let mut p7 = b.tcp_p7_header(None);
            add_p5_p7(b, &mut p7);
            b.add_profile(p7);

            if let Some(ports) = gf_tcp {
                let mut p8 = b.tcp_p8_header(ports, "n4");
                add_tls_clone(b, &mut p8, false);
                p8.push("--payload=http_req".to_string());
                emit_fake(b, &mut p8, "b_tls_sferum", Some(11), "tcp_seq=-10000", false, None);
                p8.push("--payload=unknown".to_string());
                emit_fake(b, &mut p8, "0x00000000", Some(11), "tcp_seq=-10000", false, Some("unknown"));
                emit_fake(b, &mut p8, "b_tls_sferum", Some(11), "tcp_seq=-10000", false, Some("unknown"));
                p8.push("--payload=known,unknown".to_string());
                p8.push("--lua-desync=multidisorder:pos=1,midsld:payload=~empty".to_string());
                b.add_profile(p8);
            }
            b.add_game_udp_std(gf_udp, 10, "n2");
        }

        "fake_tls_auto_alt" => {
            b.add_quic_p1(11, false);
            b.add_discord_udp_std(6);

            for (mut p, ip_id) in [(b.tcp_p3_header(), false), (b.tcp_p4_header(), true)] {
                p.push("--payload=tls_client_hello".to_string());
                emit_fake_tls(
                    b,
                    &mut p,
                    "fake_default_tls",
                    Some(8),
                    "tcp_seq=2",
                    "rnd,dupsid,sni=www.google.com",
                    ip_id,
                );
                p.push(format!(
                    "--lua-desync=fakedsplit:pos=1:repeats=8:tcp_seq=2{}",
                    ip_id_suffix(ip_id)
                ));
                b.add_profile(p);
            }

            let add_p5_p7 = |b: &mut PlanBuilder<'_>, p: &mut Vec<String>| {
                p.push("--payload=tls_client_hello".to_string());
                emit_fake_tls(
                    b,
                    p,
                    "fake_default_tls",
                    Some(8),
                    "tcp_seq=2",
                    "rnd,dupsid,sni=www.google.com",
                    false,
                );
                p.push("--payload=http_req".to_string());
                emit_fake(b, p, "b_tls_sferum", Some(8), "tcp_seq=2", false, None);
                p.push("--payload=tls_client_hello,http_req".to_string());
                p.push("--lua-desync=fakedsplit:pos=1:repeats=8:tcp_seq=2".to_string());
            };
            let mut p5 = b.tcp_p5_header();
            add_p5_p7(b, &mut p5);
            b.add_profile(p5);

            b.add_quic_p6(11);

            let mut p7 = b.tcp_p7_header(None);
            add_p5_p7(b, &mut p7);
            b.add_profile(p7);

            if let Some(ports) = gf_tcp {
                let mut p8 = b.tcp_p8_header(ports, "n3");
                p8.push("--payload=tls_client_hello".to_string());
                emit_fake_tls(
                    b,
                    &mut p8,
                    "fake_default_tls",
                    Some(8),
                    "tcp_seq=2",
                    "rnd,dupsid,sni=www.google.com",
                    false,
                );
                p8.push("--payload=http_req".to_string());
                emit_fake(b, &mut p8, "b_tls_sferum", Some(8), "tcp_seq=2", false, None);
                p8.push("--payload=unknown".to_string());
                emit_fake(b, &mut p8, "b_tls_sferum", Some(8), "tcp_seq=2", false, Some("unknown"));
                p8.push("--payload=known,unknown".to_string());
                p8.push("--lua-desync=fakedsplit:pos=1:repeats=8:tcp_seq=2:payload=~empty".to_string());
                b.add_profile(p8);
            }
            b.add_game_udp_std(gf_udp, 10, "n2");
        }

        "fake_tls_auto_alt2" | "fake_tls_auto_alt3" => {
            let (fooling, gf_tcp_cutoff, gf_udp_cutoff) = if preset_id == "fake_tls_auto_alt2" {
                ("tcp_seq=10000000", "n3", "n2")
            } else {
                ("tcp_ts=-1000", "n4", "n3")
            };

            b.add_quic_p1(11, false);
            b.add_discord_udp_std(6);

            for (mut p, ip_id) in [(b.tcp_p3_header(), false), (b.tcp_p4_header(), true)] {
                p.push("--payload=tls_client_hello".to_string());
                emit_fake_tls(
                    b,
                    &mut p,
                    "fake_default_tls",
                    Some(8),
                    fooling,
                    "rnd,dupsid,sni=www.google.com",
                    ip_id,
                );
                emit_multisplit_seqovl(b, &mut p, "tls_client_hello", "1", 681, "b_tls_google", ip_id);
                b.add_profile(dedup_consecutive_payload(p));
            }

            let add_p5_p7 = |b: &mut PlanBuilder<'_>, p: &mut Vec<String>| {
                p.push("--payload=tls_client_hello".to_string());
                emit_fake_tls(
                    b,
                    p,
                    "fake_default_tls",
                    Some(8),
                    fooling,
                    "rnd,dupsid,sni=www.google.com",
                    false,
                );
                p.push("--payload=http_req".to_string());
                emit_fake(b, p, "b_tls_sferum", Some(8), fooling, false, None);
                emit_multisplit_seqovl(b, p, "tls_client_hello,http_req", "1", 681, "b_tls_google", false);
            };
            let mut p5 = b.tcp_p5_header();
            add_p5_p7(b, &mut p5);
            b.add_profile(p5);

            b.add_quic_p6(11);

            let mut p7 = b.tcp_p7_header(None);
            add_p5_p7(b, &mut p7);
            b.add_profile(p7);

            if let Some(ports) = gf_tcp {
                let mut p8 = b.tcp_p8_header(ports, gf_tcp_cutoff);
                p8.push("--payload=tls_client_hello".to_string());
                emit_fake_tls(
                    b,
                    &mut p8,
                    "fake_default_tls",
                    Some(8),
                    fooling,
                    "rnd,dupsid,sni=www.google.com",
                    false,
                );
                p8.push("--payload=http_req".to_string());
                emit_fake(b, &mut p8, "b_tls_sferum", Some(8), fooling, false, None);
                p8.push("--payload=unknown".to_string());
                emit_fake(b, &mut p8, "b_tls_sferum", Some(8), fooling, false, Some("unknown"));
                emit_multisplit_seqovl(b, &mut p8, "~empty", "1", 681, "b_tls_google", false);
                b.add_profile(p8);
            }
            b.add_game_udp_std(gf_udp, 10, gf_udp_cutoff);
        }

        "simple_fake" => {
            b.add_quic_p1(6, false);
            b.add_discord_udp_std(6);

            let mut p3 = b.tcp_p3_header();
            p3.push("--payload=tls_client_hello".to_string());
            emit_fake(b, &mut p3, "b_tls_google", Some(6), "tcp_ts=-1000", false, None);
            b.add_profile(p3);

            let mut p4 = b.tcp_p4_header();
            p4.push("--payload=tls_client_hello".to_string());
            p4.push("--lua-desync=hostfakesplit:host=www.google.com:tcp_ts=-1000:ip_id=zero".to_string());
            b.add_profile(p4);

            let add_p5_p7 = |b: &mut PlanBuilder<'_>, p: &mut Vec<String>| {
                p.push("--payload=tls_client_hello".to_string());
                emit_fake(b, p, "b_tls_google", Some(6), "tcp_ts=-1000", false, None);
                p.push("--payload=http_req".to_string());
                emit_fake(b, p, "b_tls_sferum", Some(6), "tcp_ts=-1000", false, None);
            };
            let mut p5 = b.tcp_p5_header();
            add_p5_p7(b, &mut p5);
            b.add_profile(p5);

            b.add_quic_p6(6);

            let mut p7 = b.tcp_p7_header(None);
            add_p5_p7(b, &mut p7);
            b.add_profile(p7);

            if let Some(ports) = gf_tcp {
                let mut p8 = b.tcp_p8_header(ports, "n4");
                add_p5_p7(b, &mut p8);
                p8.push("--payload=unknown".to_string());
                emit_fake(b, &mut p8, "b_stun2", Some(6), "tcp_ts=-1000", false, Some("unknown"));
                emit_fake(b, &mut p8, "b_tls_google", Some(6), "tcp_ts=-1000", false, Some("unknown"));
                b.add_profile(p8);
            }
            b.add_game_udp_std(gf_udp, 12, "n3");
        }

        "simple_fake_alt" => {
            b.add_quic_p1(6, false);
            b.add_discord_udp_std(6);

            for (mut p, ip_id) in [(b.tcp_p3_header(), false), (b.tcp_p4_header(), true)] {
                p.push("--payload=tls_client_hello".to_string());
                emit_fake(b, &mut p, "b_tls_google", Some(6), "tcp_seq=2", ip_id, None);
                b.add_profile(p);
            }

            let add_p5_p7 = |b: &mut PlanBuilder<'_>, p: &mut Vec<String>| {
                p.push("--payload=tls_client_hello".to_string());
                emit_fake(b, p, "b_stun2", Some(6), "tcp_seq=2", false, None);
                emit_fake(b, p, "b_tls_google", Some(6), "tcp_seq=2", false, None);
                p.push("--payload=http_req".to_string());
                emit_fake(b, p, "b_tls_sferum", Some(6), "tcp_seq=2", false, None);
            };
            let mut p5 = b.tcp_p5_header();
            add_p5_p7(b, &mut p5);
            b.add_profile(p5);

            b.add_quic_p6(6);

            let mut p7 = b.tcp_p7_header(None);
            add_p5_p7(b, &mut p7);
            b.add_profile(p7);

            if let Some(ports) = gf_tcp {
                let mut p8 = b.tcp_p8_header(ports, "n3");
                add_p5_p7(b, &mut p8);
                p8.push("--payload=unknown".to_string());
                emit_fake(b, &mut p8, "b_stun2", Some(6), "tcp_seq=2", false, Some("unknown"));
                emit_fake(b, &mut p8, "b_tls_google", Some(6), "tcp_seq=2", false, Some("unknown"));
                b.add_profile(p8);
            }
            b.add_game_udp_std(gf_udp, 10, "n2");
        }

        "simple_fake_alt2" => {
            b.add_quic_p1(6, false);
            b.add_discord_udp_std(6);

            for (mut p, ip_id) in [(b.tcp_p3_header(), false), (b.tcp_p4_header(), true)] {
                p.push("--payload=tls_client_hello".to_string());
                emit_fake(b, &mut p, "b_tls_google", Some(6), "tcp_ts=-1000", ip_id, None);
                b.add_profile(p);
            }

            let add_p5_p7 = |b: &mut PlanBuilder<'_>, p: &mut Vec<String>| {
                p.push("--payload=tls_client_hello".to_string());
                emit_fake(b, p, "b_stun2", Some(6), "tcp_ts=-1000", false, None);
                emit_fake(b, p, "b_tls_sferum", Some(6), "tcp_ts=-1000", false, None);
                p.push("--payload=http_req".to_string());
                emit_fake(b, p, "b_tls_sferum", Some(6), "tcp_ts=-1000", false, None);
            };
            let mut p5 = b.tcp_p5_header();
            add_p5_p7(b, &mut p5);
            b.add_profile(p5);

            b.add_quic_p6(6);

            let mut p7 = b.tcp_p7_header(None);
            add_p5_p7(b, &mut p7);
            b.add_profile(p7);

            if let Some(ports) = gf_tcp {
                let mut p8 = b.tcp_p8_header(ports, "n5");
                add_p5_p7(b, &mut p8);
                p8.push("--payload=unknown".to_string());
                emit_fake(b, &mut p8, "b_stun2", Some(6), "tcp_ts=-1000", false, Some("unknown"));
                emit_fake(b, &mut p8, "b_tls_sferum", Some(6), "tcp_ts=-1000", false, Some("unknown"));
                b.add_profile(p8);
            }
            b.add_game_udp_std(gf_udp, 12, "n3");
        }

        other => return Err(ShumError::UnknownPreset(other.to_string())),
    }

    Ok(())
}

fn dedup_consecutive_payload(tokens: Vec<String>) -> Vec<String> {
    let mut out = Vec::with_capacity(tokens.len());
    let mut last_payload: Option<String> = None;
    for tok in tokens {
        if tok.starts_with("--payload=") {
            if last_payload.as_deref() == Some(tok.as_str()) {
                continue;
            }
            last_payload = Some(tok.clone());
        } else if !tok.starts_with("--lua-desync=") {
            last_payload = None;
        }
        out.push(tok);
    }
    out
}

fn fmt_path(p: &std::path::Path) -> std::borrow::Cow<'_, str> {
    crate::assets::normalize_slash_path(p)
}

fn render_conf(args: &[String]) -> String {
    let mut out = String::with_capacity(args.iter().map(|a| a.len() + 3).sum());
    for arg in args {
        if arg.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || matches!(
                    c,
                    '#' | '?'
                        | '['
                        | ']'
                        | '~'
                        | ';'
                        | '&'
                        | '|'
                        | '<'
                        | '>'
                        | '('
                        | ')'
                        | '{'
                        | '}'
                        | '*'
                        | '$'
                        | '`'
                        | '\\'
                        | '\''
                        | '"'
                )
        }) {
            out.push('\'');
            for ch in arg.chars() {
                if ch == '\'' {
                    out.push_str("'\\''");
                } else {
                    out.push(ch);
                }
            }
            out.push('\'');
        } else {
            out.push_str(arg);
        }
        out.push('\n');
    }
    out
}

fn split_shell_tokens(input: &str) -> Result<Vec<String>> {
    if input.chars().any(|c| matches!(c, '\n' | '\r' | '\0')) {
        return Err(ShumError::Validation(
            "control characters (\\n, \\r, \\0) are forbidden in extra_args/custom_profiles"
                .to_string(),
        ));
    }

    let mut tokens = Vec::new();
    let mut chars = input.chars().peekable();

    while let Some(&c) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
            continue;
        }
        if c == '#' {
            return Err(ShumError::Validation(
                "'#' comment characters are forbidden in nfqws2 @config_file args".to_string(),
            ));
        }
        let mut tok = String::new();
        while let Some(&ch) = chars.peek() {
            if ch.is_whitespace() {
                break;
            }
            if ch == '#' && tok.is_empty() {
                return Err(ShumError::Validation(
                    "'#' comment characters are forbidden in nfqws2 @config_file args".to_string(),
                ));
            }
            if ch == '\'' {
                chars.next();
                let mut closed = false;
                for q in chars.by_ref() {
                    if q == '\'' {
                        closed = true;
                        break;
                    }
                    tok.push(q);
                }
                if !closed {
                    return Err(ShumError::Validation(
                        "unterminated single quote in extra_args/custom_profiles".to_string(),
                    ));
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
                        let esc = chars.next().ok_or_else(|| {
                            ShumError::Validation(
                                "unterminated escape in extra_args/custom_profiles".to_string(),
                            )
                        })?;
                        tok.push(esc);
                    } else {
                        tok.push(q);
                    }
                }
                if !closed {
                    return Err(ShumError::Validation(
                        "unterminated double quote in extra_args/custom_profiles".to_string(),
                    ));
                }
            } else if ch == '\\' {
                chars.next();
                let esc = chars.next().ok_or_else(|| {
                    ShumError::Validation(
                        "unterminated escape in extra_args/custom_profiles".to_string(),
                    )
                })?;
                tok.push(esc);
            } else {
                tok.push(ch);
                chars.next();
            }
        }
        if !tok.is_empty() {
            if tok.starts_with('#') {
                return Err(ShumError::Validation(
                    "'#' comment-prefixed tokens are forbidden in nfqws2 @config_file args"
                        .to_string(),
                ));
            }
            tokens.push(tok);
        }
    }

    Ok(tokens)
}
