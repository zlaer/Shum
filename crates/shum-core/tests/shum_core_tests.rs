use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use shum_core::{
    ensure_bin_assets, ensure_lua_assets, find_fake_blob, GameFilterMode, IpSetMode, ListKind,
    ListManager, PathLayout, PortRange, PresetCatalog, PresetCompiler, ShumBackupBundle, ShumConfig,
    ShumError, DEFAULT_TG_CIDRS_V4, DEFAULT_TG_CIDRS_V6, FAKE_BLOBS, MAX_NFQWS2_CONF_BYTES,
    SHUM_EXTRAS_LUA,
};

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(prefix: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "shum_core_test_{prefix}_{}_{}_{}",
            std::process::id(),
            nanos,
            id
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64) * 8;
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (hv, val) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *hv = hv.wrapping_add(val);
        }
    }

    h.iter().map(|w| format!("{w:08x}")).collect()
}

fn split_profiles(args: &[String]) -> Vec<Vec<String>> {
    let mut profiles = Vec::new();
    let mut cur = Vec::new();
    let mut in_profiles = false;
    for a in args {
        if a.starts_with("--filter-") {
            in_profiles = true;
        }
        if in_profiles {
            if a == "--new" {
                profiles.push(cur);
                cur = Vec::new();
            } else {
                cur.push(a.clone());
            }
        }
    }
    if !cur.is_empty() {
        profiles.push(cur);
    }
    profiles
}

#[test]
fn catalog_has_all_22_unique_presets() {
    let all = PresetCatalog::all();
    assert_eq!(all.len(), 22);

    let mut ids = HashSet::new();
    for p in all {
        assert!(ids.insert(p.id), "duplicate preset id: {}", p.id);
        assert!(PresetCatalog::get(p.id).is_some());
        assert!(PresetCatalog::get(p.bat_source).is_some());
        assert!(PresetCatalog::get(p.name).is_some());
    }
    assert!(PresetCatalog::get("nonexistent").is_none());
}

#[test]
fn compile_all_22_presets_across_game_filter_and_ipset_modes() {
    let layout = PathLayout::openwrt_default();
    for preset in PresetCatalog::all() {
        for gf in [
            GameFilterMode::Disabled,
            GameFilterMode::All,
            GameFilterMode::Tcp,
            GameFilterMode::Udp,
        ] {
            for ipset in [IpSetMode::None, IpSetMode::Loaded, IpSetMode::Any] {
                let mut cfg = ShumConfig::default();
                cfg.zapret.preset = preset.id.to_string();
                cfg.zapret.game_filter = gf;
                cfg.zapret.ipset_mode = ipset;

                let plan = PresetCompiler::compile(&cfg, &layout)
                    .unwrap_or_else(|e| panic!("failed {} ({gf}, {ipset}): {e}", preset.id));

                assert_eq!(plan.preset_id, preset.id);
                assert!(
                    plan.conf_content.len() <= MAX_NFQWS2_CONF_BYTES,
                    "preset {} exceeded max conf size: {}",
                    preset.id,
                    plan.conf_content.len()
                );
                assert!(
                    !plan.conf_content.contains('#'),
                    "preset {} conf contains forbidden '#'",
                    preset.id
                );
                assert!(!plan.conf_content.contains("--wf-tcp"));
                assert!(!plan.conf_content.contains("--wf-udp"));
                assert!(plan.args.contains(&"--qnum=200".to_string()));
                assert!(plan.args.contains(&"--fwmark=0x40000000".to_string()));
                assert!(plan
                    .args
                    .contains(&"--lua-init=@/usr/share/shum/lua/shum-extras.lua".to_string()));

                let profiles = split_profiles(&plan.args);
                let expected_profiles = match (preset.id, gf) {
                    ("alt5", GameFilterMode::Disabled) => 6,
                    ("alt5", GameFilterMode::Tcp | GameFilterMode::Udp) => 7,
                    ("alt5", GameFilterMode::All) => 8,
                    (_, GameFilterMode::Disabled) => 9,
                    (_, GameFilterMode::Tcp | GameFilterMode::Udp) => 10,
                    (_, GameFilterMode::All) => 11,
                };
                let gv_prof = &profiles[profiles.len() - 2];
                assert!(gv_prof.iter().any(|s| s == "--hostlist-domains=googlevideo.com"));
                assert!(gv_prof.iter().any(|s| s == "--lua-desync=multidisorder:pos=1,midsld"));
                assert!(!gv_prof.iter().any(|s| s.contains("ip_id=zero") || s.contains("fake")));
                let quic_drop_prof = profiles.last().expect("google quic drop profile");
                assert!(quic_drop_prof.iter().any(|s| s == "--filter-udp=443"));
                assert!(quic_drop_prof.iter().any(|s| s == "--lua-desync=drop"));
                assert_eq!(
                    profiles.len(),
                    expected_profiles,
                    "preset {} gf={gf} profile count mismatch",
                    preset.id
                );

                // Verify GameFilter port specs never include dummy port 12
                assert!(!plan.nft_ports.tcp_ports.contains(&12));
                assert!(!plan.nft_ports.udp_ports.contains(&12));
                match gf {
                    GameFilterMode::Disabled => {
                        assert!(plan.nft_ports.tcp_ranges.is_empty());
                        assert_eq!(plan.nft_ports.udp_ranges.len(), 2);
                        assert!(
                            !plan.conf_content.contains("b_game_udp"),
                            "b_game_udp should not be declared when GameFilter is Disabled"
                        );
                    }
                    GameFilterMode::Tcp => {
                        assert_eq!(
                            plan.nft_ports.tcp_ranges,
                            vec![PortRange {
                                start: 1024,
                                end: 65535
                            }]
                        );
                        assert_eq!(plan.nft_ports.udp_ranges.len(), 2);
                    }
                    GameFilterMode::Udp => {
                        assert!(plan.nft_ports.tcp_ranges.is_empty());
                        assert_eq!(plan.nft_ports.udp_ranges.len(), 3);
                        assert!(plan.conf_content.contains("b_game_udp"));
                    }
                    GameFilterMode::All => {
                        assert_eq!(
                            plan.nft_ports.tcp_ranges,
                            vec![PortRange {
                                start: 1024,
                                end: 65535
                            }]
                        );
                        assert_eq!(plan.nft_ports.udp_ranges.len(), 3);
                        assert!(plan.conf_content.contains("b_game_udp"));
                    }
                }

                // Every referenced --blob file must exist in FAKE_BLOBS
                for blob_path in &plan.required_blobs {
                    let fname = blob_path.file_name().unwrap().to_str().unwrap();
                    assert!(
                        find_fake_blob(fname).is_some(),
                        "unknown blob path emitted: {}",
                        blob_path.display()
                    );
                }
            }
        }
    }
}

#[test]
fn verify_exact_strategies_for_all_22_presets() {
    let layout = PathLayout::openwrt_default();
    let compile = |id: &str| {
        let mut cfg = ShumConfig::default();
        cfg.zapret.preset = id.to_string();
        cfg.zapret.game_filter = GameFilterMode::All;
        PresetCompiler::compile(&cfg, &layout).unwrap()
    };

    // 1. general
    {
        let plan = compile("general");
        let profs = split_profiles(&plan.args);
        assert!(profs[0].iter().any(|s| s == "--lua-desync=fake:blob=b_quic_google:repeats=6"));
        assert!(profs[2].iter().any(|s| s == "--lua-desync=multisplit:pos=1:seqovl=681:seqovl_pattern=b_tls_google"));
        assert!(profs[3].iter().any(|s| s == "--lua-desync=multisplit:pos=1:seqovl=681:seqovl_pattern=b_tls_google:ip_id=zero"));
        assert!(profs[4].iter().any(|s| s == "--lua-desync=multisplit:pos=1:seqovl=568:seqovl_pattern=b_tls_4pda"));
        assert!(profs[7].iter().any(|s| s == "--out-range=-n3"));
        assert!(profs[7].iter().any(|s| s == "--lua-desync=multisplit:pos=1:seqovl=568:seqovl_pattern=b_tls_4pda:payload=~empty"));
        assert!(profs[8].iter().any(|s| s == "--lua-desync=fake:blob=b_game_udp:repeats=12:payload=unknown"));
    }

    // 2. alt
    {
        let plan = compile("alt");
        let profs = split_profiles(&plan.args);
        assert!(profs[3].iter().any(|s| s.contains("fakedsplit:pattern=0x00:repeats=6:tcp_ts=-1000:ip_id=zero")));
        assert!(profs[4].iter().any(|s| s == "--lua-desync=fake:blob=b_stun:repeats=6:tcp_ts=-1000"));
        assert!(profs[7].iter().any(|s| s == "--lua-desync=fake:blob=b_stun:repeats=6:tcp_ts=-1000:payload=unknown"));
        assert!(profs[7].iter().any(|s| s == "--lua-desync=fakedsplit:pattern=0x00:repeats=6:tcp_ts=-1000:payload=~empty"));
        assert!(profs[8].iter().any(|s| s == "--out-range=-n3"));
    }

    // 3. alt2
    {
        let plan = compile("alt2");
        let profs = split_profiles(&plan.args);
        assert!(profs[3].iter().any(|s| s == "--lua-desync=multisplit:pos=2:seqovl=652:seqovl_pattern=b_tls_google:ip_id=zero"));
        assert!(profs[7].iter().any(|s| s == "--lua-desync=multisplit:pos=2:seqovl=652:seqovl_pattern=b_tls_google:payload=~empty"));
    }

    // 4. alt3
    {
        let plan = compile("alt3");
        let profs = split_profiles(&plan.args);
        assert!(profs[2].iter().any(|s| s == "--lua-desync=hostfakesplit_altorder:host=www.google.com:tcp_ts=-1000"));
        assert!(profs[3].iter().any(|s| s == "--lua-desync=hostfakesplit_altorder:host=www.google.com:tcp_ts=-1000:ip_id=zero"));
        assert!(profs[4].iter().any(|s| s == "--lua-desync=fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=ya.ru:tcp_ts=-1000"));
        assert!(profs[4].iter().any(|s| s == "--lua-desync=hostfakesplit_altorder:host=ya.ru:tcp_ts=-1000"));
        assert!(profs[7].iter().any(|s| s == "--lua-desync=hostfakesplit_altorder:host=ya.ru:tcp_ts=-1000:payload=~empty"));
        assert!(profs[8].iter().any(|s| s == "--lua-desync=fake:blob=b_game_udp:repeats=10:payload=unknown"));
    }

    // 5. alt4
    {
        let plan = compile("alt4");
        let profs = split_profiles(&plan.args);
        assert!(profs[3].iter().any(|s| s == "--lua-desync=fake:blob=b_tls_google:repeats=6:tcp_seq=1000:ip_id=zero"));
        assert!(profs[3].iter().any(|s| s == "--lua-desync=multisplit:pos=2:ip_id=zero"));
        assert!(profs[7].iter().any(|s| s == "--lua-desync=multisplit:pos=2:payload=~empty"));
    }

    // 6. alt5
    {
        let plan = compile("alt5");
        let profs = split_profiles(&plan.args);
        assert!(profs[2].iter().any(|s| s == "--filter-l3=ipv4"));
        assert!(profs[2].iter().any(|s| s == "--lua-desync=syndata"));
        assert!(profs[2].iter().any(|s| s == "--lua-desync=multidisorder:pos=2"));
        assert!(profs[3].iter().any(|s| s == "--lua-desync=multidisorder:pos=2:payload=~empty"));
        assert!(profs[5].iter().any(|s| s == "--lua-desync=fake:blob=b_game_udp:repeats=14:payload=unknown"));
        assert!(!plan.conf_content.contains("ip_id=zero"));
    }

    // 7. alt6
    {
        let plan = compile("alt6");
        let profs = split_profiles(&plan.args);
        assert!(profs[4].iter().any(|s| s == "--lua-desync=multisplit:pos=1:seqovl=681:seqovl_pattern=b_tls_google"));
        assert!(profs[7].iter().any(|s| s == "--lua-desync=multisplit:pos=1:seqovl=681:seqovl_pattern=b_tls_google:payload=~empty"));
    }

    // 8. alt7
    {
        let plan = compile("alt7");
        let profs = split_profiles(&plan.args);
        assert!(profs[3].iter().any(|s| s == "--lua-desync=multisplit:pos=2,sniext+1:seqovl=679:seqovl_pattern=b_tls_google:ip_id=zero"));
        assert!(profs[6].iter().any(|s| s == "--lua-desync=syndata"));
        assert!(profs[7].iter().any(|s| s == "--lua-desync=syndata"));
    }

    // 9. alt8
    {
        let plan = compile("alt8");
        let profs = split_profiles(&plan.args);
        assert!(profs[3].iter().any(|s| s == "--lua-desync=fake:blob=fake_default_tls:repeats=6:tcp_seq=2:ip_id=zero"));
        assert!(!plan.conf_content.contains("tls_mod="));
    }

    // 10. alt9
    {
        let plan = compile("alt9");
        let profs = split_profiles(&plan.args);
        assert!(profs[3].iter().any(|s| s == "--lua-desync=hostfakesplit:host=www.google.com:repeats=4:tcp_ts=-1000:ip_id=zero"));
        assert!(profs[4].iter().any(|s| s == "--lua-desync=hostfakesplit:host=ozon.ru:repeats=4:tcp_ts=-1000:tcp_md5"));
        assert!(profs[6].iter().any(|s| s == "--lua-desync=hostfakesplit:host=ozon.ru:repeats=4:tcp_ts=-1000"));
    }

    // 11. alt10
    {
        let plan = compile("alt10");
        let profs = split_profiles(&plan.args);
        assert!(profs[3].iter().any(|s| s == "--lua-desync=fake:blob=b_tls_google:repeats=6:tcp_ts=-1000:ip_id=zero"));
        assert!(profs[4].iter().any(|s| s == "--lua-desync=fake:blob=b_tls_4pda:repeats=6:tcp_ts=-1000"));
    }

    // 12. alt11
    {
        let plan = compile("alt11");
        let profs = split_profiles(&plan.args);
        assert!(profs[0].iter().any(|s| s == "--lua-desync=fake:blob=b_quic_google:repeats=11"));
        assert!(profs[4].iter().any(|s| s == "--lua-desync=fake:blob=b_stun2:repeats=8:tcp_ts=-1000"));
        assert!(profs[4].iter().any(|s| s == "--lua-desync=multisplit:pos=1:seqovl=664:seqovl_pattern=b_tls_sferum"));
    }

    // 13. alt12
    {
        let plan = compile("alt12");
        let profs = split_profiles(&plan.args);
        assert!(profs[1].iter().any(|s| s == "--lua-desync=fake:blob=b_stun:repeats=3"));
        assert!(profs[3].iter().any(|s| s == "--lua-desync=hostfakesplit:host=www.google.com:tcp_ts=-1000:ip_id=zero"));
        assert!(profs[4].iter().any(|s| s == "--lua-desync=fake:blob=b_stun:repeats=8:tcp_ts=-1000"));
    }

    // 14. alt13
    {
        let plan = compile("alt13");
        let profs = split_profiles(&plan.args);
        assert!(profs[1].iter().any(|s| s == "--lua-desync=fake:blob=b_discord_udp:repeats=5"));
        assert!(profs[3].iter().any(|s| s == "--lua-desync=hostfakesplit:host=www.google.com:tcp_ts=-1000"));
        assert!(!profs[3].iter().any(|s| s.contains("ip_id=zero")));
        assert!(profs[4].iter().any(|s| s == "--lua-desync=hostfakesplit_altorder:host=mail.ru:repeats=5:tcp_ts=-1000"));
        assert!(profs[7].iter().any(|s| s == "--lua-desync=fake:blob=b_tls_sochi:repeats=5:tcp_ts=-1000:payload=unknown"));
    }

    // 15. exp
    {
        let plan = compile("exp");
        let profs = split_profiles(&plan.args);
        assert!(profs[0].iter().any(|s| s == "--filter-l7=quic"));
        assert!(profs[1].iter().any(|s| s == "--filter-l7=discord,stun,unknown"));
        assert!(profs[1].iter().any(|s| s == "--lua-desync=fake:blob=b_quic_google:repeats=4:payload=unknown"));
        assert!(profs[6].iter().any(|s| s == "--hostlist-exclude-domains=fonts.googleapis.com,googlevideo.com"));
        assert!(!profs[7].iter().any(|s| s.contains("payload=unknown")));
        assert!(profs[8].iter().any(|s| s == "--lua-desync=fake:blob=b_quic_4pda:repeats=5:payload=unknown"));
        assert!(profs[8].iter().any(|s| s == "--lua-desync=fake:blob=b_game_udp:repeats=5:payload=unknown"));
    }

    // 16. fake_tls_auto
    {
        let plan = compile("fake_tls_auto");
        let profs = split_profiles(&plan.args);
        assert!(profs[2].iter().any(|s| s == "--lua-desync=tls_client_hello_clone:blob=cloned_tls:fallback=fake_default_tls"));
        assert!(profs[2].iter().any(|s| s == "--lua-desync=fake:blob=0x00000000:repeats=11:tcp_seq=-10000"));
        assert!(profs[2].iter().any(|s| s == "--lua-desync=fake:blob=cloned_tls:tls_mod=rnd,dupsid,sni=www.google.com:repeats=11:tcp_seq=-10000"));
        assert!(profs[3].iter().any(|s| s == "--lua-desync=multidisorder:pos=1,midsld:ip_id=zero"));
    }

    // 17. fake_tls_auto_alt
    {
        let plan = compile("fake_tls_auto_alt");
        let profs = split_profiles(&plan.args);
        assert!(profs[3].iter().any(|s| s == "--lua-desync=fakedsplit:pos=1:repeats=8:tcp_seq=2:ip_id=zero"));
    }

    // 18. fake_tls_auto_alt2
    {
        let plan = compile("fake_tls_auto_alt2");
        let profs = split_profiles(&plan.args);
        assert!(profs[3].iter().any(|s| s == "--lua-desync=fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=www.google.com:repeats=8:tcp_seq=10000000:ip_id=zero"));
        assert!(profs[7].iter().any(|s| s == "--out-range=-n3"));
    }

    // 19. fake_tls_auto_alt3
    {
        let plan = compile("fake_tls_auto_alt3");
        let profs = split_profiles(&plan.args);
        assert!(profs[3].iter().any(|s| s == "--lua-desync=fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=www.google.com:repeats=8:tcp_ts=-1000:ip_id=zero"));
        assert!(profs[7].iter().any(|s| s == "--out-range=-n4"));
        assert!(profs[8].iter().any(|s| s == "--out-range=-n3"));
    }

    // 20. simple_fake
    {
        let plan = compile("simple_fake");
        let profs = split_profiles(&plan.args);
        assert!(profs[2].iter().any(|s| s == "--lua-desync=fake:blob=b_tls_google:repeats=6:tcp_ts=-1000"));
        assert!(profs[3].iter().any(|s| s == "--lua-desync=hostfakesplit:host=www.google.com:tcp_ts=-1000:ip_id=zero"));
        assert!(profs[7].iter().any(|s| s == "--lua-desync=fake:blob=b_stun2:repeats=6:tcp_ts=-1000:payload=unknown"));
    }

    // 21. simple_fake_alt
    {
        let plan = compile("simple_fake_alt");
        let profs = split_profiles(&plan.args);
        assert!(profs[3].iter().any(|s| s == "--lua-desync=fake:blob=b_tls_google:repeats=6:tcp_seq=2:ip_id=zero"));
    }

    // 22. simple_fake_alt2
    {
        let plan = compile("simple_fake_alt2");
        let profs = split_profiles(&plan.args);
        assert!(profs[7].iter().any(|s| s == "--out-range=-n5"));
        assert!(profs[7].iter().any(|s| s == "--lua-desync=fake:blob=b_tls_sferum:repeats=6:tcp_ts=-1000:payload=unknown"));
    }
}

#[test]
fn compiler_supports_active_fakes_extra_args_custom_profiles_and_size_limit() {
    let layout = PathLayout::openwrt_default();
    let mut cfg = ShumConfig::default();
    cfg.zapret.game_filter = GameFilterMode::All;
    cfg.zapret.discord_udp_fake = "tls_clienthello_teamspeak_com.bin".to_string();
    cfg.zapret.game_udp_fake = "quic_initial_rutube_ru.bin".to_string();
    cfg.zapret.extra_args = "--ipcache-hostname=1".to_string();
    cfg.zapret.custom_profiles = vec![
        "--filter-tcp=9000 --payload=tls_client_hello --lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000".to_string(),
    ];

    let plan = PresetCompiler::compile(&cfg, &layout).unwrap();
    assert!(plan.args.contains(&"--ipcache-hostname=1".to_string()));
    assert!(plan.args.contains(&"--blob=b_discord_udp:@/usr/share/shum/bin/tls_clienthello_teamspeak_com.bin".to_string()));
    assert!(plan.args.contains(&"--blob=b_game_udp:@/usr/share/shum/bin/quic_initial_rutube_ru.bin".to_string()));
    assert!(plan.args.contains(&"--filter-tcp=9000".to_string()));

    // '#' in extra_args must be rejected
    let mut bad_comment = cfg.clone();
    bad_comment.zapret.extra_args = "--ipcache-hostname=1 # bad comment".to_string();
    assert!(PresetCompiler::compile(&bad_comment, &layout).is_err());

    // Size limit > 16381 bytes must fail with ConfigTooLarge
    let mut oversized = cfg;
    oversized.zapret.extra_args = format!("--comment-pad={}", "a".repeat(16500));
    match PresetCompiler::compile(&oversized, &layout) {
        Err(ShumError::ConfigTooLarge(sz)) => assert!(sz > MAX_NFQWS2_CONF_BYTES),
        other => panic!("expected ConfigTooLarge, got {other:?}"),
    }
}

#[test]
fn uci_roundtrip_and_validation() {
    let mut cfg = ShumConfig::default();
    cfg.global.log_level = "debug".to_string();
    cfg.zapret.preset = "alt3".to_string();
    cfg.zapret.game_filter = GameFilterMode::Tcp;
    cfg.zapret.game_filter_tcp_ports = "1024-2048,8080".to_string();
    cfg.zapret.ipset_mode = IpSetMode::Loaded;
    cfg.zapret.extra_args = "--ipcache-hostname=1".to_string();
    cfg.zapret.custom_profiles = vec!["--new --filter-tcp=8443 --lua-desync=syndata".to_string()];
    cfg.tg_proxy.explicit_enabled = true;
    cfg.tg_proxy.secret_hex = "0123456789abcdef0123456789abcdef".to_string();
    cfg.tg_proxy.telegram_cidrs_v4 = vec!["91.108.56.0/22".to_string()];
    cfg.tg_proxy.telegram_cidrs_v6 = vec!["2001:b28:f23d::/48".to_string()];

    cfg.validate().unwrap();

    let uci = cfg.to_uci();
    let parsed = ShumConfig::from_uci_str(&uci).unwrap();
    assert_eq!(cfg, parsed);

    // Partial UCI preserves defaults for unspecified lists
    let partial = r#"
# Shum partial config
config zapret 'zapret'
    option preset 'alt13'
    option game_filter 'udp'
"#;
    let partial_cfg = ShumConfig::from_uci_str(partial).unwrap();
    assert_eq!(partial_cfg.zapret.preset, "alt13");
    assert_eq!(partial_cfg.zapret.game_filter, GameFilterMode::Udp);
    assert_eq!(partial_cfg.tg_proxy.telegram_cidrs_v4.len(), 9);
    assert_eq!(partial_cfg.tg_proxy.telegram_cidrs_v6.len(), 5);
    assert_eq!(partial_cfg.tg_proxy.dc_redirects.len(), 6);

    // Negative validation cases
    let mut bad = ShumConfig::default();
    bad.zapret.preset = "missing_preset".to_string();
    assert!(matches!(bad.validate(), Err(ShumError::UnknownPreset(_))));

    let mut bad = ShumConfig::default();
    bad.zapret.discord_udp_fake = "nonexistent.bin".to_string();
    assert!(matches!(bad.validate(), Err(ShumError::UnknownBlob(_))));

    let mut bad = ShumConfig::default();
    bad.zapret.game_filter_tcp_ports = "60000-1000".to_string();
    assert!(matches!(bad.validate(), Err(ShumError::Validation(_))));

    let mut bad = ShumConfig::default();
    bad.tg_proxy.bypass_mark = bad.zapret.fwmark;
    assert!(matches!(bad.validate(), Err(ShumError::Validation(_))));

    let mut bad = ShumConfig::default();
    bad.tg_proxy.explicit_enabled = true;
    bad.tg_proxy.secret_hex = "short".to_string();
    assert!(matches!(bad.validate(), Err(ShumError::Validation(_))));

    let mut bad = ShumConfig::default();
    bad.tg_proxy.telegram_cidrs_v4 = vec!["not-a-cidr".to_string()];
    assert!(matches!(bad.validate(), Err(ShumError::Validation(_))));

    assert!(matches!(
        ShumConfig::from_uci_str("config main 'global'\n  option preset 'unterminated\n"),
        Err(ShumError::UciParse { .. })
    ));
}

#[test]
fn list_manager_atomic_validation_and_ipset_modes() {
    assert_eq!(DEFAULT_TG_CIDRS_V4.len(), 9);
    assert_eq!(DEFAULT_TG_CIDRS_V6.len(), 5);

    let tmp = TestDir::new("lists");
    let mgr = ListManager::new(&tmp.path);
    mgr.ensure_defaults().unwrap();

    for kind in ListKind::all() {
        let content = mgr.read_list(*kind).unwrap();
        ListManager::validate_list(*kind, &content).unwrap();
    }
    assert_eq!(mgr.detect_ipset_mode().unwrap(), IpSetMode::None);

    // User edits survive ensure_defaults()
    mgr.write_list(
        ListKind::ListGeneralUser,
        "# comment\n; semicolon\n/ slash\n^exact.example.com\n!bang.example.org\nsub.domain-1.net\n",
    )
    .unwrap();
    mgr.ensure_defaults().unwrap();
    let read_back = mgr.read_list(ListKind::ListGeneralUser).unwrap();
    assert!(read_back.contains("^exact.example.com"));

    // Invalid entries rejected
    assert!(matches!(
        mgr.write_list(ListKind::ListGeneralUser, "bad domain.com\n"),
        Err(ShumError::InvalidListEntry { .. })
    ));
    assert!(matches!(
        mgr.write_list(ListKind::ListGeneralUser, "bad..domain.com\n"),
        Err(ShumError::InvalidListEntry { .. })
    ));
    assert!(matches!(
        mgr.write_list(ListKind::TgCidrs, "999.1.1.1/24\n"),
        Err(ShumError::InvalidListEntry { .. })
    ));

    // IPSet round-trip: Loaded -> None -> Any -> Loaded
    mgr.set_ipset_mode(IpSetMode::Loaded).unwrap();
    assert_eq!(mgr.detect_ipset_mode().unwrap(), IpSetMode::Loaded);
    let loaded_len = mgr.read_list(ListKind::IpsetAll).unwrap().lines().count();
    assert!(loaded_len > 1000);

    // Modify loaded ipset-all.txt slightly to verify backup is refreshed on transition away from Loaded
    mgr.write_list(ListKind::IpsetAll, "1.1.1.0/24\n8.8.8.0/24\n")
        .unwrap();
    assert_eq!(mgr.detect_ipset_mode().unwrap(), IpSetMode::Loaded);

    mgr.set_ipset_mode(IpSetMode::None).unwrap();
    assert_eq!(mgr.detect_ipset_mode().unwrap(), IpSetMode::None);
    assert_eq!(
        mgr.read_list(ListKind::IpsetAll).unwrap().trim(),
        "203.0.113.113/32"
    );

    mgr.set_ipset_mode(IpSetMode::Any).unwrap();
    assert_eq!(mgr.detect_ipset_mode().unwrap(), IpSetMode::Any);
    assert!(mgr.read_list(ListKind::IpsetAll).unwrap().is_empty());

    mgr.set_ipset_mode(IpSetMode::Loaded).unwrap();
    assert_eq!(mgr.detect_ipset_mode().unwrap(), IpSetMode::Loaded);
    assert_eq!(
        mgr.read_list(ListKind::IpsetAll).unwrap(),
        "1.1.1.0/24\n8.8.8.0/24\n"
    );

    // Missing backup error
    fs::remove_file(mgr.path_for(ListKind::IpsetBackup)).unwrap();
    assert!(matches!(
        mgr.set_ipset_mode(IpSetMode::Loaded),
        Err(ShumError::MissingIpsetBackup(_))
    ));
}

#[test]
fn assets_verify_21_blobs_sha256_and_staging() {
    assert_eq!(FAKE_BLOBS.len(), 21);
    let mut names = HashSet::new();
    for blob in FAKE_BLOBS {
        assert!(names.insert(blob.filename));
        assert!(!blob.bytes.is_empty());
        assert_eq!(
            sha256_hex(blob.bytes),
            blob.sha256,
            "sha256 mismatch for {}",
            blob.filename
        );
    }

    assert!(SHUM_EXTRAS_LUA.contains("function hostfakesplit_altorder(ctx, desync)"));

    let tmp = TestDir::new("assets");
    let bin_dir = tmp.path.join("bin");
    let lua_dir = tmp.path.join("lua");

    ensure_bin_assets(
        &bin_dir,
        "quic_initial_steamcommunity_com.bin",
        "quic_initial_4pda_to.bin",
    )
    .unwrap();
    ensure_lua_assets(&lua_dir).unwrap();

    for blob in FAKE_BLOBS {
        assert!(bin_dir.join(blob.filename).exists());
    }
    assert_eq!(
        fs::read(bin_dir.join("ACTIVE_DISCORD_UDP.bin")).unwrap(),
        find_fake_blob("quic_initial_steamcommunity_com.bin")
            .unwrap()
            .bytes
    );
    assert_eq!(
        fs::read(bin_dir.join("ACTIVE_GAME_UDP.bin")).unwrap(),
        find_fake_blob("quic_initial_4pda_to.bin").unwrap().bytes
    );

    // Switching active fakes updates ACTIVE_*.bin
    ensure_bin_assets(
        &bin_dir,
        "tls_clienthello_teamspeak_com.bin",
        "quic_initial_rutube_ru.bin",
    )
    .unwrap();
    assert_eq!(
        fs::read(bin_dir.join("ACTIVE_DISCORD_UDP.bin")).unwrap(),
        find_fake_blob("tls_clienthello_teamspeak_com.bin")
            .unwrap()
            .bytes
    );
    assert_eq!(
        fs::read(bin_dir.join("ACTIVE_GAME_UDP.bin")).unwrap(),
        find_fake_blob("quic_initial_rutube_ru.bin").unwrap().bytes
    );

    assert!(lua_dir.join("zapret-lib.lua").exists());
    assert!(lua_dir.join("zapret-antidpi.lua").exists());
    assert!(lua_dir.join("zapret-auto.lua").exists());
    assert!(lua_dir.join("shum-extras.lua").exists());
}

#[test]
fn preset_name_normalization_and_shum_extras_altorder_parity() {
    let layout = PathLayout::openwrt_default();
    let mut cfg = ShumConfig::default();
    cfg.zapret.preset = "  general (ALT3).bat ".to_string();
    let plan = PresetCompiler::compile(&cfg, &layout).unwrap();
    assert_eq!(plan.preset_id, "alt3");
    assert!(plan
        .conf_content
        .contains("hostfakesplit_altorder:host=www.google.com:tcp_ts=-1000"));

    // Verify shum-extras.lua implements v1 altorder=1 (before_host -> fake1 -> after_host -> real_host)
    // and does NOT use nofake1="1" delegation.
    assert!(!SHUM_EXTRAS_LUA.contains("desync.arg.nofake1 = \"1\""));
    let idx_before = SHUM_EXTRAS_LUA.find("sending before_host").unwrap();
    let idx_fake1 = SHUM_EXTRAS_LUA.find("sending fake host part (1)").unwrap();
    let idx_after = SHUM_EXTRAS_LUA.find("sending after_host part").unwrap();
    let idx_real = SHUM_EXTRAS_LUA.find("sending real host part").unwrap();
    assert!(idx_before < idx_fake1 && idx_fake1 < idx_after && idx_after < idx_real);
}

#[test]
fn uci_file_edge_cases_and_additional_validation_paths() {
    let tmp = TestDir::new("uci_file");
    let uci_path = tmp.path.join("shum.uci");

    let raw_uci = r#"
config main 'global'
	option enabled '1'
	option log_level 'warn'

config zapret 'zapret'
	option preset 'alt13'
	option extra_args '--ipcache-hostname=1 "--user=nobody"'
	list custom_profiles '--filter-tcp=9443 --payload=tls_client_hello --lua-desync=syndata'

config tg_proxy 'tg_proxy'
	option transparent_enabled '1'
	option explicit_enabled '1'
	option secret_hex 'abcdef0123456789abcdef0123456789'
	option fake_tls_domain 'www.cloudflare.com'
	list dc_redirects '' # explicit empty list clears the built-in DC2/DC4 redirects
	list cf_worker_domains 'legacy-ignored.example.workers.dev'
	option fallback_cfproxy '0'
	option tcp_fallback '1'
	option bypass_mark '0x08000000'
"#;
    fs::write(&uci_path, raw_uci).unwrap();
    let cfg = ShumConfig::from_uci(&uci_path).unwrap();
    cfg.validate().unwrap();

    assert_eq!(cfg.global.log_level, "warn");
    assert_eq!(cfg.zapret.preset, "alt13");
    assert_eq!(cfg.tg_proxy.dc_redirects.len(), 0);
    assert!(!cfg.tg_proxy.fallback_cfproxy);

    let layout = PathLayout::openwrt_default();
    let plan = PresetCompiler::compile(&cfg, &layout).unwrap();
    assert!(plan.args.contains(&"--ipcache-hostname=1".to_string()));
    assert!(plan.args.contains(&"--user=nobody".to_string()));
    assert!(plan.args.contains(&"--filter-tcp=9443".to_string()));

    // Additional negative validation checks
    let mut bad = cfg.clone();
    bad.global.log_level = "verbose".to_string();
    assert!(matches!(bad.validate(), Err(ShumError::Validation(_))));

    let mut bad = cfg.clone();
    bad.global.run_dir = PathBuf::new();
    assert!(matches!(bad.validate(), Err(ShumError::Validation(_))));

    let mut bad = cfg.clone();
    bad.zapret.fwmark = 0;
    assert!(matches!(bad.validate(), Err(ShumError::Validation(_))));

    let mut bad = cfg.clone();
    bad.tg_proxy.bypass_mark = 0;
    assert!(matches!(bad.validate(), Err(ShumError::Validation(_))));

    let mut bad = cfg.clone();
    bad.tg_proxy.transparent_listen_v4 = "not-a-socket".to_string();
    assert!(matches!(bad.validate(), Err(ShumError::Validation(_))));

    let mut bad = cfg.clone();
    bad.tg_proxy.explicit_enabled = true;
    bad.tg_proxy.secret_hex = "0123456789abcdef0123456789abcdef".to_string();
    bad.tg_proxy.fake_tls_domain = "   ".to_string();
    assert!(bad.validate().is_ok());

    let mut bad = cfg.clone();
    bad.tg_proxy.pool_size = 0;
    assert!(matches!(bad.validate(), Err(ShumError::Validation(_))));

    let mut bad = cfg.clone();
    bad.tg_proxy.max_age_secs = 9;
    assert!(matches!(bad.validate(), Err(ShumError::Validation(_))));

    let mut bad = cfg.clone();
    bad.tg_proxy.dc_redirects = shum_core::TgProxyConfig::default().dc_redirects;
    bad.tg_proxy.dc_redirects[0].dc = 0;
    assert!(matches!(bad.validate(), Err(ShumError::Validation(_))));

    let mut bad = cfg.clone();
    bad.tg_proxy.telegram_cidrs_v6 = vec!["zzzz::/48".to_string()];
    assert!(matches!(bad.validate(), Err(ShumError::Validation(_))));

    let mut bad = cfg;
    bad.zapret.game_filter_udp_ports = "0-100".to_string();
    assert!(matches!(bad.validate(), Err(ShumError::Validation(_))));
}

#[test]
fn list_manager_names_validation_edges_and_clean_tmp_files() {
    assert_eq!(ListKind::from_name("list-general"), Some(ListKind::ListGeneral));
    assert_eq!(ListKind::from_name("list_general_user"), Some(ListKind::ListGeneralUser));
    assert_eq!(ListKind::from_name("tg-cidrs.txt"), Some(ListKind::TgCidrs));
    assert_eq!(ListKind::from_name("unknown-list"), None);

    let tmp = TestDir::new("lists_edge");
    let mgr = ListManager::new(&tmp.path);
    mgr.ensure_defaults().unwrap();

    let tg = mgr.read_list(ListKind::TgCidrs).unwrap();
    for cidr in DEFAULT_TG_CIDRS_V4.iter().chain(DEFAULT_TG_CIDRS_V6.iter()) {
        assert!(tg.contains(cidr), "missing TG CIDR {cidr}");
    }

    assert!(matches!(
        mgr.write_list(ListKind::ListExcludeUser, "-bad.example.com\n"),
        Err(ShumError::InvalidListEntry { .. })
    ));
    assert!(matches!(
        mgr.write_list(ListKind::ListExcludeUser, ".leadingdot.com\n"),
        Err(ShumError::InvalidListEntry { .. })
    ));
    assert!(matches!(
        mgr.write_list(ListKind::IpsetExcludeUser, "not_an_ip\n"),
        Err(ShumError::InvalidListEntry { .. })
    ));

    // Bare IPv6 address (like ::1) is accepted in ipset lists
    mgr.write_list(ListKind::IpsetExcludeUser, "::1\n10.0.0.0/8\n")
        .unwrap();

    // Ensure no temporary .tmp. files remain on disk
    for entry in fs::read_dir(&tmp.path).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(!name.contains(".tmp."), "leftover temp file: {name}");
    }

    // hostlist.c:18 strips any leading sequence of '^' and '!' flags (including !^domain)
    mgr.write_list(
        ListKind::ListGeneralUser,
        "!^exempt-exact.example.com\n^!both.example.org\n",
    )
    .unwrap();
    assert!(matches!(
        mgr.write_list(ListKind::ListGeneralUser, "!^\n"),
        Err(ShumError::InvalidListEntry { .. })
    ));
    assert!(matches!(
        mgr.write_list(ListKind::ListGeneralUser, "!^bad..example.com\n"),
        Err(ShumError::InvalidListEntry { .. })
    ));
}

#[test]
fn list_general_required_domains_appended_on_upgrade_without_overwriting() {
    let tmp = TestDir::new("lists_upgrade_required_domains");
    let mgr = ListManager::new(&tmp.path);
    mgr.ensure_defaults().unwrap();

    // Fresh install: embedded defaults already contain the required domains.
    let fresh = mgr.read_list(ListKind::ListGeneral).unwrap();
    assert!(fresh.contains("sprinthost.ru"));
    assert!(fresh.contains("pclead.co.uk"));
    assert!(fresh.contains("nothingthere.co.uk"));

    // Simulate a pre-0.3.0 upgrade: strip required domains, keep a user edit.
    let stripped: String = fresh
        .lines()
        .filter(|l| {
            let t = l.trim();
            t != "sprinthost.ru" && !t.ends_with(".co.uk")
        })
        .map(|l| format!("{l}\n"))
        .collect();
    let with_user_edit = format!("{stripped}my-custom-domain.example.com\n");
    mgr.write_list(ListKind::ListGeneral, &with_user_edit)
        .unwrap();

    // Re-running ensure_defaults must append only the missing required
    // domains and preserve the user edit verbatim.
    mgr.ensure_defaults().unwrap();
    let upgraded = mgr.read_list(ListKind::ListGeneral).unwrap();
    assert!(
        upgraded.contains("my-custom-domain.example.com"),
        "user edit must survive upgrade"
    );
    for required in [
        "sprinthost.ru",
        "pclead.co.uk",
        "offshor.co.uk",
        "cakeisalie.co.uk",
        "noskomnadzor.co.uk",
        "lovetrue.co.uk",
        "sorokdva.co.uk",
        "pyatdesyatdva.co.uk",
        "kartoshka.co.uk",
        "sorokodin.co.uk",
        "pyatdesyatodin.co.uk",
        "notelega.co.uk",
        "ebally.co.uk",
        "nebally.co.uk",
        "havegreatday.co.uk",
        "pomogite.co.uk",
        "fixtelega.co.uk",
        "sadnews.co.uk",
        "onedaychamp.co.uk",
        "stopblocking.co.uk",
        "nothingthere.co.uk",
    ] {
        assert!(
            upgraded.lines().any(|l| l.trim() == required),
            "missing required domain after upgrade: {required}"
        );
    }

    // Idempotent: a second run must not duplicate entries.
    mgr.ensure_defaults().unwrap();
    let again = mgr.read_list(ListKind::ListGeneral).unwrap();
    assert_eq!(again.matches("sprinthost.ru").count(), 1);
    assert_eq!(again.matches("pclead.co.uk").count(), 1);
}

#[test]
fn all_cli_payload_flags_use_valid_l7payload_names_without_tilde() {
    // Exact l7payload_name[] from vendor/zapret2/nfq2/protocol.c:53-66
    const VALID_L7_PAYLOADS: &[&str] = &[
        "all",
        "unknown",
        "empty",
        "known",
        "ipv4",
        "ipv6",
        "icmp",
        "http_req",
        "http_reply",
        "tls_client_hello",
        "tls_server_hello",
        "dtls_client_hello",
        "dtls_server_hello",
        "quic_initial",
        "wireguard_initiation",
        "wireguard_response",
        "wireguard_cookie",
        "wireguard_keepalive",
        "wireguard_data",
        "dht",
        "discord_ip_discovery",
        "stun",
        "xmpp_stream",
        "xmpp_starttls",
        "xmpp_proceed",
        "xmpp_features",
        "dns_query",
        "dns_response",
        "mtproto_initial",
        "bt_handshake",
        "utp_bt_handshake",
    ];

    let layout = PathLayout::openwrt_default();
    let mut saw_gamefilter_known_unknown = 0usize;
    let mut saw_lua_tilde_empty = 0usize;

    for preset in PresetCatalog::all() {
        for gf in [
            GameFilterMode::Disabled,
            GameFilterMode::All,
            GameFilterMode::Tcp,
            GameFilterMode::Udp,
        ] {
            for ipset in [IpSetMode::None, IpSetMode::Loaded, IpSetMode::Any] {
                let mut cfg = ShumConfig::default();
                cfg.zapret.preset = preset.id.to_string();
                cfg.zapret.game_filter = gf;
                cfg.zapret.ipset_mode = ipset;

                let plan = PresetCompiler::compile(&cfg, &layout).unwrap();

                // Verify every C-level --payload= CLI flag across args and conf_content
                for arg in &plan.args {
                    if let Some(val) = arg.strip_prefix("--payload=") {
                        assert!(!val.is_empty(), "empty --payload= in {}", preset.id);
                        for tok in val.split(',') {
                            assert!(
                                !tok.starts_with('~'),
                                "invalid '~' in C --payload= '{arg}' for preset {} ({gf})",
                                preset.id
                            );
                            assert!(
                                VALID_L7_PAYLOADS.contains(&tok),
                                "unknown l7payload token '{tok}' in '{arg}' for preset {} ({gf})",
                                preset.id
                            );
                        }
                        if val == "known,unknown" {
                            saw_gamefilter_known_unknown += 1;
                        }
                    }
                    if arg.starts_with("--lua-desync=") && arg.contains(":payload=~empty") {
                        saw_lua_tilde_empty += 1;
                    }
                }

                assert!(
                    !plan.conf_content.contains("--payload=~"),
                    "conf_content for {} ({gf}) contains invalid C --payload=~",
                    preset.id
                );
            }
        }
    }

    assert!(saw_gamefilter_known_unknown > 0);
    assert!(saw_lua_tilde_empty > 0);
}

#[test]
fn uci_single_quotes_newlines_whitespace_paths_and_plus_ports() {
    // 1. Single quotes in extra_args and custom_profiles must round-trip cleanly
    for extra in [
        "--comment='hello'",
        "it's",
        "'",
        "''",
        "--a='one' --b=it's --c='x\\y'",
    ] {
        let mut cfg = ShumConfig::default();
        cfg.zapret.extra_args = extra.to_string();
        cfg.zapret.custom_profiles = vec![
            "--filter-tcp=9000 --comment='hello' --user=it's".to_string(),
            "--filter-udp=5000 --tag='single''quote'".to_string(),
        ];
        cfg.validate().unwrap();

        let uci = cfg.to_uci();
        let parsed = ShumConfig::from_uci_str(&uci).unwrap();
        assert_eq!(cfg, parsed, "round-trip failed for extra_args={extra:?}");
    }

    // Hand-written UCI with backslash escapes and single quotes
    let hand_uci = r#"
config zapret 'zapret'
	option extra_args --foo\ bar\ 'it'\''s'
	list custom_profiles '--filter-tcp=8080 --tag="a#b"'
"#;
    let parsed_hand = ShumConfig::from_uci_str(hand_uci).unwrap();
    assert_eq!(parsed_hand.zapret.extra_args, "--foo bar it's");
    assert_eq!(
        parsed_hand.zapret.custom_profiles,
        vec!["--filter-tcp=8080 --tag=\"a#b\""]
    );

    // 2. Literal newlines/CR/NUL in UCI string fields must be rejected by validate()
    let mut bad_extra_nl = ShumConfig::default();
    bad_extra_nl.zapret.extra_args = "--a=1\noption enabled '0'".to_string();
    assert!(matches!(bad_extra_nl.validate(), Err(ShumError::Validation(_))));
    // Even if serialized without validate(), to_uci() must not inject a second UCI line
    let safe_uci = bad_extra_nl.to_uci();
    let reparsed = ShumConfig::from_uci_str(&safe_uci).unwrap();
    assert!(reparsed.global.enabled);
    assert_eq!(reparsed.zapret.extra_args, "--a=1 option enabled '0'");

    let mut bad_extra_cr = ShumConfig::default();
    bad_extra_cr.zapret.extra_args = "--a=1\roption enabled '0'".to_string();
    assert!(matches!(bad_extra_cr.validate(), Err(ShumError::Validation(_))));

    let mut bad_prof_nl = ShumConfig::default();
    bad_prof_nl.zapret.custom_profiles = vec!["--filter-tcp=80\n--new".to_string()];
    assert!(matches!(bad_prof_nl.validate(), Err(ShumError::Validation(_))));

    let mut bad_domain_nl = ShumConfig::default();
    bad_domain_nl.tg_proxy.fake_tls_domain = "example.com\nevil".to_string();
    assert!(matches!(bad_domain_nl.validate(), Err(ShumError::Validation(_))));

    let mut bad_ports_nl = ShumConfig::default();
    bad_ports_nl.zapret.game_filter_tcp_ports = "1024-65535\n".to_string();
    assert!(matches!(bad_ports_nl.validate(), Err(ShumError::Validation(_))));

    let mut bad_dir_nl = ShumConfig::default();
    bad_dir_nl.global.run_dir = PathBuf::from("/var/run/shum\n#bad");
    assert!(matches!(bad_dir_nl.validate(), Err(ShumError::Validation(_))));

    // 3. Whitespace-only global.*_dir must be rejected
    for setter in [
        (|c: &mut ShumConfig| c.global.run_dir = PathBuf::from("   ")) as fn(&mut ShumConfig),
        |c| c.global.lists_dir = PathBuf::from("\t "),
        |c| c.global.bin_dir = PathBuf::from("  "),
        |c| c.global.lua_dir = PathBuf::from(" "),
    ] {
        let mut c = ShumConfig::default();
        setter(&mut c);
        assert!(matches!(c.validate(), Err(ShumError::Validation(_))));
    }

    // 4. Leading '+' in PortRange::parse_list() must be rejected
    assert!(PortRange::parse_list("+80").is_err());
    assert!(PortRange::parse_list("+80-90").is_err());
    assert!(PortRange::parse_list("80-+90").is_err());
}

#[test]
fn compiler_rejects_hash_comments_and_safely_quotes_wordexp_metacharacters() {
    let layout = PathLayout::openwrt_default();

    // Quoted, escaped, and bare '#' comment-prefixed tokens must be rejected
    for bad_extra in [
        "#comment",
        "'#bad_comment'",
        "\"#hidden_comment\"",
        "\\#escaped_hash",
        "''#after_empty_quote",
        "--ipcache-hostname=1 '#bad_comment'",
    ] {
        let mut cfg = ShumConfig::default();
        cfg.zapret.extra_args = bad_extra.to_string();
        assert!(
            PresetCompiler::compile(&cfg, &layout).is_err(),
            "expected error for extra_args={bad_extra:?}"
        );
    }

    let mut bad_custom = ShumConfig::default();
    bad_custom.zapret.custom_profiles = vec!["\"#hidden_comment\" --filter-tcp=80".to_string()];
    assert!(PresetCompiler::compile(&bad_custom, &layout).is_err());

    // Empty "--new"-only custom_profiles are ignored cleanly (no trailing dangling --new)
    let mut empty_new_cfg = ShumConfig::default();
    empty_new_cfg.zapret.custom_profiles = vec!["--new".to_string(), "--new --new".to_string()];
    let empty_new_plan = PresetCompiler::compile(&empty_new_cfg, &layout).unwrap();
    assert_ne!(
        empty_new_plan.args.last().map(String::as_str),
        Some("--new")
    );

    // POSIX wordexp metacharacters & mid-word '#' must be quoted in conf_content
    let mut meta_cfg = ShumConfig::default();
    meta_cfg.zapret.extra_args = [
        "--opt-q=a?b",
        "--opt-br=[0-9]",
        "--opt-tilde=a~b",
        "--opt-semi='a;b'",
        "--opt-amp='a&b'",
        "--opt-pipe='a|b'",
        "--opt-redir='a<b>c'",
        "--opt-paren='(a)'",
        "--opt-brace='{a,b}'",
        "--opt-hash='a#b'",
        "--opt-sq=\"it's\"",
    ]
    .join(" ");

    let plan = PresetCompiler::compile(&meta_cfg, &layout).unwrap();
    let lines: Vec<&str> = plan.conf_content.lines().collect();
    for expected_quoted in [
        "'--opt-q=a?b'",
        "'--opt-br=[0-9]'",
        "'--opt-tilde=a~b'",
        "'--opt-semi=a;b'",
        "'--opt-amp=a&b'",
        "'--opt-pipe=a|b'",
        "'--opt-redir=a<b>c'",
        "'--opt-paren=(a)'",
        "'--opt-brace={a,b}'",
        "'--opt-hash=a#b'",
        "'--opt-sq=it'\\''s'",
    ] {
        assert!(
            lines.contains(&expected_quoted),
            "missing safely quoted line {expected_quoted} in conf_content:\n{}",
            plan.conf_content
        );
    }

    // Standard nfqws2 flags stay clean and unquoted
    assert!(lines.contains(&"--qnum=200"));
    assert!(lines.contains(&"--fwmark=0x40000000"));
    assert!(lines.contains(&"--lua-init=@/usr/share/shum/lua/zapret-lib.lua"));

    // PathLayout rejects '#', control chars, and whitespace-only dirs
    let mut bad_layout = PathLayout::openwrt_default();
    bad_layout.lua_dir = PathBuf::from("/usr/share/#bad/lua");
    assert!(PresetCompiler::compile(&ShumConfig::default(), &bad_layout).is_err());

    let mut ws_layout = PathLayout::openwrt_default();
    ws_layout.run_dir = PathBuf::from("   ");
    assert!(PresetCompiler::compile(&ShumConfig::default(), &ws_layout).is_err());
}

#[test]
fn atomic_write_bytes_cleans_up_tmp_file_on_rename_error() {
    let tmp = TestDir::new("atomic_err");
    // Make destination an existing non-empty directory so fs::rename(file, dir) fails
    let dest_dir = tmp.path.join("occupied_dir");
    fs::create_dir_all(dest_dir.join("inner")).unwrap();
    fs::write(dest_dir.join("inner/file"), b"x").unwrap();

    let res = shum_core::assets::atomic_write_bytes(&dest_dir, b"payload");
    assert!(res.is_err());

    for entry in fs::read_dir(&tmp.path).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(!name.contains(".tmp."), "leaked temp file: {name}");
    }
}

#[test]
fn validate_accepts_all_mtproto_secret_forms() {
    let mut cfg = ShumConfig::default();
    cfg.tg_proxy.explicit_enabled = true;
    cfg.tg_proxy.fake_tls_domain = "cloudflare.com".to_string();

    let domain_hex: String = "cloudflare.com"
        .bytes()
        .map(|b| format!("{b:02x}"))
        .collect();
    let secret = "00112233445566778899aabbccddeeff";
    for accepted in [
        secret.to_string(),
        format!("dd{secret}"),
        format!("ee{secret}{domain_hex}"),
        format!("EE{secret}{domain_hex}"),
    ] {
        cfg.tg_proxy.secret_hex = accepted.clone();
        assert!(
            cfg.validate().is_ok(),
            "valid MTProto secret was rejected: {accepted}"
        );
    }

    for rejected in ["", "not-hex", "dd00", "ee00", "ee0011"] {
        cfg.tg_proxy.secret_hex = rejected.to_string();
        assert!(
            cfg.validate().is_err(),
            "invalid MTProto secret was accepted: {rejected:?}"
        );
    }
}

#[test]
fn block_google_quic_toggle_and_backup_bundle_roundtrip() {
    let tmp = TestDir::new("backup_roundtrip");
    let uci_path = tmp.path.join("shum");
    let lists_dir = tmp.path.join("lists");

    let mut cfg = ShumConfig::default();
    cfg.zapret.preset = "alt11".to_string();
    cfg.zapret.block_google_quic = false;
    cfg.zapret.watchdog_enabled = true;
    cfg.zapret.watchdog_interval_secs = 120;
    cfg.global.lists_dir = lists_dir.clone();
    fs::write(&uci_path, cfg.to_uci()).unwrap();

    let lm = ListManager::new(&lists_dir);
    lm.ensure_defaults().unwrap();
    lm.write_list(ListKind::ListGeneralUser, "example.org\n").unwrap();

    let layout = PathLayout::from_config(&cfg.global);
    let plan_no_drop = PresetCompiler::compile(&cfg, &layout).unwrap();
    assert!(!plan_no_drop.conf_content.contains("--lua-desync=drop"));

    let bundle = ShumBackupBundle::export(&uci_path, &lists_dir, "0.4.1").unwrap();
    assert_eq!(bundle.format_version, 1);
    assert!(bundle.lists.get("list-general-user.txt").unwrap().contains("example.org"));

    let dest_uci = tmp.path.join("restored_shum");
    let dest_lists = tmp.path.join("restored_lists");
    let restored = bundle.restore(&dest_uci, Some(&dest_lists)).unwrap();
    assert!(!restored.zapret.block_google_quic);
    assert!(restored.zapret.watchdog_enabled);
    assert_eq!(restored.zapret.watchdog_interval_secs, 120);
    assert!(fs::read_to_string(dest_lists.join("list-general-user.txt"))
        .unwrap()
        .contains("example.org"));

    let mut bad_bundle = bundle.clone();
    bad_bundle.format_version = 99;
    assert!(bad_bundle.validate().is_err());

    let mut bad_list = bundle;
    bad_list
        .lists
        .insert("tg-cidrs.txt".to_string(), "not_an_ip\n".to_string());
    assert!(bad_list.validate().is_err());

    cfg.zapret.watchdog_interval_secs = 10;
    assert!(cfg.validate().is_err());
}

#[test]
fn media_boost_mode_roundtrip_and_profiles() {
    use shum_core::MediaBoostMode;

    let mut cfg = ShumConfig::default();
    assert_eq!(cfg.tg_proxy.media_boost_mode, MediaBoostMode::Balanced);
    assert_eq!(cfg.tg_proxy.media_boost_mode.profile().h2_lanes_per_dc, 4);

    for (raw, expected, lanes, depth) in [
        ("economy", MediaBoostMode::Economy, 2, 6),
        ("balanced", MediaBoostMode::Balanced, 4, 12),
        ("extreme", MediaBoostMode::Extreme, 6, 20),
    ] {
        cfg.tg_proxy.media_boost_mode = raw.parse().unwrap();
        let uci = cfg.to_uci();
        assert!(uci.contains(&format!("option media_boost_mode '{raw}'")));
        let reparsed = ShumConfig::from_uci_str(&uci).unwrap();
        assert_eq!(reparsed.tg_proxy.media_boost_mode, expected);
        let profile = reparsed.tg_proxy.media_boost_mode.profile();
        assert_eq!(profile.h2_lanes_per_dc, lanes);
        assert_eq!(profile.h2_pipeline_depth, depth);
    }

    assert!("turbo".parse::<MediaBoostMode>().is_err());
}

#[test]
fn auto_hostlist_config_compiler_and_list_roundtrip() {
    let mut cfg = ShumConfig::default();
    assert!(!cfg.zapret.auto_hostlist);
    assert_eq!(cfg.zapret.auto_hostlist_fail_threshold, 3);
    assert_eq!(cfg.zapret.auto_hostlist_fail_time, 60);

    let layout = PathLayout::openwrt_default();
    let disabled_plan = PresetCompiler::compile(&cfg, &layout).unwrap();
    assert!(disabled_plan.conf_content.contains("--hostlist=/etc/shum/lists/list-auto.txt"));
    assert!(!disabled_plan.conf_content.contains("--hostlist-auto="));

    cfg.zapret.auto_hostlist = true;
    cfg.zapret.auto_hostlist_fail_threshold = 4;
    cfg.zapret.auto_hostlist_fail_time = 90;
    let uci = cfg.to_uci();
    let reparsed = ShumConfig::from_uci_str(&uci).unwrap();
    assert!(reparsed.zapret.auto_hostlist);
    assert_eq!(reparsed.zapret.auto_hostlist_fail_threshold, 4);
    assert_eq!(reparsed.zapret.auto_hostlist_fail_time, 90);

    let enabled_plan = PresetCompiler::compile(&reparsed, &layout).unwrap();
    assert!(enabled_plan.conf_content.contains("--hostlist-auto=/var/run/shum/list-auto.txt"));
    assert!(enabled_plan.conf_content.contains("--hostlist-auto-fail-threshold=4"));
    assert!(enabled_plan.conf_content.contains("--hostlist-auto-fail-time=90"));
    assert!(enabled_plan.conf_content.contains("--hostlist=/var/run/shum/list-auto.txt"));
    assert!(enabled_plan.conf_content.contains("--hostlist-exclude-domains=googlevideo.com"));
    let gv_pos = enabled_plan
        .conf_content
        .find("--hostlist-domains=googlevideo.com")
        .expect("googlevideo profile");
    let auto_pos = enabled_plan
        .conf_content
        .find("--hostlist-auto=/var/run/shum/list-auto.txt")
        .expect("hostlist-auto profile");
    assert!(
        gv_pos < auto_pos,
        "googlevideo isolation profile must precede --hostlist-auto"
    );

    let backup = shum_core::default_ipset_backup();
    assert!(backup.lines().count() > 20_000);
    assert!(backup.contains('/'));

    let mut invalid = cfg.clone();
    invalid.zapret.auto_hostlist_fail_threshold = 0;
    assert!(invalid.validate().is_err());
    let mut invalid2 = cfg.clone();
    invalid2.zapret.auto_hostlist_fail_time = 2;
    assert!(invalid2.validate().is_err());

    let tmp = TestDir::new("list_auto_rt");
    let lm = ListManager::new(&tmp.path);
    lm.ensure_defaults().unwrap();
    assert_eq!(lm.read_list(ListKind::ListAuto).unwrap(), "");
    lm.write_list(ListKind::ListAuto, "blocked.example\n").unwrap();
    assert_eq!(lm.read_list(ListKind::ListAuto).unwrap(), "blocked.example\n");
    lm.write_list(ListKind::ListAuto, "").unwrap();
    assert_eq!(lm.read_list(ListKind::ListAuto).unwrap(), "");
}

#[test]
fn client_filter_and_lists_auto_update_config_roundtrip() {
    let mut cfg = ShumConfig::default();
    assert_eq!(cfg.global.client_filter_mode, shum_core::ClientFilterMode::All);
    assert_eq!(cfg.global.lists_update_interval_hours, 0);

    cfg.global.client_filter_mode = shum_core::ClientFilterMode::Include;
    cfg.global.client_ips = vec![
        "192.168.1.50".to_string(),
        "192.168.2.0/24".to_string(),
        "fd00::/64".to_string(),
    ];
    cfg.global.client_macs = vec!["AA-BB-CC-DD-EE-FF".to_string()];
    cfg.global.lists_update_interval_hours = 24;
    cfg.validate().unwrap();

    let uci = cfg.to_uci();
    let reparsed = ShumConfig::from_uci_str(&uci).unwrap();
    reparsed.validate().unwrap();
    assert_eq!(
        reparsed.global.client_filter_mode,
        shum_core::ClientFilterMode::Include
    );
    assert_eq!(reparsed.global.client_ips.len(), 3);
    assert_eq!(reparsed.global.client_macs, vec!["AA-BB-CC-DD-EE-FF"]);
    assert_eq!(reparsed.global.lists_update_interval_hours, 24);
    assert_eq!(
        shum_core::normalize_mac("AA-BB-CC-DD-EE-FF").as_deref(),
        Some("aa:bb:cc:dd:ee:ff")
    );

    let mut bad = cfg.clone();
    bad.global.client_ips = vec!["not-an-ip".to_string()];
    assert!(bad.validate().is_err());
    let mut bad_mac = cfg.clone();
    bad_mac.global.client_macs = vec!["11:22:33".to_string()];
    assert!(bad_mac.validate().is_err());
    let mut bad_hrs = cfg;
    bad_hrs.global.lists_update_interval_hours = 200;
    assert!(bad_hrs.validate().is_err());
}

#[test]
fn auto_config_new_install_upgrade_and_limits() {
    use shum_core::MediaBoostMode;
    let fresh = include_str!("../../../openwrt/shum/files/shum.config");
    let mut cfg = ShumConfig::from_uci_str(fresh).unwrap();
    assert_eq!(cfg.tg_proxy.media_boost_mode, MediaBoostMode::Auto);
    let old = fresh.replace("option media_boost_mode 'auto'", "");
    assert_eq!(
        ShumConfig::from_uci_str(&old)
            .unwrap()
            .tg_proxy
            .media_boost_mode,
        MediaBoostMode::Balanced
    );
    cfg.tg_proxy.auto_max_requests = 8;
    cfg.tg_proxy.auto_reserve_mib = 24;
    let saved = ShumConfig::from_uci_str(&cfg.to_uci()).unwrap();
    saved.validate().unwrap();
    assert_eq!(saved.tg_proxy, cfg.tg_proxy);
    cfg.tg_proxy.auto_max_requests = 21;
    assert!(cfg.validate().is_err());
    cfg.tg_proxy.auto_max_requests = 0;
    cfg.tg_proxy.auto_reserve_mib = 4097;
    assert!(cfg.validate().is_err());
}
