use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresetInfo {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub bat_source: &'static str,
}

const PRESETS: &[PresetInfo] = &[
    PresetInfo {
        id: "general",
        name: "general",
        description: "Default multisplit seqovl strategy (Google TLS + 4PDA HTTP/TLS + QUIC repeats=6)",
        bat_source: "general.bat",
    },
    PresetInfo {
        id: "alt",
        name: "general (ALT)",
        description: "Fake + fakedsplit with timestamp fooling (ts=-1000) and stun/google TLS fakes",
        bat_source: "general (ALT).bat",
    },
    PresetInfo {
        id: "alt2",
        name: "general (ALT2)",
        description: "Multisplit at pos=2 with seqovl=652 using Google TLS pattern",
        bat_source: "general (ALT2).bat",
    },
    PresetInfo {
        id: "alt3",
        name: "general (ALT3)",
        description: "Fake (tls_mod=rnd,dupsid,sni) + hostfakesplit_altorder (altorder=1) with ts fooling",
        bat_source: "general (ALT3).bat",
    },
    PresetInfo {
        id: "alt4",
        name: "general (ALT4)",
        description: "Fake + multisplit with badseq increment 1000",
        bat_source: "general (ALT4).bat",
    },
    PresetInfo {
        id: "alt5",
        name: "general (ALT5)",
        description: "Syndata + multidisorder (IPv4 TCP all-port profile, upstream not recommended)",
        bat_source: "general (ALT5).bat",
    },
    PresetInfo {
        id: "alt6",
        name: "general (ALT6)",
        description: "Multisplit at pos=1 with seqovl=681 using Google TLS pattern across all TCP profiles",
        bat_source: "general (ALT6).bat",
    },
    PresetInfo {
        id: "alt7",
        name: "general (ALT7)",
        description: "Multisplit at pos=2,sniext+1 with seqovl=679 for lists + syndata for ipset/GameFilter",
        bat_source: "general (ALT7).bat",
    },
    PresetInfo {
        id: "alt8",
        name: "general (ALT8)",
        description: "Fake-only strategy without tls_mod using badseq increment 2",
        bat_source: "general (ALT8).bat",
    },
    PresetInfo {
        id: "alt9",
        name: "general (ALT9)",
        description: "Hostfakesplit (www.google.com / ozon.ru) with ts (and md5sig on list-general)",
        bat_source: "general (ALT9).bat",
    },
    PresetInfo {
        id: "alt10",
        name: "general (ALT10)",
        description: "Fake-only strategy with ts fooling using Google, STUN, 4PDA, and Sferum blobs",
        bat_source: "general (ALT10).bat",
    },
    PresetInfo {
        id: "alt11",
        name: "general (ALT11)",
        description: "Fake (repeats=8, ts) + multisplit (seqovl=664/681) with stun2 + sferum + QUIC repeats=11",
        bat_source: "general (ALT11).bat",
    },
    PresetInfo {
        id: "alt12",
        name: "general (ALT12)",
        description: "ALT11 variant with stun+discord UDP, hostfakesplit on Google, and stun TLS fake",
        bat_source: "general (ALT12).bat",
    },
    PresetInfo {
        id: "alt13",
        name: "general (ALT13)",
        description: "Fake + hostfakesplit_altorder (mail.ru, repeats=5) with sochi_park + stun2 fakes",
        bat_source: "general (ALT13).bat",
    },
    PresetInfo {
        id: "exp",
        name: "general (EXP)",
        description: "Experimental L7 QUIC, multi-fake Discord/STUN/unknown UDP, and mixed hostfakesplit/multisplit",
        bat_source: "general (EXP).bat",
    },
    PresetInfo {
        id: "fake_tls_auto",
        name: "general (FAKE TLS AUTO)",
        description: "tls_client_hello_clone + zero/cloned TLS fakes + multidisorder (pos=1,midsld) with badseq",
        bat_source: "general (FAKE TLS AUTO).bat",
    },
    PresetInfo {
        id: "fake_tls_auto_alt",
        name: "general (FAKE TLS AUTO ALT)",
        description: "Fake (tls_mod=rnd,dupsid,sni) + fakedsplit (pos=1) with badseq=2",
        bat_source: "general (FAKE TLS AUTO ALT).bat",
    },
    PresetInfo {
        id: "fake_tls_auto_alt2",
        name: "general (FAKE TLS AUTO ALT2)",
        description: "Fake (tls_mod=rnd,dupsid,sni) + multisplit (seqovl=681) with badseq=10000000",
        bat_source: "general (FAKE TLS AUTO ALT2).bat",
    },
    PresetInfo {
        id: "fake_tls_auto_alt3",
        name: "general (FAKE TLS AUTO ALT3)",
        description: "Fake (tls_mod=rnd,dupsid,sni) + multisplit (seqovl=681) with ts=-1000",
        bat_source: "general (FAKE TLS AUTO ALT3).bat",
    },
    PresetInfo {
        id: "simple_fake",
        name: "general (SIMPLE FAKE)",
        description: "Simple fake with ts=-1000 and hostfakesplit on Google",
        bat_source: "general (SIMPLE FAKE).bat",
    },
    PresetInfo {
        id: "simple_fake_alt",
        name: "general (SIMPLE FAKE ALT)",
        description: "Simple fake with badseq=2 and stun2/google/sferum blobs",
        bat_source: "general (SIMPLE FAKE ALT).bat",
    },
    PresetInfo {
        id: "simple_fake_alt2",
        name: "general (SIMPLE FAKE ALT2)",
        description: "Simple fake with ts=-1000, stun2/sferum blobs, and GameFilter cutoff n5",
        bat_source: "general (SIMPLE FAKE ALT2).bat",
    },
];

pub struct PresetCatalog;

impl PresetCatalog {
    pub fn all() -> &'static [PresetInfo] {
        PRESETS
    }

    pub fn get(id: &str) -> Option<&'static PresetInfo> {
        let trimmed = id.trim();
        if let Some(found) = PRESETS.iter().find(|p| p.id.eq_ignore_ascii_case(trimmed)) {
            return Some(found);
        }
        let stem = trimmed.strip_suffix(".bat").unwrap_or(trimmed);
        PRESETS.iter().find(|p| {
            p.bat_source
                .strip_suffix(".bat")
                .unwrap_or(p.bat_source)
                .eq_ignore_ascii_case(stem)
                || p.name.eq_ignore_ascii_case(stem)
        })
    }
}
