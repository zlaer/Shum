use std::borrow::Cow;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

use crate::error::{Result, ShumError};

static TMP_WRITE_SEQ: AtomicUsize = AtomicUsize::new(1);

#[derive(Debug, Clone, Copy)]
pub struct FakeBlobInfo {
    pub filename: &'static str,
    pub bytes: &'static [u8],
    pub sha256: &'static str,
}

pub const DEFAULT_DISCORD_UDP_FAKE: &str = "quic_initial_steamcommunity_com.bin";
pub const DEFAULT_GAME_UDP_FAKE: &str = "quic_initial_4pda_to.bin";

pub const FAKE_BLOBS: &[FakeBlobInfo] = &[
    FakeBlobInfo {
        filename: "quic_initial_4pda_to.bin",
        bytes: include_bytes!("../../../vendor/zapret-discord-youtube/bin/quic_initial_4pda_to.bin"),
        sha256: "e065870cb0d13152e6132807bbf42218a9e7cd8d96f5602b61674cc540f3a56e",
    },
    FakeBlobInfo {
        filename: "quic_initial_5ka_ru.bin",
        bytes: include_bytes!("../../../vendor/zapret-discord-youtube/bin/quic_initial_5ka_ru.bin"),
        sha256: "247dcd97f53bfae5482e4b2b66acdb01e48ee6c29c5ca526c9b241fa38c233b5",
    },
    FakeBlobInfo {
        filename: "quic_initial_lemana_pro.bin",
        bytes: include_bytes!("../../../vendor/zapret-discord-youtube/bin/quic_initial_lemana_pro.bin"),
        sha256: "c2ff932a40d69a61321c1fa091a6182e16a2fb85f36881b6864f864f07508848",
    },
    FakeBlobInfo {
        filename: "quic_initial_rutube_ru.bin",
        bytes: include_bytes!("../../../vendor/zapret-discord-youtube/bin/quic_initial_rutube_ru.bin"),
        sha256: "74b1dfbdec125263c9407436658b0a848b8f0a934b8063d11571a6a2146a4a7b",
    },
    FakeBlobInfo {
        filename: "quic_initial_steam_chat_com.bin",
        bytes: include_bytes!("../../../vendor/zapret-discord-youtube/bin/quic_initial_steam_chat_com.bin"),
        sha256: "1da1407166f5d2ade80f1d3c86d828178e13f08050c40fda2b0a4d276318642a",
    },
    FakeBlobInfo {
        filename: "quic_initial_steamcommunity_com.bin",
        bytes: include_bytes!("../../../vendor/zapret-discord-youtube/bin/quic_initial_steamcommunity_com.bin"),
        sha256: "2fe18b3bd20807d36704d0b072092ee49ae84edca907a4420ab9a0f0f28fddcf",
    },
    FakeBlobInfo {
        filename: "quic_initial_steamstatic_com.bin",
        bytes: include_bytes!("../../../vendor/zapret-discord-youtube/bin/quic_initial_steamstatic_com.bin"),
        sha256: "4f1468adcc30ac7ffd9e04627c7289968f8c4ae476626d05f282da8064fe64b4",
    },
    FakeBlobInfo {
        filename: "quic_initial_tencent_com.bin",
        bytes: include_bytes!("../../../vendor/zapret-discord-youtube/bin/quic_initial_tencent_com.bin"),
        sha256: "d250051d6200946a7ba0629c59c5641432957fa3513081a6c3c5aaa91a62ac03",
    },
    FakeBlobInfo {
        filename: "quic_initial_www_google_com.bin",
        bytes: include_bytes!("../../../vendor/zapret-discord-youtube/bin/quic_initial_www_google_com.bin"),
        sha256: "f4589c57749f956bb30538197a521d7005f8b0a8723b4707e72405e51ddac50a",
    },
    FakeBlobInfo {
        filename: "stun.bin",
        bytes: include_bytes!("../../../vendor/zapret-discord-youtube/bin/stun.bin"),
        sha256: "9cd5469309780ca56c0bd97266524a48c7ee529d02c3179cfecb20b260a59641",
    },
    FakeBlobInfo {
        filename: "stun2.bin",
        bytes: include_bytes!("../../../vendor/zapret-discord-youtube/bin/stun2.bin"),
        sha256: "b7c2497496039c541f7337ac8536813f0a1cf52363ab2faa5213b7816d458813",
    },
    FakeBlobInfo {
        filename: "tls_clienthello_4pda_to.bin",
        bytes: include_bytes!("../../../vendor/zapret-discord-youtube/bin/tls_clienthello_4pda_to.bin"),
        sha256: "eefeaf09dde8d69b1f176212541f63c68b314a33a335eced99a8a29f17254da8",
    },
    FakeBlobInfo {
        filename: "tls_clienthello_5ka_ru.bin",
        bytes: include_bytes!("../../../vendor/zapret-discord-youtube/bin/tls_clienthello_5ka_ru.bin"),
        sha256: "1e8871e272591c5a277d38a6166af597c1fecb1cf58e85162e8f1968ec08d018",
    },
    FakeBlobInfo {
        filename: "tls_clienthello_awswaf_com.bin",
        bytes: include_bytes!("../../../vendor/zapret-discord-youtube/bin/tls_clienthello_awswaf_com.bin"),
        sha256: "6405e264eff9f33632e727f6d696ff39503d3652f0f0be00921f06f97720a5b0",
    },
    FakeBlobInfo {
        filename: "tls_clienthello_max_ru.bin",
        bytes: include_bytes!("../../../vendor/zapret-discord-youtube/bin/tls_clienthello_max_ru.bin"),
        sha256: "4ee0870abe0a0128600b0095189987ba1d210dae8bf963bc725aff49cf922624",
    },
    FakeBlobInfo {
        filename: "tls_clienthello_sochi_park.bin",
        bytes: include_bytes!("../../../vendor/zapret-discord-youtube/bin/tls_clienthello_sochi_park.bin"),
        sha256: "ad552922acfe029521da884ea29f4bb28bb6bdcee9b1a70b46adbfd266c11d4d",
    },
    FakeBlobInfo {
        filename: "tls_clienthello_steam_chat_com.bin",
        bytes: include_bytes!("../../../vendor/zapret-discord-youtube/bin/tls_clienthello_steam_chat_com.bin"),
        sha256: "388e9a09bb2758ebbce34a0e27d8efa41bbd59954c9c32d8fb74b4bce2d99c67",
    },
    FakeBlobInfo {
        filename: "tls_clienthello_steamstatic_com.bin",
        bytes: include_bytes!("../../../vendor/zapret-discord-youtube/bin/tls_clienthello_steamstatic_com.bin"),
        sha256: "3f8ba0b0de17a3feda593ef2cd82a1b44ca566f96acaa42f6fccd69f2484ecea",
    },
    FakeBlobInfo {
        filename: "tls_clienthello_teamspeak_com.bin",
        bytes: include_bytes!("../../../vendor/zapret-discord-youtube/bin/tls_clienthello_teamspeak_com.bin"),
        sha256: "1336b7529c050a9c5a4728368430686311c448d4b3ba61bfc8d1e10a15de438a",
    },
    FakeBlobInfo {
        filename: "tls_clienthello_www_google_com.bin",
        bytes: include_bytes!("../../../vendor/zapret-discord-youtube/bin/tls_clienthello_www_google_com.bin"),
        sha256: "936c2bee4cfb80aa3c426b2dcbcc834b3fbcd1adb17172959dc569c73a14275c",
    },
    FakeBlobInfo {
        filename: "tls_clienthello_www_sferum_ru.bin",
        bytes: include_bytes!("../../../vendor/zapret-discord-youtube/bin/tls_clienthello_www_sferum_ru.bin"),
        sha256: "e6dd8d724eecc6a7340bf64e2ebec81c60bc4e078c6f702b4b6ba9bf184180ad",
    },
];

pub const DEFAULT_LIST_GENERAL: &str =
    include_str!("../../../vendor/zapret-discord-youtube/lists/list-general.txt");
pub const DEFAULT_LIST_GOOGLE: &str =
    include_str!("../../../vendor/zapret-discord-youtube/lists/list-google.txt");
pub const DEFAULT_LIST_EXCLUDE: &str =
    include_str!("../../../vendor/zapret-discord-youtube/lists/list-exclude.txt");
pub const DEFAULT_IPSET_EXCLUDE: &str =
    include_str!("../../../vendor/zapret-discord-youtube/lists/ipset-exclude.txt");
pub const DEFAULT_IPSET_ALL: &str =
    include_str!("../../../vendor/zapret-discord-youtube/lists/ipset-all.txt");
const COMPRESSED_IPSET_BACKUP: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/ipset-all.txt.backup.deflate"));
static DECOMPRESSED_IPSET_BACKUP: OnceLock<String> = OnceLock::new();

pub fn default_ipset_backup() -> &'static str {
    DECOMPRESSED_IPSET_BACKUP
        .get_or_init(|| {
            let raw = miniz_oxide::inflate::decompress_to_vec(COMPRESSED_IPSET_BACKUP)
                .expect("embedded compressed ipset-all.txt.backup must decompress");
            String::from_utf8(raw).expect("embedded ipset-all.txt.backup must be valid UTF-8")
        })
        .as_str()
}
pub const DEFAULT_TARGETS_TXT: &str =
    include_str!("../../../vendor/zapret-discord-youtube/utils/targets.txt");

pub const SHUM_EXTRAS_LUA: &str = include_str!("../../../lua/shum-extras.lua");
pub const ZAPRET_LIB_LUA: &str = include_str!("../../../vendor/zapret2/lua/zapret-lib.lua");
pub const ZAPRET_ANTIDPI_LUA: &str = include_str!("../../../vendor/zapret2/lua/zapret-antidpi.lua");
pub const ZAPRET_AUTO_LUA: &str = include_str!("../../../vendor/zapret2/lua/zapret-auto.lua");
pub const ZAPRET_OBFS_LUA: &str = include_str!("../../../vendor/zapret2/lua/zapret-obfs.lua");

pub fn find_fake_blob(filename: &str) -> Option<&'static FakeBlobInfo> {
    FAKE_BLOBS.iter().find(|b| b.filename == filename)
}

pub fn atomic_write_bytes(path: &Path, data: &[u8]) -> Result<()> {
    atomic_write_bytes_inner(path, data, true)
}

/// Atomic temp-file write + rename without `fsync`, suitable for tmpfs runtime
/// status/logs or transient benchmark state files.
pub fn atomic_write_bytes_nosync(path: &Path, data: &[u8]) -> Result<()> {
    atomic_write_bytes_inner(path, data, false)
}

fn atomic_write_bytes_inner(path: &Path, data: &[u8], sync: bool) -> Result<()> {
    let seq = TMP_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp.{pid}.{seq}"));
    let open_tmp = || fs::File::create(&tmp_path);
    let mut f = match open_tmp() {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            open_tmp()?
        }
        Err(err) => return Err(err.into()),
    };
    let write_res = (|| -> Result<()> {
        f.write_all(data)?;
        if sync {
            f.sync_all()?;
        }
        // Runtime files (nfqws2.conf, Lua, fake blobs, hostlists) are read by
        // nfqws2, which may run without root privileges. Do not let a root umask
        // of 0077 turn them into unreadable 0600 files.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o644))?;
        }
        Ok(())
    })();
    drop(f);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    Ok(())
}

fn file_matches_bytes(path: &Path, expected: &[u8]) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if meta.len() != expected.len() as u64 {
        return false;
    }
    fs::read(path).is_ok_and(|existing| existing == expected)
}

pub fn ensure_bin_assets(bin_dir: &Path, discord_fake: &str, game_fake: &str) -> Result<()> {
    ensure_bin_assets_inner(bin_dir, discord_fake, game_fake, None)
}

/// Ensures only the fake blobs required by `required_blobs` plus `ACTIVE_*_UDP.bin`.
pub fn ensure_required_bin_assets(
    bin_dir: &Path,
    discord_fake: &str,
    game_fake: &str,
    required_blobs: &[PathBuf],
) -> Result<()> {
    ensure_bin_assets_inner(bin_dir, discord_fake, game_fake, Some(required_blobs))
}

fn blob_needed_on_disk(dest: &Path, expected_len: usize) -> bool {
    fs::metadata(dest)
        .map(|m| m.len() != expected_len as u64)
        .unwrap_or(true)
}

fn ensure_bin_assets_inner(
    bin_dir: &Path,
    discord_fake: &str,
    game_fake: &str,
    required_blobs: Option<&[PathBuf]>,
) -> Result<()> {
    let discord_blob = find_fake_blob(discord_fake)
        .ok_or_else(|| ShumError::UnknownBlob(discord_fake.to_string()))?;
    let game_blob =
        find_fake_blob(game_fake).ok_or_else(|| ShumError::UnknownBlob(game_fake.to_string()))?;

    fs::create_dir_all(bin_dir)?;

    match required_blobs {
        None => {
            for blob in FAKE_BLOBS {
                let dest = bin_dir.join(blob.filename);
                if blob_needed_on_disk(&dest, blob.bytes.len()) {
                    atomic_write_bytes(&dest, blob.bytes)?;
                }
            }
        }
        Some(paths) => {
            for path in paths {
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if let Some(blob) = find_fake_blob(name) {
                    let dest = bin_dir.join(blob.filename);
                    if blob_needed_on_disk(&dest, blob.bytes.len()) {
                        atomic_write_bytes(&dest, blob.bytes)?;
                    }
                }
            }
        }
    }

    let stamp_path = bin_dir.join(".active_blobs");
    let expected_stamp = format!("{discord_fake}\n{game_fake}\n");
    let stamp_ok = fs::read_to_string(&stamp_path)
        .map(|s| s == expected_stamp)
        .unwrap_or(false);

    let active_discord = bin_dir.join("ACTIVE_DISCORD_UDP.bin");
    let active_game = bin_dir.join("ACTIVE_GAME_UDP.bin");
    let mut updated = false;
    if !stamp_ok || blob_needed_on_disk(&active_discord, discord_blob.bytes.len()) {
        atomic_write_bytes(&active_discord, discord_blob.bytes)?;
        updated = true;
    }
    if !stamp_ok || blob_needed_on_disk(&active_game, game_blob.bytes.len()) {
        atomic_write_bytes(&active_game, game_blob.bytes)?;
        updated = true;
    }
    if updated || !stamp_ok {
        atomic_write_bytes_nosync(&stamp_path, expected_stamp.as_bytes())?;
    }

    Ok(())
}

pub fn ensure_lua_assets(lua_dir: &Path) -> Result<()> {
    fs::create_dir_all(lua_dir)?;
    let files = [
        ("zapret-lib.lua", ZAPRET_LIB_LUA),
        ("zapret-antidpi.lua", ZAPRET_ANTIDPI_LUA),
        ("zapret-auto.lua", ZAPRET_AUTO_LUA),
        ("zapret-obfs.lua", ZAPRET_OBFS_LUA),
        ("shum-extras.lua", SHUM_EXTRAS_LUA),
    ];
    for (name, content) in files {
        let dest = lua_dir.join(name);
        if !file_matches_bytes(&dest, content.as_bytes()) {
            atomic_write_bytes(&dest, content.as_bytes())?;
        }
    }
    Ok(())
}

pub fn normalize_slash_path(path: &Path) -> Cow<'_, str> {
    let raw = path.to_string_lossy();
    #[cfg(windows)]
    if raw.contains('\\') {
        return Cow::Owned(raw.replace('\\', "/"));
    }
    raw
}
