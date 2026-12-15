pub mod assets;
pub mod compiler;
pub mod config;
pub mod error;
pub mod lists;
pub mod presets;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub use assets::{
    default_ipset_backup, ensure_bin_assets, ensure_lua_assets, ensure_required_bin_assets,
    find_fake_blob, FakeBlobInfo, DEFAULT_DISCORD_UDP_FAKE, DEFAULT_GAME_UDP_FAKE,
    DEFAULT_IPSET_ALL, DEFAULT_IPSET_EXCLUDE, DEFAULT_LIST_EXCLUDE, DEFAULT_LIST_GENERAL,
    DEFAULT_LIST_GOOGLE, DEFAULT_TARGETS_TXT, FAKE_BLOBS, SHUM_EXTRAS_LUA,
};
pub use compiler::{
    CompiledNfqws2Plan, NftPortSpec, PathLayout, PresetCompiler, MAX_NFQWS2_CONF_BYTES,
};
pub use config::{
    normalize_mac, ClientFilterMode, DcRedirect, GameFilterMode, GlobalConfig, IpSetMode,
    MediaBoostMode, MediaBoostProfile, PortRange, ShumBackupBundle, ShumConfig, TgProxyConfig,
    ZapretConfig,
};
pub use error::{Result, ShumError};
pub use lists::{ListKind, ListManager, DEFAULT_TG_CIDRS_V4, DEFAULT_TG_CIDRS_V6};
pub use presets::{PresetCatalog, PresetInfo};
