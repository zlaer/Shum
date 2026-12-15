use std::env;
use std::fs;
use std::path::Path;

fn main() {
    let manifest_dir = env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR must be set");
    let out_dir = env::var("OUT_DIR").expect("OUT_DIR must be set");

    let src_path = Path::new(&manifest_dir)
        .join("../../vendor/zapret-discord-youtube/lists/ipset-all.txt.backup");
    println!("cargo:rerun-if-changed={}", src_path.display());

    let raw = fs::read(&src_path).unwrap_or_else(|e| {
        panic!(
            "failed to read ipset-all.txt.backup at {}: {e}",
            src_path.display()
        )
    });
    let compressed = miniz_oxide::deflate::compress_to_vec(&raw, 9);
    let dst_path = Path::new(&out_dir).join("ipset-all.txt.backup.deflate");
    fs::write(&dst_path, compressed).unwrap_or_else(|e| {
        panic!(
            "failed to write compressed ipset-all.txt.backup to {}: {e}",
            dst_path.display()
        )
    });
}
