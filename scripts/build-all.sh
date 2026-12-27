#!/usr/bin/env bash
# Build Shum release binaries and OpenWrt packages for one target.
#
# POSIX counterpart of scripts/build-all.ps1. Produces:
#   dist/<arch>/shumd, dist/<arch>/shumctl            (static binaries)
#   dist/<arch>/shum-<version>-<arch>.{ipk,apk}
#   dist/<arch>/luci-app-shum-<version>-all.apk
#   dist/SHA256SUMS, dist/<arch>/SHA256SUMS
#
# Environment overrides: TARGET (aarch64-unknown-linux-musl), ARCH
# (aarch64_cortex-a53), VERSION (from VERSION), LINKER (cross linker, e.g.
# "zig cc -target aarch64-linux-musl" wrapper), APK_TOOL (apk-tools 3 mkpkg),
# CC/AR (cross C toolchain for ring), SKIP_BUILD=1 to reuse target/ binaries.
set -euo pipefail

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
ARCH=${ARCH:-aarch64_cortex-a53}
VERSION=${VERSION:-$(tr -d '[:space:]' < "$REPO_ROOT/VERSION")}
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-1700000000}
export SOURCE_DATE_EPOCH

DIST=${SHUM_DIST:-"$REPO_ROOT/dist"}
# Release assets live in dist/<family>, matching the historical layout and
# the raw.githubusercontent.com URLs used by shum-update.
case "$ARCH" in
    aarch64_cortex-a53|aarch64_cortex-a72|aarch64_cortex-a76|aarch64_generic)
        DIST_FAMILY="aarch64"; expected=aarch64-unknown-linux-musl; native=aarch64-linux-musl ;;
    x86_64) DIST_FAMILY="x86_64"; expected=x86_64-unknown-linux-musl; native=x86_64-linux-musl ;;
    arm_cortex-a7_neon-vfpv4) DIST_FAMILY="armv7"; expected=armv7-unknown-linux-musleabihf; native=arm-linux-musleabihf ;;
    *) echo "Unsupported OpenWrt architecture: $ARCH" >&2; exit 1 ;;
esac
TARGET=${TARGET:-$expected}
NFQWS_TARGET=${NFQWS_TARGET:-$native}
if [[ "$TARGET" != "$expected" || "$NFQWS_TARGET" != "$native" ]]; then
    echo "Target mismatch for $ARCH" >&2
    exit 1
fi
DIST_ARCH="$DIST/$DIST_FAMILY"
STAGE="$REPO_ROOT/target/package-root"
LUCI_STAGE="$REPO_ROOT/target/package-root-luci"
BUILD_DIR="$REPO_ROOT/target/$TARGET/release"
TARGET_ENV=$(echo "$TARGET" | tr '[:lower:]-' '[:upper:]_')

if [[ -z "$VERSION" ]]; then
    echo "build-all.sh: error: empty VERSION" >&2
    exit 1
fi

if [[ "${SKIP_BUILD:-0}" != "1" ]]; then
    echo "==> cargo build --release --target $TARGET"
    cargo_args=(build --release --offline --locked --target "$TARGET" -p shumd --bin shumd)
    if [[ -n "${LINKER:-}" ]]; then
        export "CARGO_TARGET_${TARGET_ENV}_LINKER=$LINKER"
        # A foreign linker already provides musl crt objects and libc; letting
        # rustc add its self-contained copies duplicates crt1.o/_start_c.
        if [[ -z "${RUSTFLAGS:-}" && "$TARGET" == *musl* && "${LINKER##*/}" != rust-lld ]]; then
            export RUSTFLAGS="-C link-self-contained=no"
        fi
    fi
    if [[ -n "${CC:-}" ]]; then
        export "CC_$(echo "$TARGET" | tr '-' '_')=$CC"
    fi
    if [[ -n "${AR:-}" ]]; then
        export "AR_$(echo "$TARGET" | tr '-' '_')=$AR"
    fi
    if [[ -n "${CFLAGS:-}" ]]; then
        export "CFLAGS_$(echo "$TARGET" | tr '-' '_')=$CFLAGS"
    fi
    ( cd "$REPO_ROOT" && cargo "${cargo_args[@]}" )
fi

# The C cross toolchain must not leak into host tooling (Go's APK packager
# builds host binaries and would otherwise be handed the cross compiler).
unset CC AR CFLAGS CXX 2>/dev/null || true

if [[ ! -f "$BUILD_DIR/shumd" ]]; then
    echo "build-all.sh: error: missing $BUILD_DIR/shumd" >&2
    exit 1
fi
mkdir -p "$DIST_ARCH"
install -m 0755 "$BUILD_DIR/shumd" "$DIST_ARCH/shumd"
printf '#!/bin/sh\nexec /usr/bin/shumd ctl "$@"\n' > "$DIST_ARCH/shumctl"
chmod 0755 "$DIST_ARCH/shumctl"

: "${NFQWS_TARGET:=aarch64-linux-musl}"
if [[ "${REBUILD_NFQWS2:-0}" == "1" || ! -f "$DIST_ARCH/nfqws2" || ! -d "$DIST_ARCH/bin" || ! -d "$DIST_ARCH/lua" ]]; then
    echo "==> building static nfqws2 for $NFQWS_TARGET"
    python3 "$REPO_ROOT/scripts/build-nfqws2.py" --target "$NFQWS_TARGET" --out-dir "$DIST_ARCH"
fi

echo "==> staging shum package root"
rm -rf "$STAGE" "$LUCI_STAGE"
mkdir -p "$STAGE"/{usr/bin,usr/share/shum,etc/config,etc/init.d,etc/hotplug.d/firewall,etc/shum/lists}
install -m 0755 "$DIST_ARCH/shumd" "$STAGE/usr/bin/shumd"
install -m 0755 "$DIST_ARCH/shumctl" "$STAGE/usr/bin/shumctl"
install -m 0755 "$DIST_ARCH/nfqws2" "$STAGE/usr/bin/nfqws2"
install -m 0755 "$REPO_ROOT/openwrt/shum/files/shum-update" "$STAGE/usr/bin/shum-update"
install -m 0644 "$REPO_ROOT/VERSION" "$STAGE/usr/share/shum/VERSION"
cp -R "$DIST_ARCH/lua" "$STAGE/usr/share/shum/lua"
cp -R "$DIST_ARCH/bin" "$STAGE/usr/share/shum/bin"
install -m 0644 "$REPO_ROOT/openwrt/shum/files/shum.config" "$STAGE/etc/config/shum"
install -m 0755 "$REPO_ROOT/openwrt/shum/files/shum.init" "$STAGE/etc/init.d/shum"
install -m 0755 "$REPO_ROOT/openwrt/shum/files/90-shum" "$STAGE/etc/hotplug.d/firewall/90-shum"

echo "==> staging luci-app-shum package root"
LUCI_ROOT="$REPO_ROOT/openwrt/luci-app-shum"
mkdir -p "$LUCI_STAGE"/{www/luci-static/resources/view/shum,usr/share/luci/menu.d,usr/share/rpcd/acl.d,usr/libexec/rpcd}
install -m 0644 "$LUCI_ROOT"/htdocs/luci-static/resources/view/shum/*.js \
    "$LUCI_STAGE/www/luci-static/resources/view/shum/"
install -m 0644 "$LUCI_ROOT/root/usr/share/luci/menu.d/luci-app-shum.json" "$LUCI_STAGE/usr/share/luci/menu.d/"
install -m 0644 "$LUCI_ROOT/root/usr/share/rpcd/acl.d/luci-app-shum.json" "$LUCI_STAGE/usr/share/rpcd/acl.d/"
install -m 0755 "$LUCI_ROOT/root/usr/libexec/rpcd/luci.shum" "$LUCI_STAGE/usr/libexec/rpcd/luci.shum"

IPK="$DIST_ARCH/shum-$VERSION-$ARCH.ipk"
LUCI_IPK="$DIST_ARCH/luci-app-shum-$VERSION-$ARCH.ipk"
APK="$DIST_ARCH/shum-$VERSION-$ARCH.apk"
LUCI_APK="$DIST_ARCH/luci-app-shum-$VERSION-all.apk"

echo "==> building .ipk packages"
python3 "$REPO_ROOT/scripts/pack-ipk.py" --root "$STAGE" --output "$IPK" \
    --name shum --version "$VERSION" --arch "$ARCH" \
    --depends nftables --depends kmod-nft-queue --depends kmod-nft-nat
python3 "$REPO_ROOT/scripts/pack-ipk.py" --root "$LUCI_STAGE" --output "$LUCI_IPK" \
    --name luci-app-shum --version "$VERSION" --arch all \
    --description "LuCI control panel for Shum" \
    --depends shum --depends luci-base --depends rpcd-mod-ucode --depends ucode

echo "==> building .apk packages"
apk_args=()
if [[ -n "${APK_TOOL:-}" ]]; then
    apk_args=(--apk-tool "$APK_TOOL")
fi
python3 "$REPO_ROOT/scripts/pack-apk.py" --root "$STAGE" --output "$APK" \
    --name shum --version "$VERSION" --arch "$ARCH" \
    --depends nftables --depends kmod-nft-queue --depends kmod-nft-nat "${apk_args[@]}"
python3 "$REPO_ROOT/scripts/pack-apk.py" --root "$LUCI_STAGE" --output "$LUCI_APK" \
    --name luci-app-shum --version "$VERSION" --arch noarch \
    --description "LuCI control panel for Shum" \
    --depends shum --depends luci-base --depends rpcd-mod-ucode --depends ucode "${apk_args[@]}"

echo "==> writing SHA256SUMS"
entries=()
if command -v sha256sum >/dev/null 2>&1; then
    while IFS= read -r line; do
        entries+=("$line")
    done < <(cd "$DIST" && sha256sum \
        "${IPK#"$DIST"/}" "${LUCI_IPK#"$DIST"/}" "${APK#"$DIST"/}" "${LUCI_APK#"$DIST"/}" \
        "${DIST_FAMILY}/shumd" "${DIST_FAMILY}/shumctl" "${DIST_FAMILY}/nfqws2")
else
    for path in "$IPK" "$LUCI_IPK" "$APK" "$LUCI_APK" \
                "$DIST_ARCH/shumd" "$DIST_ARCH/shumctl" "$DIST_ARCH/nfqws2"; do
        hash=$(python3 -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$path")
        entries+=("$hash  ${path#"$DIST"/}")
    done
fi
printf '%s\n' "${entries[@]}" > "$DIST/SHA256SUMS"
printf '%s\n' "${entries[@]}" | sed 's#^\([0-9a-f]\{64\}\)  '"$DIST_FAMILY"'/#\1  #' > "$DIST_ARCH/SHA256SUMS"

echo "Packages created in $DIST_ARCH"
ls -1 "$DIST_ARCH"
