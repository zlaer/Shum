#!/bin/sh
# One-line installer for Shum on OpenWrt (apk / opkg, BusyBox ash compatible).
set -eu

REPO="${SHUM_REPO:-zlaer/Shum}"
ARCH="${SHUM_ARCH:-}"
API_BASE="${SHUM_API_BASE:-https://api.github.com/repos/$REPO/releases}"
DL_BASE="${SHUM_DL_BASE:-https://github.com/$REPO/releases/download}"
RAW_BASE="${SHUM_RAW_BASE:-https://raw.githubusercontent.com/$REPO}"
TARGET_VER="${SHUM_VERSION:-}"

log() {
	printf '[shum-install] %s\n' "$*"
}

die() {
	printf '[shum-install] error: %s\n' "$*" >&2
	exit 1
}

http_fetch() {
	url="$1"
	dest="$2"
	if command -v uclient-fetch >/dev/null 2>&1; then
		uclient-fetch -q -T 20 -O "$dest" "$url" 2>/dev/null
	elif command -v wget >/dev/null 2>&1; then
		wget -q -T 20 -O "$dest" "$url" 2>/dev/null
	elif command -v curl >/dev/null 2>&1; then
		curl -fsSL --connect-timeout 10 --max-time 60 -o "$dest" "$url" 2>/dev/null
	else
		return 127
	fi
}

[ "$(id -u)" -eq 0 ] || die "run as root on the OpenWrt router"

if [ -r /etc/openwrt_release ]; then
	# shellcheck disable=SC1091
	. /etc/openwrt_release
	log "Detected ${DISTRIB_DESCRIPTION:-OpenWrt} (${DISTRIB_ARCH:-unknown})"
	[ -n "$ARCH" ] || ARCH="${DISTRIB_ARCH:-}"
fi
# Keep this table identical in the standalone installer and updater.
shum_family() {
	case "$1" in
		aarch64_cortex-a53|aarch64_cortex-a72|aarch64_cortex-a76|aarch64_generic) echo aarch64 ;;
		arm_cortex-a7_neon-vfpv4) echo armv7 ;;
		x86_64) echo x86_64 ;;
		*) return 1 ;;
	esac
}
if [ -z "$ARCH" ]; then
	val=""
	# A CPU family from uname does not identify the OpenWrt package ABI.
	if command -v apk >/dev/null 2>&1; then
		val=$(apk --print-arch 2>/dev/null || true)
	elif command -v opkg >/dev/null 2>&1; then
		val=$(opkg print-architecture 2>/dev/null | awk '$2 != "all" && $2 != "noarch" && $3 > rank {rank=$3; arch=$2} END {print arch}')
	fi
	if [ -z "$val" ] && [ "$(uname -m 2>/dev/null || true)" = x86_64 ]; then val=x86_64; fi
	ARCH="$val"
fi
REL_SUBDIR=$(shum_family "$ARCH") || die "unsupported OpenWrt package architecture: ${ARCH:-unknown}"
log "Using target architecture: $ARCH"

PKG_MGR=""
if command -v apk >/dev/null 2>&1; then
	PKG_MGR="apk"
elif command -v opkg >/dev/null 2>&1; then
	PKG_MGR="opkg"
else
	die "neither apk nor opkg found"
fi

TMP_DIR=$(mktemp -d /tmp/shum-install.XXXXXX) || die "cannot create temp dir"
cleanup() {
	rm -rf "$TMP_DIR"
}
trap cleanup EXIT HUP INT TERM

if [ -n "$TARGET_VER" ]; then
	case "$TARGET_VER" in
		v*) TAG_NAME="$TARGET_VER" ;;
		*)  TAG_NAME="v$TARGET_VER" ;;
	esac
else
	REL_JSON="$TMP_DIR/release.json"
	http_fetch "$API_BASE/latest" "$REL_JSON" || die "cannot reach $API_BASE/latest"
	TAG_NAME=""
	if command -v jsonfilter >/dev/null 2>&1; then
		TAG_NAME=$(jsonfilter -i "$REL_JSON" -e '@.tag_name' 2>/dev/null || true)
	fi
	if [ -z "$TAG_NAME" ]; then
		TAG_NAME=$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$REL_JSON" | sed -n '1p')
	fi
	[ -n "$TAG_NAME" ] || die "failed to resolve latest release tag"
fi

VER=$(printf '%s' "$TAG_NAME" | sed 's/^[vV]//')
log "Installing Shum $VER ($TAG_NAME) via $PKG_MGR..."

if [ "$PKG_MGR" = "apk" ]; then
	SHUM_PKG="shum-${VER}-${ARCH}.apk"
	LUCI_PKG="luci-app-shum-${VER}-all.apk"
else
	SHUM_PKG="shum-${VER}-${ARCH}.ipk"
	LUCI_PKG="luci-app-shum-${VER}-${ARCH}.ipk"
fi

fetch_asset() {
	name="$1"
	out="$2"
	http_fetch "$DL_BASE/$TAG_NAME/$name" "$out" && [ -s "$out" ] && return 0
	rm -f "$out"
	http_fetch "$RAW_BASE/$TAG_NAME/dist/$REL_SUBDIR/$name" "$out" && [ -s "$out" ] && return 0
	rm -f "$out"
	return 1
}

SUMS_FILE="$TMP_DIR/SHA256SUMS"
fetch_asset "SHA256SUMS" "$SUMS_FILE" || die "failed to download SHA256SUMS for $TAG_NAME"

verify_sha256() {
	fname="$1"
	fpath="$2"
	expected=$(awk -v f="$fname" '$2 == f || $2 == ("*" f) || $2 ~ ("/" f "$") || $2 ~ ("\\*" ".*/" f "$") { print tolower($1); exit }' "$SUMS_FILE")
	[ -n "$expected" ] || die "checksum for $fname missing in SHA256SUMS"
	actual=$(sha256sum "$fpath" | awk '{print tolower($1)}')
	[ "$actual" = "$expected" ] || die "SHA-256 mismatch for $fname"
}

INSTALL_LUCI=0
if [ -d /www/luci-static/resources ] || [ -x /etc/init.d/uhttpd ]; then
	INSTALL_LUCI=1
fi

log "Downloading $SHUM_PKG..."
SHUM_PATH="$TMP_DIR/$SHUM_PKG"
fetch_asset "$SHUM_PKG" "$SHUM_PATH" || die "failed to download $SHUM_PKG"
verify_sha256 "$SHUM_PKG" "$SHUM_PATH"
PKG_FILES="$SHUM_PATH"

if [ "$INSTALL_LUCI" -eq 1 ]; then
	log "Downloading $LUCI_PKG..."
	LUCI_PATH="$TMP_DIR/$LUCI_PKG"
	fetch_asset "$LUCI_PKG" "$LUCI_PATH" || die "failed to download $LUCI_PKG"
	verify_sha256 "$LUCI_PKG" "$LUCI_PATH"
	PKG_FILES="$PKG_FILES $LUCI_PATH"
fi

log "Checking runtime dependencies..."
DEPS="nftables kmod-nft-queue kmod-nft-nat"
if [ "$INSTALL_LUCI" -eq 1 ]; then
	DEPS="$DEPS luci-base rpcd-mod-ucode ucode"
fi
MISSING_DEPS=""
for dep in $DEPS; do
	if [ "$PKG_MGR" = "apk" ]; then
		apk info -e "$dep" >/dev/null 2>&1 || MISSING_DEPS="$MISSING_DEPS $dep"
	else
		opkg status "$dep" 2>/dev/null | grep -q "Status:.*installed" || MISSING_DEPS="$MISSING_DEPS $dep"
	fi
done
if [ -n "$MISSING_DEPS" ]; then
	log "Installing missing dependencies:$MISSING_DEPS"
	if [ "$PKG_MGR" = "apk" ]; then
		apk update >/dev/null 2>&1 || true
		# shellcheck disable=SC2086
		apk add $MISSING_DEPS >/dev/null 2>&1 || die "failed to install runtime dependencies:$MISSING_DEPS"
	else
		opkg update >/dev/null 2>&1 || true
		# shellcheck disable=SC2086
		opkg install $MISSING_DEPS >/dev/null 2>&1 || die "failed to install runtime dependencies:$MISSING_DEPS"
	fi
fi

# Preserve existing config & custom lists when upgrading
BACKUP_DIR="$TMP_DIR/backup"
mkdir -p "$BACKUP_DIR"
[ -f /etc/config/shum ] && cp -p /etc/config/shum "$BACKUP_DIR/shum.uci"
if [ -d /etc/shum/lists ]; then
	mkdir -p "$BACKUP_DIR/lists"
	for f in list-general-user.txt list-auto.txt list-exclude-user.txt ipset-exclude-user.txt tg-cidrs.txt; do
		[ -f "/etc/shum/lists/$f" ] && cp -p "/etc/shum/lists/$f" "$BACKUP_DIR/lists/$f"
	done
fi

log "Installing packages..."
# shellcheck disable=SC2086
if [ "$PKG_MGR" = "apk" ]; then
	apk add --allow-untrusted $PKG_FILES || die "apk add failed"
else
	opkg install --force-overwrite $PKG_FILES || die "opkg install failed"
fi

if [ -f "$BACKUP_DIR/shum.uci" ]; then
	cp -p "$BACKUP_DIR/shum.uci" /etc/config/shum
fi
if [ -d "$BACKUP_DIR/lists" ]; then
	mkdir -p /etc/shum/lists
	for f in "$BACKUP_DIR/lists/"*; do
		[ -f "$f" ] && cp -p "$f" "/etc/shum/lists/$(basename "$f")"
	done
fi

rm -rf /tmp/luci-indexcache /tmp/luci-modulecache/* 2>/dev/null || true
[ -x /etc/init.d/rpcd ] && /etc/init.d/rpcd restart >/dev/null 2>&1 || true
if [ -x /etc/init.d/shum ]; then
	/etc/init.d/shum enable >/dev/null 2>&1 || true
	if [ "$(uci -q get shum.global.enabled 2>/dev/null || echo 0)" = "1" ]; then
		/etc/init.d/shum restart >/dev/null 2>&1 || true
	fi
fi

log "Shum $VER installed!"
if [ "$INSTALL_LUCI" -eq 1 ]; then
	log "Open LuCI -> Services -> Shum -> Overview (or Tester tab to pick the best preset)."
else
	log "Enable via UCI: uci set shum.global.enabled='1' && uci commit shum && /etc/init.d/shum start"
fi
