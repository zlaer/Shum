#!/usr/bin/env python3
"""Read or synchronize the single Shum project version across all manifests."""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$")


def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def read_version_file(root: Path) -> str:
    ver = (root / "VERSION").read_text(encoding="utf-8").strip()
    if not SEMVER_RE.fullmatch(ver):
        raise SystemExit(f"Invalid version in VERSION: {ver!r}")
    return ver


def extract_cargo_version(root: Path) -> str:
    text = (root / "Cargo.toml").read_text(encoding="utf-8")
    m = re.search(r'(?ms)^\[workspace\.package\].*?^version\s*=\s*"([^"]+)"', text)
    if not m:
        raise SystemExit("Could not locate [workspace.package].version in Cargo.toml")
    return m.group(1)


def extract_makefile_version(root: Path) -> str:
    text = (root / "openwrt/shum/Makefile").read_text(encoding="utf-8")
    m = re.search(r"(?m)^PKG_VERSION:=(\S+)\s*$", text)
    if not m:
        raise SystemExit("Could not locate PKG_VERSION in openwrt/shum/Makefile")
    return m.group(1)


def set_version(root: Path, new_ver: str) -> None:
    if not SEMVER_RE.fullmatch(new_ver):
        raise SystemExit(f"Invalid semantic version: {new_ver!r}")

    (root / "VERSION").write_text(new_ver + "\n", encoding="utf-8", newline="\n")

    cargo_path = root / "Cargo.toml"
    cargo_text = cargo_path.read_text(encoding="utf-8")
    updated_cargo, count = re.subn(
        r'(?ms)(^\[workspace\.package\].*?^version\s*=\s*")([^"]+)(")',
        rf"\g<1>{new_ver}\g<3>",
        cargo_text,
        count=1,
    )
    if count != 1:
        raise SystemExit("Failed to update Cargo.toml workspace version")
    cargo_path.write_text(updated_cargo, encoding="utf-8", newline="\n")

    mk_path = root / "openwrt/shum/Makefile"
    mk_text = mk_path.read_text(encoding="utf-8")
    updated_mk, count_mk = re.subn(
        r"(?m)^PKG_VERSION:=\S+$",
        f"PKG_VERSION:={new_ver}",
        mk_text,
        count=1,
    )
    if count_mk != 1:
        raise SystemExit("Failed to update openwrt/shum/Makefile PKG_VERSION")
    mk_path.write_text(updated_mk, encoding="utf-8", newline="\n")


def check_sync(root: Path) -> int:
    ver = read_version_file(root)
    cargo_ver = extract_cargo_version(root)
    mk_ver = extract_makefile_version(root)
    mismatches = []
    if cargo_ver != ver:
        mismatches.append(f"Cargo.toml has {cargo_ver!r} != VERSION {ver!r}")
    if mk_ver != ver:
        mismatches.append(f"openwrt/shum/Makefile has {mk_ver!r} != VERSION {ver!r}")
    if mismatches:
        for m in mismatches:
            print(f"version mismatch: {m}", file=sys.stderr)
        return 1
    print(ver)
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--check", action="store_true", help="verify all manifests match VERSION")
    group.add_argument("--set", metavar="X.Y.Z", help="set project version across VERSION, Cargo.toml, and OpenWrt Makefile")
    args = parser.parse_args()

    root = repo_root()
    if args.set:
        set_version(root, args.set)
        print(f"Updated Shum version to {args.set}")
        return
    if args.check:
        raise SystemExit(check_sync(root))
    print(read_version_file(root))


if __name__ == "__main__":
    main()
