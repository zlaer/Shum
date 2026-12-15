#!/usr/bin/env python3
"""Build a deterministic OpenWrt APKv3 package."""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
from pathlib import Path


def ensure_apkpack_bin(helper_dir: Path, go: str) -> Path:
    suffix = ".exe" if os.name == "nt" else ""
    bin_path = helper_dir.parent.parent / "target" / f"apkpack{suffix}"
    bin_path.parent.mkdir(parents=True, exist_ok=True)
    sources = [helper_dir / "main.go", helper_dir / "go.mod", helper_dir / "go.sum"]
    newest_src = max(p.stat().st_mtime for p in sources if p.is_file())
    if not bin_path.is_file() or bin_path.stat().st_mtime < newest_src:
        res = subprocess.run([go, "build", "-o", str(bin_path), "."], cwd=helper_dir, check=False)
        if res.returncode:
            bin_path.unlink(missing_ok=True)
            fail(f"failed to build Go APKv3 packager (exit {res.returncode})")
    return bin_path


def fail(message: str) -> "NoReturn":
    raise SystemExit(f"pack-apk.py: error: {message}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path, help="staged package root")
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--name", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--arch", required=True, help="OpenWrt APK architecture (or noarch)")
    parser.add_argument("--description", default="Shum OpenWrt service")
    parser.add_argument("--license", default="MIT")
    parser.add_argument("--depends", action="append", default=[], help="APK dependency; may be repeated")
    parser.add_argument("--apk-tool", help="optional official apk-tools 3 mkpkg binary")
    args = parser.parse_args()

    root = args.root.resolve()
    if not root.is_dir():
        fail(f"staging root does not exist: {root}")
    if not any(path.is_file() for path in root.rglob("*")):
        fail("staging root contains no files")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9+_.-]*", args.name):
        fail("invalid package name")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9+_.-]*", args.version):
        fail("invalid package version")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", args.arch):
        fail("invalid package architecture")

    args.output.parent.mkdir(parents=True, exist_ok=True)
    output = args.output.resolve()
    command: list[str]
    if args.apk_tool:
        apk = shutil.which(args.apk_tool) if not Path(args.apk_tool).is_file() else args.apk_tool
        if not apk:
            fail(f"apk-tools 3 was not found: {args.apk_tool}")
        command = [apk, "mkpkg", "--info", f"name:{args.name}", "--info", f"version:{args.version}",
                   "--info", f"description:{args.description}", "--info", f"arch:{args.arch}",
                   "--info", f"license:{args.license}"]
        for dep in args.depends:
            command.extend(["--info", f"depends:{dep}"])
        command.extend(["--files", str(root), "--output", str(output)])
    else:
        go = shutil.which("go")
        if not go:
            fail("Go is required to build APKv3 without an OpenWrt SDK apk binary")
        helper_dir = Path(__file__).resolve().parent / "apkpack"
        apkpack_bin = ensure_apkpack_bin(helper_dir, go)
        command = [str(apkpack_bin), "--root", str(root), "--output", str(output),
                   "--name", args.name, "--version", args.version, "--arch", args.arch,
                   "--description", args.description, "--license", args.license]
        for dep in args.depends:
            command.extend(["--depends", dep])
        try:
            result = subprocess.run(command, check=False)
        except OSError as exc:
            fail(f"cannot run Go APKv3 packager: {exc}")
        if result.returncode:
            output.unlink(missing_ok=True)
            fail(f"Go APKv3 packager failed with exit code {result.returncode}")

    if args.apk_tool:
        try:
            result = subprocess.run(command, check=False)
        except OSError as exc:
            fail(f"cannot run apk-tools 3 ({args.apk_tool}): {exc}")
        if result.returncode:
            output.unlink(missing_ok=True)
            fail(f"apk mkpkg failed with exit code {result.returncode}")
    if not output.is_file() or output.stat().st_size == 0:
        fail("packager did not create a package")


if __name__ == "__main__":
    main()
