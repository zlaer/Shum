#!/usr/bin/env python3
"""Build a real OpenWrt APKv3 package with apk-tools 3's ``apk mkpkg``."""
from __future__ import annotations

import argparse
import shutil
import subprocess
from pathlib import Path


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
    parser.add_argument("--apk-tool", default="apk", help="apk-tools 3 executable from OpenWrt SDK")
    args = parser.parse_args()

    root = args.root.resolve()
    if not root.is_dir():
        fail(f"staging root does not exist: {root}")
    if not any(path.is_file() for path in root.rglob("*")):
        fail("staging root contains no files")
    apk = shutil.which(args.apk_tool) if not Path(args.apk_tool).is_file() else args.apk_tool
    if not apk:
        fail("apk-tools 3 was not found; use the apk binary from an OpenWrt 25.12+ SDK")

    args.output.parent.mkdir(parents=True, exist_ok=True)
    command = [
        apk,
        "mkpkg",
        "--info", f"name:{args.name}",
        "--info", f"version:{args.version}",
        "--info", f"description:{args.description}",
        "--info", f"arch:{args.arch}",
        "--info", f"license:{args.license}",
        "--files", str(root),
        "--output", str(args.output.resolve()),
    ]
    try:
        result = subprocess.run(command, check=False)
    except OSError as exc:
        fail(f"cannot run apk-tools 3 ({apk}): {exc}")
    if result.returncode:
        args.output.unlink(missing_ok=True)
        fail(f"apk mkpkg failed with exit code {result.returncode}")
    if not args.output.is_file() or args.output.stat().st_size == 0:
        fail("apk mkpkg did not create a package")


if __name__ == "__main__":
    main()
