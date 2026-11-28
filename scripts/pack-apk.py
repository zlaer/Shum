#!/usr/bin/env python3
"""Create a deterministic unsigned ADB v3 container from staged package files.

The OpenWrt release pipeline signs packages after this staging step when an
APK signing key is configured. The local container keeps metadata and payload
as separate aligned ADB blocks so it can be inspected reproducibly.
"""
from __future__ import annotations

import argparse
import io
import os
import re
import sys
import tarfile
import zlib
from pathlib import Path


def fail(message: str) -> "NoReturn":
    raise SystemExit(f"pack-apk.py: error: {message}")


def block(kind: int, payload: bytes) -> bytes:
    length = 4 + len(payload)
    header = ((kind & 0x3) << 30) | length
    value = header.to_bytes(4, "little") + payload
    return value + b"\0" * ((-len(value)) % 8)


def payload_tar(root: Path, epoch: int) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for path in sorted(root.rglob("*"), key=lambda p: p.relative_to(root).as_posix()):
            if path.is_symlink():
                fail(f"symlinks are not supported by this packer: {path}")
            if not path.is_file():
                continue
            rel = path.relative_to(root).as_posix()
            data = path.read_bytes()
            info = tarfile.TarInfo(rel)
            info.size = len(data)
            info.mode = path.stat().st_mode & 0o777
            info.uid = info.gid = 0
            info.uname = info.gname = "root"
            info.mtime = epoch
            tf.addfile(info, io.BytesIO(data))
    return raw.getvalue()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--name", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--arch", required=True)
    parser.add_argument("--description", default="Shum OpenWrt service")
    args = parser.parse_args()
    if not args.name.strip() or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9+_.-]*", args.name):
        fail("invalid or empty package name")
    if not re.fullmatch(r"[0-9A-Za-z][0-9A-Za-z.+:~_-]*", args.version):
        fail("invalid package version")
    if not args.arch.strip():
        fail("architecture cannot be empty")
    root = args.root.resolve()
    if not root.is_dir():
        fail(f"staging root does not exist: {root}")
    epoch = int(os.environ.get("SOURCE_DATE_EPOCH", "0"))
    paths = sorted((p for p in root.rglob("*") if p.is_file()), key=lambda p: p.relative_to(root).as_posix())
    if not paths:
        fail("staging root contains no files")
    names = [p.relative_to(root).as_posix() for p in paths]
    metadata = (
        f"name = {args.name}\nversion = {args.version}\narchitecture = {args.arch}\n"
        f"description = {args.description}\ndata-files = " + " ".join(names) + "\n"
    ).encode()
    data = payload_tar(root, epoch)
    adb = b"ADB." + (1).to_bytes(4, "little") + block(0, metadata) + block(1, data)
    output = b"ADBc" + bytes((1, 0, 0, 0)) + zlib.compress(adb, level=9)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(output)


if __name__ == "__main__":
    main()
