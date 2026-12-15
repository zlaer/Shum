#!/usr/bin/env python3
"""Create a deterministic OPKG .ipk archive from a staged root filesystem."""
from __future__ import annotations

import argparse
import gzip
import io
import os
import re
import sys
import tarfile
from pathlib import Path


def fail(message: str) -> "NoReturn":
    raise SystemExit(f"pack-ipk.py: error: {message}")


def make_tar_gz(files: list[tuple[str, bytes, int]], epoch: int) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for name, data, mode in files:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = mode
            info.uid = info.gid = 0
            info.uname = info.gname = "root"
            info.mtime = epoch
            tf.addfile(info, io.BytesIO(data))
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out, mode="wb", filename="", mtime=epoch, compresslevel=9) as gz:
        gz.write(raw.getvalue())
    return out.getvalue()


def ar_member(name: str, data: bytes) -> bytes:
    if len(name) > 15:
        fail(f"ar member name too long: {name}")
    header = (
        f"{name + '/':<16}".encode("ascii")
        + f"{'0':<12}{'0':<6}{'0':<6}{'100644':<8}{len(data):<10}`\n".encode("ascii")
    )
    if len(header) != 60:
        fail("internal ar header error")
    return header + data + (b"\n" if len(data) & 1 else b"")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--name", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--arch", required=True)
    parser.add_argument("--description", default="Shum OpenWrt service")
    parser.add_argument("--depends", action="append", default=[], help="IPK dependency; may be repeated")
    parser.add_argument("--conffile", action="append", default=[], help="Conffile path; defaults to etc/config/* in staging root")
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
    files: list[tuple[str, bytes, int]] = []
    auto_conffiles: list[str] = []
    for path in sorted(root.rglob("*"), key=lambda p: p.relative_to(root).as_posix()):
        if path.is_symlink():
            fail(f"symlinks are not supported by this packer: {path}")
        if path.is_file():
            rel = path.relative_to(root).as_posix()
            mode = 0o755 if rel.startswith(("usr/bin/", "usr/libexec/rpcd/", "etc/init.d/", "etc/hotplug.d/")) else 0o644
            files.append(("./" + rel, path.read_bytes(), mode))
            if rel.startswith("etc/config/"):
                auto_conffiles.append("/" + rel)
    if not files:
        fail("staging root contains no files")
    depends_line = f"Depends: {', '.join(args.depends)}\n" if args.depends else ""
    control = (
        f"Package: {args.name}\nVersion: {args.version}\nArchitecture: {args.arch}\n"
        f"{depends_line}"
        f"Maintainer: Shum Contributors\nDescription: {args.description}\nSection: net\nPriority: optional\n"
    ).encode()
    control_files = [("./control", control, 0o644)]
    conffiles = args.conffile if args.conffile else auto_conffiles
    if conffiles:
        control_files.append(("./conffiles", ("\n".join(conffiles) + "\n").encode(), 0o644))
    control_tar = make_tar_gz(control_files, epoch)
    data_tar = make_tar_gz(files, epoch)
    payload = b"!<arch>\n" + ar_member("debian-binary", b"2.0\n") + ar_member("control.tar.gz", control_tar) + ar_member("data.tar.gz", data_tar)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(payload)


if __name__ == "__main__":
    main()
