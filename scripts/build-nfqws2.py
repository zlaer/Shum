#!/usr/bin/env python3
"""Build static nfqws2 ELF + stage Lua/fake assets for a target architecture via zig cc."""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import urllib.request
from pathlib import Path

TARGET_MAP = {
    "aarch64-linux-musl": ("aarch64", 2, 0xB7, []),
    "x86_64-linux-musl": ("x86_64", 2, 0x3E, []),
    "arm-linux-musleabihf": ("armv7", 1, 0x28, ["-mcpu=cortex_a7"]),
}

TARBALLS = {
    "zlib": (
        "zlib-1.3.1.tar.gz",
        "zlib-1.3.1",
        (
            "https://github.com/madler/zlib/releases/download/v1.3.1/zlib-1.3.1.tar.gz",
            "https://zlib.net/fossils/zlib-1.3.1.tar.gz",
        ),
        "9a93b2b7dfdac77ceba5a558a580e74667dd6fede4585b91eefb60f03b72df23",
    ),
    "mnl": (
        "libmnl-1.0.5.tar.bz2",
        "libmnl-1.0.5",
        "https://www.netfilter.org/pub/libmnl/libmnl-1.0.5.tar.bz2",
        "274b9b919ef3152bfb3da3a13c950dd60d6e2bcd54230ffeca298d03b40d0525",
    ),
    "nfnl": (
        "libnfnetlink-1.0.2.tar.bz2",
        "libnfnetlink-1.0.2",
        "https://www.netfilter.org/pub/libnfnetlink/libnfnetlink-1.0.2.tar.bz2",
        "b064c7c3d426efb4786e60a8e6859b82ee2f2c5e49ffeea640cfe4fe33cbc376",
    ),
    "nfq": (
        "libnetfilter_queue-1.0.5.tar.bz2",
        "libnetfilter_queue-1.0.5",
        "https://www.netfilter.org/pub/libnetfilter_queue/libnetfilter_queue-1.0.5.tar.bz2",
        "f9ff3c11305d6e03d81405957bdc11aea18e0d315c3e3f48da53a24ba251b9f5",
    ),
    "lua": (
        "lua-5.4.7.tar.gz",
        "lua-5.4.7",
        "https://www.lua.org/ftp/lua-5.4.7.tar.gz",
        "9fbf5e28ef86c69858f6d3d34eccc32e911c1a28b4120ff3e84aaa70cfbf1e30",
    ),
}


def run_checked(cmd: list[str]) -> None:
    res = subprocess.run(cmd)
    if res.returncode != 0:
        raise RuntimeError(f"Command failed (exit {res.returncode}): {' '.join(cmd)}")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().lower()


def ensure_tarball(dl_dir: Path, src_dir: Path, spec: tuple[str, str, str | tuple[str, ...], str]) -> Path:
    filename, dirname, urls, expected_sha = spec
    url_list = (urls,) if isinstance(urls, str) else urls
    dest = dl_dir / filename
    if dest.is_file() and sha256_file(dest) == expected_sha:
        pass
    else:
        last_err: Exception | None = None
        for url in url_list:
            dest.unlink(missing_ok=True)
            print(f"Downloading {url} -> {dest}")
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "shum-build"})
                with urllib.request.urlopen(req, timeout=60) as resp, dest.open("wb") as out:
                    shutil.copyfileobj(resp, out)
                actual = sha256_file(dest)
                if actual == expected_sha:
                    last_err = None
                    break
                dest.unlink(missing_ok=True)
                last_err = RuntimeError(f"SHA256 mismatch for {filename}: {actual} != {expected_sha}")
            except Exception as exc:
                dest.unlink(missing_ok=True)
                last_err = exc
        if last_err is not None:
            raise last_err

    extracted = src_dir / dirname
    if not extracted.is_dir():
        print(f"Extracting {dest}")
        with tarfile.open(dest, "r:*") as tf:
            tf.extractall(src_dir)
        if not extracted.is_dir():
            raise RuntimeError(f"Expected extracted dir missing: {extracted}")
    return extracted


def _compile_many(jobs: list[list[str]]) -> None:
    if not jobs:
        return
    workers = min(len(jobs), os.cpu_count() or 4)
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(run_checked, cmd) for cmd in jobs]
        for fut in futures:
            fut.result()


def compile_static_lib(
    target: str,
    arch_flags: list[str],
    obj_root: Path,
    stage_lib: Path,
    lib_name: str,
    sources: list[Path],
    cflags: list[str],
) -> Path:
    lib_out = stage_lib / f"lib{lib_name}.a"
    lib_obj_dir = obj_root / lib_name
    lib_obj_dir.mkdir(parents=True, exist_ok=True)
    objs: list[str] = []
    jobs: list[list[str]] = []
    for src in sources:
        obj = lib_obj_dir / f"{src.parent.name}_{src.stem}.o"
        objs.append(str(obj))
        if not obj.is_file() or src.stat().st_mtime > obj.stat().st_mtime:
            jobs.append([
                "zig",
                "cc",
                "-target",
                target,
                *arch_flags,
                "-Os",
                "-flto=thin",
                "-fno-unwind-tables",
                "-fno-asynchronous-unwind-tables",
                "-ffunction-sections",
                "-fdata-sections",
                "-c",
                str(src),
                "-o",
                str(obj),
                *cflags,
            ])
    _compile_many(jobs)
    if lib_out.is_file():
        lib_out.unlink()
    run_checked(["zig", "ar", "rcs", str(lib_out), *objs])
    return lib_out


def find_zig_queue_header() -> Path:
    res = subprocess.run(["zig", "env"], capture_output=True, text=True, check=True)
    lib_dir_raw = None
    try:
        import json

        parsed = json.loads(res.stdout)
        if isinstance(parsed, dict):
            lib_dir_raw = parsed.get("lib_dir")
    except ValueError:
        pass
    if not lib_dir_raw:
        m = re.search(r'(?:\.lib_dir\s*=|"lib_dir"\s*:)\s*"([^"]+)"', res.stdout)
        if m:
            lib_dir_raw = m.group(1)
    if not lib_dir_raw:
        raise RuntimeError("Could not parse lib_dir from 'zig env'")
    lib_dir = Path(lib_dir_raw.replace("\\\\", "\\"))
    hdr = lib_dir / "libc" / "include" / "generic-glibc" / "sys" / "queue.h"
    if not hdr.is_file():
        raise RuntimeError(f"Cannot find zig sys/queue.h at {hdr}")
    return hdr


def verify_static_elf(path: Path, expected_class: int, expected_machine: int) -> None:
    data = path.read_bytes()
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise RuntimeError(f"{path} is not an ELF binary")
    ei_class = data[4]
    ei_data = data[5]
    e_type, e_machine = struct.unpack_from("<HH", data, 16)
    if (ei_class, ei_data, e_type, e_machine) != (expected_class, 1, 2, expected_machine):
        raise RuntimeError(
            f"Unexpected ELF header on {path}: class={ei_class} data={ei_data} "
            f"type={e_type} machine=0x{e_machine:x} (expected class={expected_class} machine=0x{expected_machine:x})"
        )
    if ei_class == 2:
        e_phoff = struct.unpack_from("<Q", data, 32)[0]
        e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    else:
        e_phoff = struct.unpack_from("<I", data, 28)[0]
        e_phentsize, e_phnum = struct.unpack_from("<HH", data, 42)
    for i in range(e_phnum):
        p_type = struct.unpack_from("<I", data, e_phoff + i * e_phentsize)[0]
        if p_type in (2, 3):
            raise RuntimeError(f"{path} is not statically linked (PT_DYNAMIC/PT_INTERP p_type={p_type})")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", default="aarch64-linux-musl", choices=sorted(TARGET_MAP))
    parser.add_argument("--out-dir", default="")
    args = parser.parse_args()

    arch_slug, expected_class, expected_machine, arch_flags = TARGET_MAP[args.target]
    repo_root = Path(__file__).resolve().parent.parent
    out_dir = Path(args.out_dir) if args.out_dir else (repo_root / "dist" / arch_slug)

    build_root = repo_root / "target" / "nfqws2-build"
    dl_dir = build_root / "dl"
    src_dir = build_root / "src"
    obj_dir = build_root / "obj" / args.target
    stage_dir = build_root / "stage" / args.target
    stage_inc = stage_dir / "include"
    stage_lib = stage_dir / "lib"

    for d in (dl_dir, src_dir, obj_dir, stage_inc / "sys", stage_lib, out_dir):
        d.mkdir(parents=True, exist_ok=True)

    (stage_inc / "config.h").write_text("#pragma once\n", encoding="ascii")
    shutil.copy2(find_zig_queue_header(), stage_inc / "sys" / "queue.h")
    (stage_inc / "sys" / "capability.h").write_text(
        "#pragma once\n#include <linux/capability.h>\n"
        "int capget(cap_user_header_t hdrp, cap_user_data_t datap);\n"
        "int capset(cap_user_header_t hdrp, const cap_user_data_t datap);\n",
        encoding="ascii",
    )

    zlib_dir = ensure_tarball(dl_dir, src_dir, TARBALLS["zlib"])
    mnl_dir = ensure_tarball(dl_dir, src_dir, TARBALLS["mnl"])
    nfnl_dir = ensure_tarball(dl_dir, src_dir, TARBALLS["nfnl"])
    nfq_dir = ensure_tarball(dl_dir, src_dir, TARBALLS["nfq"])
    lua_dir = ensure_tarball(dl_dir, src_dir, TARBALLS["lua"])

    lib_z = compile_static_lib(
        args.target,
        arch_flags,
        obj_dir,
        stage_lib,
        "z",
        [
            zlib_dir / f
            for f in (
                "adler32.c", "compress.c", "crc32.c", "deflate.c", "gzclose.c", "gzlib.c",
                "gzread.c", "gzwrite.c", "infback.c", "inffast.c", "inflate.c", "inftrees.c",
                "trees.c", "uncompr.c", "zutil.c",
            )
        ],
        ["-DHAVE_UNISTD_H", "-D_LARGEFILE64_SOURCE=1", f"-I{zlib_dir}"],
    )

    lib_mnl = compile_static_lib(
        args.target,
        arch_flags,
        obj_dir,
        stage_lib,
        "mnl",
        [mnl_dir / "src" / f for f in ("attr.c", "callback.c", "nlmsg.c", "socket.c")],
        [f"-I{stage_inc}", f"-I{mnl_dir / 'include'}"],
    )

    lib_nfnl = compile_static_lib(
        args.target,
        arch_flags,
        obj_dir,
        stage_lib,
        "nfnetlink",
        [nfnl_dir / "src" / f for f in ("libnfnetlink.c", "iftable.c", "rtnl.c")],
        [f"-I{stage_inc}", f"-I{nfnl_dir / 'include'}"],
    )

    lib_nfq = compile_static_lib(
        args.target,
        arch_flags,
        obj_dir,
        stage_lib,
        "netfilter_queue",
        [
            nfq_dir / rel
            for rel in (
                "src/libnetfilter_queue.c", "src/nlmsg.c", "src/extra/checksum.c",
                "src/extra/ipv4.c", "src/extra/ipv6.c", "src/extra/pktbuff.c",
                "src/extra/tcp.c", "src/extra/udp.c",
            )
        ],
        [
            f"-I{stage_inc}",
            f"-I{nfq_dir / 'include'}",
            f"-I{nfq_dir / 'src'}",
            f"-I{mnl_dir / 'include'}",
            f"-I{nfnl_dir / 'include'}",
        ],
    )

    lua_src = lua_dir / "src"
    lua_sources = sorted(
        p for p in lua_src.glob("*.c") if p.name not in ("lua.c", "luac.c", "onelua.c")
    )
    lib_lua = compile_static_lib(
        args.target, arch_flags, obj_dir, stage_lib, "lua54", lua_sources, ["-DLUA_USE_POSIX", f"-I{lua_src}"]
    )

    nfq2_dir = repo_root / "vendor" / "zapret2" / "nfq2"
    nfq2_sources = sorted(p for p in nfq2_dir.glob("*.c") if p.name != "win.c")
    nfq2_sources.extend(sorted((nfq2_dir / "crypto").glob("*.c")))

    nfq2_obj_dir = obj_dir / "nfq2-lua54"
    nfq2_obj_dir.mkdir(parents=True, exist_ok=True)
    nfq2_cflags = [
        "-target",
        args.target,
        *arch_flags,
        "-std=gnu99",
        "-Os",
        "-flto=thin",
        "-fno-unwind-tables",
        "-fno-asynchronous-unwind-tables",
        "-ffunction-sections",
        "-fdata-sections",
        "-Wno-date-time",
        "-DZAPRET_GH_VER=v1.0.8",
        "-DZAPRET_GH_HASH=33d0b9b",
        f"-I{stage_inc}",
        f"-I{nfq2_dir}",
        f"-I{zlib_dir}",
        f"-I{mnl_dir / 'include'}",
        f"-I{nfnl_dir / 'include'}",
        f"-I{nfq_dir / 'include'}",
        f"-I{lua_src}",
    ]
    nfq2_objs: list[str] = []
    nfq2_jobs: list[list[str]] = []
    for src in nfq2_sources:
        obj = nfq2_obj_dir / f"{src.parent.name}_{src.stem}.o"
        nfq2_objs.append(str(obj))
        if not obj.is_file() or src.stat().st_mtime > obj.stat().st_mtime:
            nfq2_jobs.append(["zig", "cc", *nfq2_cflags, "-c", str(src), "-o", str(obj)])
    _compile_many(nfq2_jobs)

    out_bin = out_dir / "nfqws2"
    run_checked([
        "zig",
        "cc",
        "-target",
        args.target,
        *arch_flags,
        "-static",
        "-s",
        "-flto=thin",
        "-Wl,--gc-sections",
        *nfq2_objs,
        str(lib_lua),
        str(lib_nfq),
        str(lib_nfnl),
        str(lib_mnl),
        str(lib_z),
        "-lm",
        "-o",
        str(out_bin),
    ])
    os.chmod(out_bin, 0o755)
    verify_static_elf(out_bin, expected_class, expected_machine)

    out_lua = out_dir / "lua"
    out_bin_dir = out_dir / "bin"
    out_lua.mkdir(parents=True, exist_ok=True)
    out_bin_dir.mkdir(parents=True, exist_ok=True)
    for lua_file in ("zapret-lib.lua", "zapret-antidpi.lua", "zapret-auto.lua", "zapret-obfs.lua"):
        shutil.copy2(repo_root / "vendor" / "zapret2" / "lua" / lua_file, out_lua / lua_file)
    shutil.copy2(repo_root / "lua" / "shum-extras.lua", out_lua / "shum-extras.lua")
    for blob in (repo_root / "vendor" / "zapret-discord-youtube" / "bin").glob("*.bin"):
        shutil.copy2(blob, out_bin_dir / blob.name)

    print(f"Built static {args.target} ELF: {out_bin} ({out_bin.stat().st_size} bytes, sha256={sha256_file(out_bin)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
