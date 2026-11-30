"""Opaque-box artifact, archive, binary, config, and syntax inspectors.

Designed to work standalone on Windows/Linux/macOS hosts using Python 3.15+
stdlib (including ``compression.zstd``) and ``node --check``, without requiring
``readelf``, ``ar``, ``apk``, ``nft``, or ``luac`` to be installed.
"""

from __future__ import annotations

import gzip
import io
import ipaddress
import json
import lzma
import os
import re
import shutil
import struct
import subprocess
import tarfile
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional, Union

try:
    from compression import zstd as _stdlib_zstd  # Python 3.14+ / 3.15 stdlib
except ImportError:  # pragma: no cover
    _stdlib_zstd = None


# ---------------------------------------------------------------------------
# ELF64 Inspector (aarch64 static / musl)
# ---------------------------------------------------------------------------

ELF_MAGIC = b"\x7fELF"
EI_CLASS_64 = 2
EI_DATA_LSB = 1
EM_AARCH64 = 183
PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
MUSL_AARCH64_INTERP = "/lib/ld-musl-aarch64.so.1"


@dataclass(frozen=True)
class ElfInfo:
    path: Path
    elf_class: int
    endianness: str
    ei_osabi: int
    e_type: int
    e_machine: int
    is_64bit: bool
    is_little_endian: bool
    is_aarch64: bool
    is_static: bool
    has_pt_dynamic: bool
    interp: Optional[str]
    phdr_count: int


def inspect_elf(path: Union[str, Path]) -> ElfInfo:
    p = Path(path)
    data = p.read_bytes()
    if len(data) < 64:
        raise ValueError(f"File too small to be ELF64 ({len(data)} bytes): {p}")
    if data[:4] != ELF_MAGIC:
        raise ValueError(f"Invalid ELF magic {data[:4]!r} in {p}")

    ei_class = data[4]
    ei_data = data[5]
    ei_osabi = data[7]
    is_64bit = ei_class == EI_CLASS_64
    is_le = ei_data == EI_DATA_LSB
    endian = "little" if is_le else ("big" if ei_data == 2 else f"unknown({ei_data})")

    if not is_64bit or not is_le:
        prefix = "<" if is_le else ">"
        e_type, e_machine = struct.unpack_from(f"{prefix}HH", data, 16)
        return ElfInfo(
            path=p,
            elf_class=ei_class,
            endianness=endian,
            ei_osabi=ei_osabi,
            e_type=e_type,
            e_machine=e_machine,
            is_64bit=is_64bit,
            is_little_endian=is_le,
            is_aarch64=(e_machine == EM_AARCH64),
            is_static=False,
            has_pt_dynamic=False,
            interp=None,
            phdr_count=0,
        )

    (
        _e_ident,
        e_type,
        e_machine,
        _e_version,
        _e_entry,
        e_phoff,
        _e_shoff,
        _e_flags,
        _e_ehsize,
        e_phentsize,
        e_phnum,
        _e_shentsize,
        _e_shnum,
        _e_shstrndx,
    ) = struct.unpack_from("<16sHHIQQQIHHHHHH", data, 0)

    interp: Optional[str] = None
    has_pt_dynamic = False

    if e_phoff and e_phnum:
        if e_phentsize < 56:
            raise ValueError(f"Unexpected Elf64_Phdr size {e_phentsize} in {p}")
        for idx in range(e_phnum):
            off = e_phoff + idx * e_phentsize
            if off + 56 > len(data):
                raise ValueError(f"Truncated program header {idx} at offset {off} in {p}")
            p_type, _p_flags, p_offset, _p_vaddr, _p_paddr, p_filesz, _p_memsz, _p_align = (
                struct.unpack_from("<IIQQQQQQ", data, off)
            )
            if p_type == PT_DYNAMIC:
                has_pt_dynamic = True
            elif p_type == PT_INTERP:
                if p_offset + p_filesz > len(data):
                    raise ValueError(f"Truncated PT_INTERP segment in {p}")
                raw_interp = data[p_offset : p_offset + p_filesz].split(b"\x00", 1)[0]
                interp = raw_interp.decode("utf-8", errors="replace")

    return ElfInfo(
        path=p,
        elf_class=ei_class,
        endianness=endian,
        ei_osabi=ei_osabi,
        e_type=e_type,
        e_machine=e_machine,
        is_64bit=True,
        is_little_endian=True,
        is_aarch64=(e_machine == EM_AARCH64),
        is_static=(interp is None),
        has_pt_dynamic=has_pt_dynamic,
        interp=interp,
        phdr_count=e_phnum,
    )


def assert_aarch64_musl_or_static(path: Union[str, Path]) -> ElfInfo:
    info = inspect_elf(path)
    if not info.is_64bit or not info.is_little_endian:
        raise ValueError(
            f"Expected ELF64 little-endian binary, got class={info.elf_class} endian={info.endianness}: {info.path}"
        )
    if info.e_machine != EM_AARCH64:
        raise ValueError(
            f"Expected EM_AARCH64 ({EM_AARCH64}), got e_machine={info.e_machine}: {info.path}"
        )
    if info.interp is not None and info.interp != MUSL_AARCH64_INTERP:
        raise ValueError(
            f"Expected static binary or {MUSL_AARCH64_INTERP} interpreter, got {info.interp!r}: {info.path}"
        )
    return info


# ---------------------------------------------------------------------------
# .ipk (ar + tar.{gz,zst,xz}) Inspector
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ArchiveEntry:
    name: str
    size: int
    mode: int
    is_dir: bool
    linkname: str = ""


@dataclass(frozen=True)
class IpkInfo:
    path: Path
    container_format: str
    debian_binary: str
    members: list[str]
    control_fields: dict[str, str]
    control_files: list[str]
    data_files: list[ArchiveEntry]


def _decompress_zstd(raw: bytes) -> bytes:
    if _stdlib_zstd is not None:
        return _stdlib_zstd.decompress(raw)
    raise RuntimeError("zstd decompression unavailable (requires Python 3.14+ compression.zstd)")


def _open_tar_bytes(name: str, payload: bytes) -> tarfile.TarFile:
    lower = name.lower()
    if lower.endswith(".gz") or lower.endswith(".tgz") or payload[:2] == b"\x1f\x8b":
        raw = gzip.decompress(payload)
        return tarfile.open(fileobj=io.BytesIO(raw), mode="r:")
    if lower.endswith(".xz") or payload[:6] == b"\xfd7zXZ\x00":
        raw = lzma.decompress(payload)
        return tarfile.open(fileobj=io.BytesIO(raw), mode="r:")
    if lower.endswith(".zst") or payload[:4] == b"\x28\xb5\x2f\xfd":
        raw = _decompress_zstd(payload)
        return tarfile.open(fileobj=io.BytesIO(raw), mode="r:")
    return tarfile.open(fileobj=io.BytesIO(payload), mode="r:")


def _parse_ar_archive(data: bytes) -> dict[str, bytes]:
    if not data.startswith(b"!<arch>\n"):
        raise ValueError("Not an ar archive (missing !<arch>\\n header)")
    members: dict[str, bytes] = {}
    pos = 8
    total = len(data)
    while pos < total:
        if pos + 60 > total:
            raise ValueError(f"Truncated ar member header at offset {pos}")
        hdr = data[pos : pos + 60]
        pos += 60
        if hdr[58:60] != b"`\n":
            raise ValueError(f"Invalid ar header magic {hdr[58:60]!r} at offset {pos - 60}")
        raw_name = hdr[0:16].decode("ascii", errors="replace").rstrip(" ")
        size_str = hdr[48:58].decode("ascii", errors="replace").strip()
        size = int(size_str)
        if pos + size > total:
            raise ValueError(f"Truncated ar member payload for {raw_name!r}")
        payload = data[pos : pos + size]
        pos += size
        if pos % 2 == 1 and pos < total:
            pos += 1

        if raw_name.startswith("#1/"):
            name_len = int(raw_name[3:])
            member_name = payload[:name_len].rstrip(b"\x00").decode("utf-8", errors="replace")
            payload = payload[name_len:]
        else:
            member_name = raw_name.rstrip("/")

        members[member_name] = payload
    return members


def _parse_control_text(text: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    current_key: Optional[str] = None
    for line in text.splitlines():
        if not line.strip():
            continue
        if line[0].isspace() and current_key is not None:
            fields[current_key] = fields[current_key] + "\n" + line.strip()
            continue
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        current_key = k.strip()
        fields[current_key] = v.strip()
    return fields


def inspect_ipk(path: Union[str, Path]) -> IpkInfo:
    p = Path(path)
    raw = p.read_bytes()

    if raw.startswith(b"!<arch>\n"):
        container_format = "ar"
        members_map = _parse_ar_archive(raw)
    elif raw[:2] == b"\x1f\x8b":
        container_format = "tar.gz"
        members_map = {}
        with _open_tar_bytes(p.name, raw) as outer_tf:
            for ti in outer_tf.getmembers():
                if ti.isfile():
                    f = outer_tf.extractfile(ti)
                    if f is not None:
                        members_map[ti.name.lstrip("./")] = f.read()
    else:
        raise ValueError(f"Unsupported .ipk container format in {p}")

    if "debian-binary" not in members_map:
        raise ValueError(f"Missing debian-binary member in {p}")
    debian_binary = members_map["debian-binary"].decode("utf-8", errors="replace").strip()

    control_key = next((k for k in members_map if k.startswith("control.tar")), None)
    data_key = next((k for k in members_map if k.startswith("data.tar")), None)
    if control_key is None or data_key is None:
        raise ValueError(f"Missing control.tar* or data.tar* in {p} (members={list(members_map)})")

    control_fields: dict[str, str] = {}
    control_files: list[str] = []
    with _open_tar_bytes(control_key, members_map[control_key]) as ctf:
        for ti in ctf.getmembers():
            clean_name = ti.name.lstrip("./")
            if clean_name:
                control_files.append(clean_name)
            if clean_name == "control" and ti.isfile():
                f = ctf.extractfile(ti)
                if f is not None:
                    control_fields = _parse_control_text(f.read().decode("utf-8", errors="replace"))

    if "Package" not in control_fields:
        raise ValueError(f"Missing 'Package' field in control archive of {p}")

    data_files: list[ArchiveEntry] = []
    with _open_tar_bytes(data_key, members_map[data_key]) as dtf:
        for ti in dtf.getmembers():
            clean_name = ti.name.lstrip(".")
            if not clean_name:
                continue
            data_files.append(
                ArchiveEntry(
                    name=clean_name,
                    size=ti.size,
                    mode=ti.mode,
                    is_dir=ti.isdir(),
                    linkname=ti.linkname,
                )
            )

    return IpkInfo(
        path=p,
        container_format=container_format,
        debian_binary=debian_binary,
        members=list(members_map.keys()),
        control_fields=control_fields,
        control_files=control_files,
        data_files=data_files,
    )


# ---------------------------------------------------------------------------
# .apk (APKv3 ADB. / ADBc) Inspector
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ApkBlock:
    block_type: int
    length: int
    offset: int


@dataclass(frozen=True)
class ApkInfo:
    path: Path
    magic: str
    compressed: bool
    compression_alg: Optional[str]
    schema: int
    raw_size: int
    uncompressed_size: int
    blocks: list[ApkBlock] = field(default_factory=list)
    strings: list[str] = field(default_factory=list)

    def contains_text(self, needle: str) -> bool:
        return any(needle in s for s in self.strings)


def _decompress_adbc(raw: bytes) -> tuple[str, bytes]:
    """Decompress an ``ADBc`` container to an inner ``ADB.`` payload.

    In apk-tools v3, ``ADBc`` starts with ``b"ADBc"`` followed by compression
    algorithm/level header bytes and a zstd or deflate/zlib stream.
    """
    if not raw.startswith(b"ADBc") or len(raw) < 8:
        raise ValueError("Invalid ADBc container header")

    alg_byte = raw[4]
    # Try known offsets & magic signatures for zstd or zlib/deflate
    zstd_pos = raw.find(b"\x28\xb5\x2f\xfd", 4, min(len(raw), 32))
    if zstd_pos != -1:
        dec = _decompress_zstd(raw[zstd_pos:])
        return "zstd", dec

    for start in (6, 8, 5, 4):
        if start >= len(raw):
            continue
        chunk = raw[start:]
        # Try zlib
        try:
            dec = zlib_decompress(chunk)
            if dec.startswith(b"ADB."):
                return "deflate", dec
        except Exception:
            pass
        # Try raw deflate
        try:
            import zlib

            dec = zlib.decompress(chunk, -zlib.MAX_WBITS)
            if dec.startswith(b"ADB."):
                return "deflate-raw", dec
        except Exception:
            pass
        # Try zstd directly
        if _stdlib_zstd is not None:
            try:
                dec = _stdlib_zstd.decompress(chunk)
                if dec.startswith(b"ADB."):
                    return "zstd", dec
            except Exception:
                pass

    raise ValueError(f"Unable to decompress ADBc stream (alg byte={alg_byte})")


def _decompress_adbd(raw: bytes) -> tuple[str, bytes]:
    """Decompress an ``ADBd`` container containing a raw deflate stream."""
    if not raw.startswith(b"ADBd") or len(raw) < 5:
        raise ValueError("Invalid ADBd container header")
    import zlib

    try:
        return "deflate-raw", zlib.decompress(raw[4:], -zlib.MAX_WBITS)
    except zlib.error as exc:
        raise ValueError(f"Unable to decompress ADBd stream: {exc}") from exc


def zlib_decompress(data: bytes) -> bytes:
    import zlib

    return zlib.decompress(data)


def _extract_ascii_strings(data: bytes, min_len: int = 3) -> list[str]:
    out: list[str] = []
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, data):
        s = m.group(0).decode("ascii", errors="ignore")
        if s not in out:
            out.append(s)
    return out


def _parse_adb_blocks(adb_data: bytes) -> list[ApkBlock]:
    blocks: list[ApkBlock] = []
    pos = 8
    total = len(adb_data)
    while pos + 4 <= total:
        hdr = struct.unpack_from("<I", adb_data, pos)[0]
        if hdr == 0:
            break
        # apk-tools v3 adb_block: top 2 bits = block type (0..3), lower 30 bits = total or payload size
        btype = (hdr >> 30) & 0x3
        blen = hdr & 0x3FFFFFFF
        if blen < 4:
            break
        # Handle both inclusive-header length and payload-only length safely
        if pos + blen <= total:
            blocks.append(ApkBlock(block_type=btype, length=blen, offset=pos))
            step = (blen + 7) & ~7
            pos += max(8, step)
        elif pos + 4 + blen <= total:
            blocks.append(ApkBlock(block_type=btype, length=blen + 4, offset=pos))
            step = (blen + 4 + 7) & ~7
            pos += max(8, step)
        else:
            break
    return blocks


def inspect_apk(path: Union[str, Path]) -> ApkInfo:
    p = Path(path)
    raw = p.read_bytes()
    if len(raw) < 8:
        raise ValueError(f"File too small to be APKv3 .apk ({len(raw)} bytes): {p}")

    magic = raw[:4]
    if magic == b"ADB.":
        compressed = False
        alg: Optional[str] = None
        adb_data = raw
    elif magic == b"ADBd":
        compressed = True
        alg, adb_data = _decompress_adbd(raw)
        if not adb_data.startswith(b"ADB.") or len(adb_data) < 8:
            raise ValueError(f"Decompressed ADBd payload missing ADB. header in {p}")
    elif magic == b"ADBc":
        compressed = True
        alg, adb_data = _decompress_adbc(raw)
        if not adb_data.startswith(b"ADB.") or len(adb_data) < 8:
            raise ValueError(f"Decompressed ADBc payload missing ADB. header in {p}")
    else:
        raise ValueError(
            f"Not an APKv3 ADB package (expected b'ADB.', b'ADBd' or b'ADBc', got {magic!r}): {p}"
        )

    schema = struct.unpack_from("<I", adb_data, 4)[0]
    if schema == 0:
        raise ValueError(f"Invalid APKv3 ADB schema=0 in {p}")

    blocks = _parse_adb_blocks(adb_data)
    strings = _extract_ascii_strings(adb_data)

    return ApkInfo(
        path=p,
        magic=magic.decode("ascii"),
        compressed=compressed,
        compression_alg=alg,
        schema=schema,
        raw_size=len(raw),
        uncompressed_size=len(adb_data),
        blocks=blocks,
        strings=strings,
    )


# ---------------------------------------------------------------------------
# nft / fw4 Structural Syntax Validator
# ---------------------------------------------------------------------------

_NFT_FAMILIES = frozenset({"ip", "ip6", "inet", "arp", "bridge", "netdev"})


def _read_text_or_path(text_or_path: Union[str, Path]) -> tuple[str, str]:
    if isinstance(text_or_path, Path):
        return str(text_or_path), text_or_path.read_text(encoding="utf-8")
    if "\n" not in text_or_path and len(text_or_path) < 260:
        candidate = Path(text_or_path)
        if candidate.is_file():
            return str(candidate), candidate.read_text(encoding="utf-8")
    return "<memory>", text_or_path


def _strip_nft_comments_and_check_quotes(text: str) -> str:
    out: list[str] = []
    i = 0
    n = len(text)
    in_quote: Optional[str] = None
    line_no = 1
    while i < n:
        ch = text[i]
        if ch == "\n":
            line_no += 1
        if in_quote is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                if text[i + 1] == "\n":
                    line_no += 1
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue
        if ch in ('"', "'"):
            in_quote = ch
            out.append(ch)
            i += 1
            continue
        if ch == "#":
            while i < n and text[i] != "\n":
                i += 1
            continue
        out.append(ch)
        i += 1
    if in_quote is not None:
        raise ValueError(f"Unclosed string literal ({in_quote}) in nftables ruleset")
    return "".join(out)


def check_nft_syntax(text_or_path: Union[str, Path], *, allow_snippet: bool = True) -> None:
    label, text = _read_text_or_path(text_or_path)
    stripped = _strip_nft_comments_and_check_quotes(text)
    if not stripped.strip():
        raise ValueError(f"Empty nftables ruleset: {label}")

    # Balance braces / parens / brackets
    stack: list[tuple[str, int]] = []
    pairs = {"{": "}", "(": ")", "[": "]"}
    closing = {v: k for k, v in pairs.items()}
    line_no = 1
    for ch in stripped:
        if ch == "\n":
            line_no += 1
        if ch in pairs:
            stack.append((ch, line_no))
        elif ch in closing:
            if not stack or stack[-1][0] != closing[ch]:
                raise ValueError(f"Mismatched '{ch}' at line {line_no} in {label}")
            stack.pop()
    if stack:
        opener, oline = stack[-1]
        raise ValueError(f"Unclosed '{opener}' from line {oline} in {label}")

    # Validate table declarations
    for m in re.finditer(r"(?m)^\s*table\s+(\S+)\s+(\S+)\s*\{", stripped):
        fam = m.group(1)
        if fam not in _NFT_FAMILIES:
            raise ValueError(f"Invalid nft table family {fam!r} in {label}")

    # Validate queue num ranges
    for m in re.finditer(r"\bqueue\s+num\s+(-?\d+)", stripped):
        qnum = int(m.group(1))
        if not (0 <= qnum <= 65535):
            raise ValueError(f"Invalid nfqueue num {qnum} in {label}")

    # Validate redirect ports
    for m in re.finditer(r"\bredirect\s+to\s+:(-?\d+)", stripped):
        port = int(m.group(1))
        if not (1 <= port <= 65535):
            raise ValueError(f"Invalid redirect port {port} in {label}")

    # Ensure recognizable nft content exists
    has_top_decl = bool(
        re.search(
            r"(?m)^\s*(table|chain|set|map|define|include|flush|add|delete|insert)\b",
            stripped,
        )
    )
    has_rule_kw = bool(
        re.search(
            r"\b(hook|queue|redirect|notrack|accept|drop|return|jump|goto|meta|iifname|oifname|daddr|saddr|dport|sport)\b",
            stripped,
        )
    )
    if not has_top_decl and not (allow_snippet and has_rule_kw):
        raise ValueError(f"Unrecognized nftables syntax in {label}")

    # Optional native check if `nft` binary happens to be installed
    nft_bin = shutil.which("nft")
    if nft_bin and has_top_decl:
        with tempfile.NamedTemporaryFile("w", suffix=".nft", delete=False, encoding="utf-8") as tf:
            tf.write(text)
            tmp_path = Path(tf.name)
        try:
            proc = subprocess.run(
                [nft_bin, "-c", "-f", str(tmp_path)],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if proc.returncode != 0 and "Operation not permitted" not in proc.stderr:
                raise ValueError(f"nft -c -f failed for {label}: {proc.stderr.strip()}")
        finally:
            tmp_path.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# UCI Parser & Shum UCI Validator
# ---------------------------------------------------------------------------

@dataclass
class UciSection:
    section_type: str
    name: Optional[str]
    options: dict[str, str] = field(default_factory=dict)
    lists: dict[str, list[str]] = field(default_factory=dict)


@dataclass
class UciConfig:
    package: Optional[str] = None
    sections: list[UciSection] = field(default_factory=list)

    def get_section(
        self, section_type: str, name: Optional[str] = None
    ) -> Optional[UciSection]:
        for sec in self.sections:
            if sec.section_type == section_type and (name is None or sec.name == name):
                return sec
        return None


def _tokenize_uci_line(line: str, line_no: int) -> list[str]:
    tokens: list[str] = []
    i = 0
    n = len(line)
    while i < n:
        while i < n and line[i].isspace():
            i += 1
        if i >= n or line[i] == "#":
            break
        if line[i] in ("'", '"'):
            quote = line[i]
            i += 1
            buf: list[str] = []
            closed = False
            while i < n:
                ch = line[i]
                if ch == "\\" and quote == '"' and i + 1 < n:
                    buf.append(line[i + 1])
                    i += 2
                    continue
                if ch == quote:
                    closed = True
                    i += 1
                    break
                buf.append(ch)
                i += 1
            if not closed:
                raise ValueError(f"Unclosed {quote} quote in UCI at line {line_no}")
            tokens.append("".join(buf))
        else:
            start = i
            while i < n and not line[i].isspace() and line[i] != "#":
                i += 1
            tokens.append(line[start:i])
    return tokens


def parse_uci_config(text_or_path: Union[str, Path]) -> UciConfig:
    label, text = _read_text_or_path(text_or_path)
    cfg = UciConfig()
    current: Optional[UciSection] = None

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        tokens = _tokenize_uci_line(raw_line, line_no)
        if not tokens:
            continue
        kw = tokens[0]
        if kw == "package":
            if len(tokens) != 2:
                raise ValueError(f"Invalid UCI package directive at line {line_no} in {label}")
            cfg.package = tokens[1]
        elif kw == "config":
            if len(tokens) not in (2, 3):
                raise ValueError(f"Invalid UCI config directive at line {line_no} in {label}")
            sec_name = tokens[2] if len(tokens) == 3 else None
            current = UciSection(section_type=tokens[1], name=sec_name)
            cfg.sections.append(current)
        elif kw == "option":
            if current is None or len(tokens) != 3:
                raise ValueError(f"Invalid UCI option directive at line {line_no} in {label}")
            current.options[tokens[1]] = tokens[2]
        elif kw == "list":
            if current is None or len(tokens) != 3:
                raise ValueError(f"Invalid UCI list directive at line {line_no} in {label}")
            current.lists.setdefault(tokens[1], []).append(tokens[2])
        else:
            raise ValueError(f"Unknown UCI keyword {kw!r} at line {line_no} in {label}")

    return cfg


_UCI_BOOLS = frozenset({"0", "1", "true", "false", "yes", "no", "on", "off"})
_GAME_FILTER_MODES = frozenset({"disabled", "all", "tcp", "udp"})
_IPSET_MODES = frozenset({"none", "loaded", "any"})


def validate_shum_uci(text_or_path: Union[str, Path]) -> list[str]:
    cfg = parse_uci_config(text_or_path)
    errors: list[str] = []

    main_sec = cfg.get_section("main", "global") or cfg.get_section("main")
    zapret_sec = cfg.get_section("zapret", "zapret") or cfg.get_section("zapret")
    tg_sec = cfg.get_section("tg_proxy", "tg_proxy") or cfg.get_section("tg_proxy")

    if main_sec is None:
        errors.append("Missing UCI section: config main 'global'")
    if zapret_sec is None:
        errors.append("Missing UCI section: config zapret 'zapret'")
    if tg_sec is None:
        errors.append("Missing UCI section: config tg_proxy 'tg_proxy'")

    def _check_bool(sec: Optional[UciSection], key: str) -> None:
        if sec and key in sec.options and sec.options[key].lower() not in _UCI_BOOLS:
            errors.append(f"Invalid boolean {key}={sec.options[key]!r}")

    def _check_port(sec: Optional[UciSection], key: str) -> None:
        if sec and key in sec.options:
            try:
                p = int(sec.options[key])
                if not (1 <= p <= 65535):
                    raise ValueError()
            except ValueError:
                errors.append(f"Invalid port {key}={sec.options[key]!r}")

    def _check_hex_mark(sec: Optional[UciSection], key: str) -> None:
        if sec and key in sec.options:
            val = sec.options[key]
            try:
                int(val, 16 if val.lower().startswith("0x") else 10)
            except ValueError:
                errors.append(f"Invalid fwmark {key}={val!r}")

    _check_bool(main_sec, "enabled")
    if zapret_sec:
        _check_bool(zapret_sec, "enabled")
        _check_port(zapret_sec, "qnum")
        _check_hex_mark(zapret_sec, "fwmark")
        if "game_filter" in zapret_sec.options:
            gf = zapret_sec.options["game_filter"]
            if gf not in _GAME_FILTER_MODES:
                errors.append(f"Invalid game_filter={gf!r}")
        if "ipset_mode" in zapret_sec.options:
            im = zapret_sec.options["ipset_mode"]
            if im not in _IPSET_MODES:
                errors.append(f"Invalid ipset_mode={im!r}")

    if tg_sec:
        _check_bool(tg_sec, "enabled")
        _check_bool(tg_sec, "transparent_enabled")
        _check_bool(tg_sec, "explicit_enabled")
        _check_port(tg_sec, "transparent_port")
        _check_port(tg_sec, "explicit_port")
        _check_hex_mark(tg_sec, "bypass_mark")
        for key in ("telegram_cidrs_v4", "telegram_cidrs_v6"):
            for cidr in tg_sec.lists.get(key, []):
                try:
                    ipaddress.ip_network(cidr, strict=False)
                except ValueError:
                    errors.append(f"Invalid CIDR {cidr!r} in {key}")

    return errors


# ---------------------------------------------------------------------------
# JSON / JS / Lua Syntax Helpers
# ---------------------------------------------------------------------------

def check_json_syntax(text_or_path: Union[str, Path]) -> Any:
    label, text = _read_text_or_path(text_or_path)
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in {label}: {exc}") from exc


def check_js_syntax(path_or_text: Union[str, Path]) -> None:
    node = shutil.which("node")
    if not node:
        raise RuntimeError("node binary not found in PATH; cannot validate JS syntax")

    label: Union[str, Path] = path_or_text
    if isinstance(path_or_text, Path):
        text = path_or_text.read_text(encoding="utf-8")
    elif "\n" not in path_or_text and len(path_or_text) < 260 and Path(path_or_text).is_file():
        label = Path(path_or_text)
        text = label.read_text(encoding="utf-8")
    else:
        text = path_or_text

    # LuCI compiles view files inside a function wrapper, so their top-level
    # `return view.extend(...)` is valid there but not in a standalone script.
    # Validate the same wrapped shape the LuCI loader uses.
    check_text = text
    wrapped = False
    if "'require view'" in text or '"require view"' in text:
        check_text = "(function(){\n" + text + "\n})();\n"
        wrapped = True

    # Node >= 22 with --experimental-detect-module silently accepts broken
    # ESM syntax when checking a .js file, so force .mjs for top-level
    # import/export snippets to get a real parse.
    suffix = ".js"
    if not wrapped and re.search(r"(?m)^\s*(import|export)\b", text):
        suffix = ".mjs"

    with tempfile.NamedTemporaryFile("w", suffix=suffix, delete=False, encoding="utf-8") as tf:
        tf.write(check_text)
        check_path = Path(tf.name)
    try:
        proc = subprocess.run([node, "--check", str(check_path)], capture_output=True, text=True, timeout=15)
        if proc.returncode != 0:
            raise ValueError(f"JavaScript syntax error in {label}: {(proc.stderr or proc.stdout).strip()}")
    finally:
        check_path.unlink(missing_ok=True)


def _match_lua_long_bracket(text: str, pos: int) -> Optional[int]:
    """If ``text[pos:]`` starts with ``[=*[``, return the number of ``=`` signs."""
    if pos >= len(text) or text[pos] != "[":
        return None
    j = pos + 1
    while j < len(text) and text[j] == "=":
        j += 1
    if j < len(text) and text[j] == "[":
        return j - (pos + 1)
    return None


def _find_lua_long_close(text: str, pos: int, eq_count: int) -> int:
    closing = "]" + ("=" * eq_count) + "]"
    idx = text.find(closing, pos)
    if idx == -1:
        return -1
    return idx + len(closing)


def _tokenize_lua(text: str, label: str) -> list[tuple[str, str, int]]:
    """Lex Lua 5.x source into (kind, value, line_no) tokens while validating strings/comments."""
    tokens: list[tuple[str, str, int]] = []
    i = 0
    n = len(text)
    line_no = 1

    # Skip optional shebang
    if text.startswith("#!"):
        nl = text.find("\n")
        if nl == -1:
            return tokens
        i = nl + 1
        line_no += 1

    while i < n:
        ch = text[i]
        if ch == "\n":
            line_no += 1
            i += 1
            continue
        if ch.isspace():
            i += 1
            continue

        # Comments (-- or --[=[...]=])
        if text.startswith("--", i):
            eqs = _match_lua_long_bracket(text, i + 2)
            if eqs is not None:
                start_line = line_no
                end_pos = _find_lua_long_close(text, i + 4 + eqs, eqs)
                if end_pos == -1:
                    raise ValueError(f"Unclosed Lua long comment starting at line {start_line} in {label}")
                line_no += text[i:end_pos].count("\n")
                i = end_pos
            else:
                nl = text.find("\n", i)
                i = n if nl == -1 else nl
            continue

        # Long string [=[...]=]
        eqs = _match_lua_long_bracket(text, i)
        if eqs is not None:
            start_line = line_no
            end_pos = _find_lua_long_close(text, i + 2 + eqs, eqs)
            if end_pos == -1:
                raise ValueError(f"Unclosed Lua long string starting at line {start_line} in {label}")
            line_no += text[i:end_pos].count("\n")
            tokens.append(("STRING", text[i:end_pos], start_line))
            i = end_pos
            continue

        # Short strings '...' or "..."
        if ch in ("'", '"'):
            quote = ch
            start_line = line_no
            i += 1
            closed = False
            while i < n:
                c = text[i]
                if c == "\\":
                    if i + 1 < n and text[i + 1] == "z":
                        i += 2
                        while i < n and text[i].isspace():
                            if text[i] == "\n":
                                line_no += 1
                            i += 1
                        continue
                    if i + 1 < n:
                        if text[i + 1] == "\n":
                            line_no += 1
                        i += 2
                        continue
                    break
                if c == "\n":
                    raise ValueError(f"Unclosed Lua string literal at line {start_line} in {label}")
                if c == quote:
                    closed = True
                    i += 1
                    break
                i += 1
            if not closed:
                raise ValueError(f"Unclosed Lua string literal at line {start_line} in {label}")
            tokens.append(("STRING", quote, start_line))
            continue

        # Identifiers / keywords
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] == "_"):
                j += 1
            ident = text[i:j]
            tokens.append(("IDENT", ident, line_no))
            i = j
            continue

        # Numbers
        if ch.isdigit() or (ch == "." and i + 1 < n and text[i + 1].isdigit()):
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] in "._"):
                if text[j] in ("e", "E", "p", "P") and j + 1 < n and text[j + 1] in ("+", "-"):
                    j += 2
                    continue
                j += 1
            tokens.append(("NUMBER", text[i:j], line_no))
            i = j
            continue

        # Multi-char punctuation
        if text[i : i + 3] == "...":
            tokens.append(("SYM", "...", line_no))
            i += 3
            continue
        if text[i : i + 2] in ("==", "~=", "<=", ">=", "::", "//", ".."):
            tokens.append(("SYM", text[i : i + 2], line_no))
            i += 2
            continue

        tokens.append(("SYM", ch, line_no))
        i += 1

    return tokens


def check_lua_syntax(path_or_text: Union[str, Path]) -> None:
    label, text = _read_text_or_path(path_or_text)
    if not text.strip():
        raise ValueError(f"Empty Lua source in {label}")

    luac = shutil.which("luac") or shutil.which("luajit")
    if luac:
        tmp_path: Optional[Path] = None
        if isinstance(path_or_text, Path):
            target = path_or_text
        elif "\n" not in path_or_text and len(path_or_text) < 260 and Path(path_or_text).is_file():
            target = Path(path_or_text)
        else:
            with tempfile.NamedTemporaryFile("w", suffix=".lua", delete=False, encoding="utf-8") as tf:
                tf.write(text)
                tmp_path = Path(tf.name)
            target = tmp_path
        try:
            args = [luac, "-p", str(target)] if Path(luac).stem.startswith("luac") else [luac, "-bl", str(target), os.devnull]
            proc = subprocess.run(args, capture_output=True, text=True, timeout=15)
            if proc.returncode != 0:
                raise ValueError(f"Lua syntax error in {label}: {(proc.stderr or proc.stdout).strip()}")
            return
        finally:
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)

    # Pure-Python Lua 5.x lexical + structural block validator
    tokens = _tokenize_lua(text, label)
    delims: list[tuple[str, int]] = []
    blocks: list[tuple[str, int]] = []
    delim_pairs = {"(": ")", "[": "]", "{": "}"}
    delim_close = {v: k for k, v in delim_pairs.items()}

    for idx, (kind, val, line_no) in enumerate(tokens):
        if kind == "SYM":
            if val in delim_pairs:
                delims.append((val, line_no))
            elif val in delim_close:
                if not delims or delims[-1][0] != delim_close[val]:
                    raise ValueError(f"Unmatched {val!r} at line {line_no} in {label}")
                delims.pop()
        elif kind == "IDENT":
            # Member access like obj.end or obj:function is not a block keyword
            prev_sym = tokens[idx - 1][1] if idx > 0 and tokens[idx - 1][0] == "SYM" else ""
            if prev_sym in (".", ":"):
                continue
            if val in ("function", "if", "for", "while", "repeat"):
                blocks.append((val, line_no))
            elif val == "do":
                # `do` closes header of `for`/`while` (does NOT push a second block),
                # otherwise it's a standalone `do ... end` block.
                if not blocks or blocks[-1][0] not in ("for", "while"):
                    blocks.append(("do", line_no))
            elif val == "then":
                # `if ... then` or `elseif ... then`
                if not blocks or blocks[-1][0] != "if":
                    raise ValueError(f"Unexpected 'then' without 'if' at line {line_no} in {label}")
                if idx > 0 and tokens[idx - 1][1] in ("if", "elseif"):
                    raise ValueError(f"Empty condition before 'then' at line {line_no} in {label}")
            elif val == "elseif":
                if not blocks or blocks[-1][0] != "if":
                    raise ValueError(f"Unexpected 'elseif' outside 'if' at line {line_no} in {label}")
            elif val == "else":
                if not blocks or blocks[-1][0] != "if":
                    raise ValueError(f"Unexpected 'else' outside 'if' at line {line_no} in {label}")
            elif val == "end":
                if not blocks:
                    raise ValueError(f"Unexpected 'end' at line {line_no} in {label}")
                top_kw, top_line = blocks.pop()
                if top_kw == "repeat":
                    raise ValueError(
                        f"Expected 'until' for 'repeat' at line {top_line}, got 'end' at line {line_no} in {label}"
                    )
            elif val == "until":
                if not blocks or blocks[-1][0] != "repeat":
                    raise ValueError(f"Unexpected 'until' without 'repeat' at line {line_no} in {label}")
                blocks.pop()

    if delims:
        sym, lno = delims[-1]
        raise ValueError(f"Unclosed {sym!r} from line {lno} in {label}")
    if blocks:
        kw, lno = blocks[-1]
        raise ValueError(f"Unclosed Lua '{kw}' block from line {lno} in {label}")
