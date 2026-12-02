"""Router safety harness for live OpenWrt (Cudy WR3000S) verification.

Provides:
- ``RouterConfig``: Connection parameters.
- ``SSHTransport``: Protocol allowing deterministic mock testing without touching ``192.168.1.1``.
- ``ParamikoSSHTransport``: Real SSH + SFTP (with base64 shell fallback if SFTP is absent on Dropbear).
- ``RouterSnapshot`` & ``RouterSession``: Mandatory atomic snapshot + idempotent verified rollback
  (``fw4 check``, ``nft list tables``, SSH health check) and ``safe_transaction()`` context manager.
"""

from __future__ import annotations

import base64
import datetime
import json
import shlex
import stat
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Iterator, Optional, Protocol, runtime_checkable

if TYPE_CHECKING:
    import paramiko


class RouterSafetyError(RuntimeError):
    """Raised when a router safety invariant or rollback verification fails."""


@dataclass
class RouterConfig:
    host: str = "192.168.1.1"
    port: int = 22
    username: str = "root"
    password: str = ""
    timeout_s: float = 10.0


@runtime_checkable
class SSHTransport(Protocol):
    def connect(
        self,
        host: str,
        port: int,
        username: str,
        password: str,
        timeout: float = 10.0,
    ) -> None: ...

    def close(self) -> None: ...

    def exec_command(self, cmd: str, timeout: float = 30.0) -> tuple[int, str, str]: ...

    def read_bytes(self, remote_path: str) -> bytes: ...

    def write_bytes(self, remote_path: str, data: bytes, mode: int = 0o644) -> None: ...

    def exists(self, remote_path: str) -> bool: ...

    def list_dir(self, remote_path: str) -> list[str]: ...

    def remove_file(self, remote_path: str) -> None: ...

    def mkdir_p(self, remote_path: str) -> None: ...


class ParamikoSSHTransport:
    """Real Paramiko SSH + SFTP transport with base64 fallback for Dropbear routers."""

    def __init__(self) -> None:
        self._client: Optional[paramiko.SSHClient] = None
        self._sftp: Optional[paramiko.SFTPClient] = None
        self._sftp_unavailable = False

    def connect(
        self,
        host: str,
        port: int,
        username: str,
        password: str,
        timeout: float = 10.0,
    ) -> None:
        import paramiko

        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect(
            hostname=host,
            port=port,
            username=username,
            password=password,
            timeout=timeout,
            banner_timeout=timeout,
            auth_timeout=timeout,
            look_for_keys=True,
            allow_agent=True,
        )
        self._client = client
        try:
            self._sftp = client.open_sftp()
            self._sftp_unavailable = False
        except paramiko.SSHException:
            self._sftp = None
            self._sftp_unavailable = True

    def close(self) -> None:
        if self._sftp is not None:
            try:
                self._sftp.close()
            except Exception:
                pass
            self._sftp = None
        if self._client is not None:
            try:
                self._client.close()
            except Exception:
                pass
            self._client = None

    def _require_client(self) -> paramiko.SSHClient:
        if self._client is None:
            raise RouterSafetyError("SSH transport is not connected")
        return self._client

    def exec_command(self, cmd: str, timeout: float = 30.0) -> tuple[int, str, str]:
        client = self._require_client()
        _stdin, stdout, stderr = client.exec_command(cmd, timeout=timeout)
        rc = stdout.channel.recv_exit_status()
        out = stdout.read().decode("utf-8", errors="replace")
        err = stderr.read().decode("utf-8", errors="replace")
        return rc, out, err

    def read_bytes(self, remote_path: str) -> bytes:
        if self._sftp is not None and not self._sftp_unavailable:
            with self._sftp.open(remote_path, "rb") as f:
                return f.read()
        client = self._require_client()
        _stdin, stdout, stderr = client.exec_command(f"cat {shlex.quote(remote_path)}", timeout=30.0)
        rc = stdout.channel.recv_exit_status()
        data = stdout.read()
        err = stderr.read().decode("utf-8", errors="replace")
        if rc != 0:
            raise FileNotFoundError(f"Remote read failed for {remote_path}: {err.strip()}")
        return data

    def write_bytes(self, remote_path: str, data: bytes, mode: int = 0o644) -> None:
        parent = str(Path(remote_path).parent).replace("\\", "/")
        if parent and parent != "/":
            self.mkdir_p(parent)
        if self._sftp is not None and not self._sftp_unavailable:
            with self._sftp.open(remote_path, "wb") as f:
                f.write(data)
            self._sftp.chmod(remote_path, mode)
            return
        client = self._require_client()
        stdin, stdout, stderr = client.exec_command(
            f"cat > {shlex.quote(remote_path)} && chmod {mode:o} {shlex.quote(remote_path)}",
            timeout=60.0,
        )
        stdin.write(data)
        stdin.flush()
        stdin.channel.shutdown_write()
        rc = stdout.channel.recv_exit_status()
        err = stderr.read().decode("utf-8", errors="replace")
        if rc != 0:
            raise OSError(f"Remote write failed for {remote_path}: {err.strip()}")

    def exists(self, remote_path: str) -> bool:
        if self._sftp is not None and not self._sftp_unavailable:
            try:
                self._sftp.stat(remote_path)
                return True
            except FileNotFoundError:
                return False
            except OSError:
                return False
        rc, _out, _err = self.exec_command(f"test -e {shlex.quote(remote_path)}")
        return rc == 0

    def list_dir(self, remote_path: str) -> list[str]:
        if self._sftp is not None and not self._sftp_unavailable:
            try:
                attrs = self._sftp.listdir_attr(remote_path)
                return sorted(
                    a.filename
                    for a in attrs
                    if a.st_mode is None or not stat.S_ISDIR(a.st_mode)
                )
            except FileNotFoundError:
                return []
        rc, out, _err = self.exec_command(
            f"if [ -d {shlex.quote(remote_path)} ]; then find {shlex.quote(remote_path)} -maxdepth 1 -type f -exec basename {{}} \\;; fi"
        )
        if rc != 0:
            return []
        return sorted(line.strip() for line in out.splitlines() if line.strip())

    def remove_file(self, remote_path: str) -> None:
        if self._sftp is not None and not self._sftp_unavailable:
            try:
                self._sftp.remove(remote_path)
                return
            except FileNotFoundError:
                return
        self.exec_command(f"rm -f {shlex.quote(remote_path)}")

    def mkdir_p(self, remote_path: str) -> None:
        if self._sftp is not None and not self._sftp_unavailable:
            parts = remote_path.strip("/").split("/")
            cur = ""
            for part in parts:
                cur += f"/{part}"
                try:
                    self._sftp.stat(cur)
                except OSError:
                    try:
                        self._sftp.mkdir(cur)
                    except OSError:
                        pass
            return
        self.exec_command(f"mkdir -p {shlex.quote(remote_path)}")


@dataclass
class RouterSnapshot:
    timestamp: str
    remote_backup_dir: str
    local_backup_dir: Optional[Path]
    files: dict[str, Optional[bytes]] = field(default_factory=dict)
    nft_ruleset: str = ""
    installed_packages_before: set[str] = field(default_factory=set)
    shum_init_existed_before: bool = False
    tracked_temp_paths: list[str] = field(default_factory=list)
    tracked_packages: list[str] = field(default_factory=list)
    restored: bool = False


class RouterSession:
    """Managed SSH session with mandatory pre-mutation snapshot and verified rollback."""

    CORE_FILES = (
        "/etc/config/firewall",
        "/etc/apk/world",
        "/etc/config/shum",
    )
    NFTABLES_D = "/etc/nftables.d"

    def __init__(
        self,
        cfg: RouterConfig,
        *,
        transport: Optional[SSHTransport] = None,
        local_backup_root: Optional[Path] = None,
        allow_live: bool = False,
    ) -> None:
        self.cfg = cfg
        self.allow_live = allow_live
        self._owns_transport = transport is None
        self.transport: SSHTransport = transport if transport is not None else ParamikoSSHTransport()
        self.local_backup_root = local_backup_root
        self._connected = False
        self._active_snapshot: Optional[RouterSnapshot] = None

    def connect(self) -> "RouterSession":
        if self._owns_transport and not self.allow_live:
            raise RouterSafetyError(
                f"Refusing live SSH connection to {self.cfg.host}:{self.cfg.port} "
                "without explicit allow_live=True (--mode live)"
            )
        if not self._connected:
            self.transport.connect(
                self.cfg.host,
                self.cfg.port,
                self.cfg.username,
                self.cfg.password,
                timeout=self.cfg.timeout_s,
            )
            self._connected = True
        return self

    def close(self) -> None:
        if self._connected:
            self.transport.close()
            self._connected = False

    def __enter__(self) -> "RouterSession":
        return self.connect()

    def __exit__(self, *args: object) -> None:
        self.close()

    def exec(self, cmd: str, *, timeout: float = 30.0, check: bool = False) -> tuple[int, str, str]:
        if not self._connected:
            self.connect()
        rc, out, err = self.transport.exec_command(cmd, timeout=timeout)
        if check and rc != 0:
            raise RouterSafetyError(f"Remote command failed (rc={rc}): {cmd}\nstderr: {err}")
        return rc, out, err

    def track_temp_path(self, remote_path: str) -> None:
        if self._active_snapshot is not None and remote_path not in self._active_snapshot.tracked_temp_paths:
            self._active_snapshot.tracked_temp_paths.append(remote_path)

    def track_package(self, pkg_name: str) -> None:
        if self._active_snapshot is not None and pkg_name not in self._active_snapshot.tracked_packages:
            self._active_snapshot.tracked_packages.append(pkg_name)

    def _query_installed_packages(self) -> set[str]:
        rc, out, _ = self.exec(
            "if command -v apk >/dev/null 2>&1; then apk info 2>/dev/null; "
            "elif command -v opkg >/dev/null 2>&1; then opkg list-installed 2>/dev/null; fi"
        )
        if rc != 0 or not out.strip():
            rc_fb, out_fb, _ = self.exec(
                "if command -v apk >/dev/null 2>&1; then apk list --installed 2>/dev/null; fi"
            )
            if rc_fb == 0 and out_fb.strip():
                rc, out = rc_fb, out_fb
        pkgs: set[str] = set()
        if rc == 0 and out.strip():
            for line in out.splitlines():
                line = line.strip()
                if not line:
                    continue
                # `opkg list-installed` -> `name - version`; `apk info` -> `name`; `apk list --installed` -> `name-ver ...`
                if " - " in line:
                    pkgs.add(line.split(" - ", 1)[0].strip())
                else:
                    pkgs.add(line.split()[0].strip())
        elif self.transport.exists("/etc/apk/world"):
            world = self.transport.read_bytes("/etc/apk/world").decode("utf-8", errors="replace")
            for line in world.splitlines():
                line = line.strip()
                if line:
                    pkgs.add(line)
        return pkgs

    def snapshot(self) -> RouterSnapshot:
        if not self._connected:
            self.connect()

        ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        remote_dir = f"/tmp/shum_e2e_backup_{ts}"
        self.transport.mkdir_p(remote_dir)
        self.transport.mkdir_p(f"{remote_dir}/nftables.d")

        local_dir: Optional[Path] = None
        if self.local_backup_root is not None:
            local_dir = self.local_backup_root / f"backup_{ts}"
            local_dir.mkdir(parents=True, exist_ok=True)
            (local_dir / "nftables.d").mkdir(parents=True, exist_ok=True)

        files: dict[str, Optional[bytes]] = {}
        for rpath in self.CORE_FILES:
            if self.transport.exists(rpath):
                data = self.transport.read_bytes(rpath)
                files[rpath] = data
                bname = Path(rpath).name
                self.transport.write_bytes(f"{remote_dir}/{bname}", data)
                if local_dir is not None:
                    (local_dir / bname).write_bytes(data)
            else:
                files[rpath] = None

        if self.transport.exists(self.NFTABLES_D):
            for fname in self.transport.list_dir(self.NFTABLES_D):
                rpath = f"{self.NFTABLES_D}/{fname}"
                data = self.transport.read_bytes(rpath)
                files[rpath] = data
                self.transport.write_bytes(f"{remote_dir}/nftables.d/{fname}", data)
                if local_dir is not None:
                    (local_dir / "nftables.d" / fname).write_bytes(data)

        rc, ruleset, err = self.exec("nft list ruleset")
        if rc != 0:
            raise RouterSafetyError(f"Failed to capture nft list ruleset during snapshot: {err}")
        self.transport.write_bytes(f"{remote_dir}/nft_ruleset.txt", ruleset.encode("utf-8"))
        if local_dir is not None:
            (local_dir / "nft_ruleset.txt").write_text(ruleset, encoding="utf-8")

        installed = self._query_installed_packages()
        shum_existed = self.transport.exists("/etc/init.d/shum")

        snap = RouterSnapshot(
            timestamp=ts,
            remote_backup_dir=remote_dir,
            local_backup_dir=local_dir,
            files=files,
            nft_ruleset=ruleset,
            installed_packages_before=installed,
            shum_init_existed_before=shum_existed,
        )
        if local_dir is not None:
            meta = {
                "timestamp": ts,
                "remote_backup_dir": remote_dir,
                "files": sorted(files.keys()),
                "installed_packages_count": len(installed),
                "shum_init_existed_before": shum_existed,
            }
            (local_dir / "snapshot_meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")

        self._active_snapshot = snap
        return snap

    def restore(self, snap: RouterSnapshot) -> None:
        """Idempotently restore router state to ``snap`` and verify firewall & SSH health."""
        if not self._connected:
            self.connect()

        # 1. Stop newly introduced shum service / daemons
        if not snap.shum_init_existed_before:
            self.exec(
                "if [ -x /etc/init.d/shum ]; then /etc/init.d/shum stop >/dev/null 2>&1 || true; "
                "/etc/init.d/shum disable >/dev/null 2>&1 || true; fi; "
                "killall shumd nfqws2 2>/dev/null || true"
            )

        # 2. Remove newly created /etc/nftables.d/* files and tracked temporary paths
        if self.transport.exists(self.NFTABLES_D):
            for fname in self.transport.list_dir(self.NFTABLES_D):
                rpath = f"{self.NFTABLES_D}/{fname}"
                if rpath not in snap.files:
                    self.transport.remove_file(rpath)

        for tpath in snap.tracked_temp_paths:
            if self.transport.exists(tpath):
                self.exec(f"rm -rf {shlex.quote(tpath)}")

        # 3. Remove newly installed packages and verify removal
        current_pkgs = self._query_installed_packages()
        tracked_new = set(snap.tracked_packages) - snap.installed_packages_before
        new_pkgs = sorted((current_pkgs - snap.installed_packages_before) | (tracked_new & current_pkgs))
        if new_pkgs:
            quoted_pkgs = " ".join(shlex.quote(p) for p in new_pkgs)
            rc, out, err = self.exec(
                f"if command -v apk >/dev/null 2>&1; then apk del {quoted_pkgs}; "
                f"elif command -v opkg >/dev/null 2>&1; then opkg remove {quoted_pkgs}; fi"
            )
            if rc != 0:
                raise RouterSafetyError(
                    f"Failed to remove newly installed packages {new_pkgs} during restore (rc={rc}): {out}\n{err}"
                )
            remaining_pkgs = self._query_installed_packages()
            still_installed = sorted(
                (remaining_pkgs - snap.installed_packages_before) | (tracked_new & remaining_pkgs)
            )
            if still_installed:
                raise RouterSafetyError(
                    f"Newly installed packages remain after removal during restore: {still_installed}"
                )

        # 4. Restore exact file bytes (or remove newly created core files)
        for rpath, content in snap.files.items():
            if content is None:
                if self.transport.exists(rpath):
                    self.transport.remove_file(rpath)
            else:
                self.transport.write_bytes(rpath, content)

        # 5. Validate firewall BEFORE reload
        rc, out, err = self.exec("fw4 check")
        if rc != 0:
            raise RouterSafetyError(f"fw4 check failed during restore: {out}\n{err}")

        rc, out, err = self.exec("/etc/init.d/firewall reload")
        if rc != 0:
            raise RouterSafetyError(f"firewall reload failed during restore: {out}\n{err}")

        # 6. Verify SSH health + fw4 check + inet fw4 table active
        rc, out, err = self.exec("echo SHUM_SSH_OK")
        if rc != 0 or "SHUM_SSH_OK" not in out:
            raise RouterSafetyError(f"SSH health check failed after restore: rc={rc} err={err}")

        rc, out, err = self.exec("fw4 check")
        if rc != 0:
            raise RouterSafetyError(f"Post-restore fw4 check failed: {out}\n{err}")

        rc, tables, err = self.exec("nft list tables")
        if rc != 0 or "inet fw4" not in tables:
            raise RouterSafetyError(f"Post-restore 'nft list tables' missing 'inet fw4': {tables}\n{err}")

        snap.restored = True

    @contextmanager
    def safe_transaction(self) -> Iterator[RouterSnapshot]:
        snap = self.snapshot()
        try:
            yield snap
        finally:
            self.restore(snap)
