"""Core E2E test framework: contracts, context, assertions, coverage auditor."""

from __future__ import annotations

import importlib.util
import os
import re
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional, Sequence, Union

from . import artifacts as _artifacts_mod
from .mocks import MockFactory
from .router_safety import RouterConfig, RouterSafetyError, RouterSession

CANONICAL_FEATURES: tuple[str, ...] = tuple(f"F{i}" for i in range(1, 18))
SPECIAL_FEATURES: frozenset[str] = frozenset({"INFRA", "PAIRWISE", "SCENARIO"})
VALID_MODES: frozenset[str] = frozenset({"self-test", "offline", "live"})


def normalize_feature(value: str) -> str:
    raw = value.strip().upper()
    if raw in SPECIAL_FEATURES:
        return raw
    m = re.fullmatch(r"F?0*(\d{1,2})", raw)
    if m:
        num = int(m.group(1))
        if 1 <= num <= 17:
            return f"F{num}"
    raise ValueError(
        f"Invalid feature identifier {value!r}; expected F1..F17, INFRA, PAIRWISE, or SCENARIO"
    )


class TestFailure(AssertionError):
    """Explicit test assertion failure."""


class MissingImplementationError(TestFailure):
    """Raised in offline/live modes when required implementation artifacts are absent.

    Never converts into a skip or pass; always fails the test with status ``MISSING_IMPL``.
    """


class TestSkipped(TestFailure):
    """Raised when the host environment cannot exercise a required path.

    Used for environment restrictions (for example an OS policy that blocks
    IPv6 loopback) so the suite can report ``SKIP`` instead of a misleading
    failure.  The covered behavior must still be verified on a suitable host.
    """


@dataclass
class TestCase:
    id: str
    tier: int
    feature: str
    mode: str
    title: str
    fn: Callable[["TestContext"], None]
    suite: str = ""
    tags: tuple[str, ...] = ()
    timeout_s: float = 60.0

    def __post_init__(self) -> None:
        self.feature = normalize_feature(self.feature)
        if self.tier not in (0, 1, 2, 3, 4):
            raise ValueError(f"Test {self.id}: tier must be 0..4, got {self.tier}")
        if self.mode not in VALID_MODES:
            raise ValueError(f"Test {self.id}: mode must be one of {sorted(VALID_MODES)}, got {self.mode!r}")


@dataclass
class TestResult:
    id: str
    tier: int
    feature: str
    mode: str
    suite: str
    title: str
    status: str  # PASS | FAIL | MISSING_IMPL | ERROR
    duration_ms: float
    error: Optional[str] = None
    error_type: Optional[str] = None
    traceback: Optional[str] = None


@dataclass
class CommandResult:
    args: list[str]
    returncode: int
    stdout: str
    stderr: str
    duration_ms: float
    timed_out: bool = False


@dataclass
class CoverageReport:
    passed: bool
    deficits: list[str]
    per_feature: dict[str, dict[int, int]]
    tier0_count: int
    tier3_count: int
    tier4_count: int
    thresholds: dict[str, int] = field(default_factory=dict)


class ArtifactHelper:
    """Facade over ``tests.e2e.lib.artifacts`` exposed via ``TestContext.artifacts``."""

    inspect_elf = staticmethod(_artifacts_mod.inspect_elf)
    assert_aarch64_musl_or_static = staticmethod(_artifacts_mod.assert_aarch64_musl_or_static)
    inspect_ipk = staticmethod(_artifacts_mod.inspect_ipk)
    inspect_apk = staticmethod(_artifacts_mod.inspect_apk)
    check_nft_syntax = staticmethod(_artifacts_mod.check_nft_syntax)
    parse_uci_config = staticmethod(_artifacts_mod.parse_uci_config)
    validate_shum_uci = staticmethod(_artifacts_mod.validate_shum_uci)
    check_json_syntax = staticmethod(_artifacts_mod.check_json_syntax)
    check_js_syntax = staticmethod(_artifacts_mod.check_js_syntax)
    check_lua_syntax = staticmethod(_artifacts_mod.check_lua_syntax)


class TestContext:
    """Isolated execution context passed to every ``TestCase.fn(ctx)``."""

    def __init__(
        self,
        *,
        repo_root: Path,
        dist_dir: Path,
        router_cfg: RouterConfig,
        mode: str,
    ) -> None:
        self.repo_root = Path(repo_root).resolve()
        self.dist_dir = Path(dist_dir).resolve()
        self.router_cfg = router_cfg
        self.mode = mode
        self.artifacts = ArtifactHelper()
        self.mocks = MockFactory()
        self._tmp_handle: Optional[tempfile.TemporaryDirectory[str]] = None
        self.tmp_dir: Path = Path(".")
        self._cleanups: list[Callable[[], Any]] = []
        self._router_sessions: list[RouterSession] = []

    def __enter__(self) -> "TestContext":
        temp_root = self.repo_root / "target" / "e2e-tmp"
        temp_root.mkdir(parents=True, exist_ok=True)
        self._tmp_handle = tempfile.TemporaryDirectory(prefix="shum_e2e_ctx_", dir=temp_root)
        self.tmp_dir = Path(self._tmp_handle.name)
        return self

    def __exit__(self, *args: Any) -> None:
        # LIFO user cleanups
        while self._cleanups:
            cb = self._cleanups.pop()
            try:
                cb()
            except Exception:
                pass
        # Stop any started mock servers
        self.mocks.stop_all()
        # Close any opened router sessions
        while self._router_sessions:
            sess = self._router_sessions.pop()
            try:
                sess.close()
            except Exception:
                pass
        # Keep failing-run artifacts on demand for diagnosis.
        if self._tmp_handle is not None:
            if os.environ.get("SHUM_E2E_KEEP_TMP") == "1":
                self._tmp_handle._finalizer.detach()
            else:
                try:
                    self._tmp_handle.cleanup()
                except Exception:
                    pass
            self._tmp_handle = None

    def add_cleanup(self, fn: Callable[[], Any]) -> None:
        self._cleanups.append(fn)

    def has_playwright(self) -> bool:
        return importlib.util.find_spec("playwright") is not None

    def _resolve_repo_path(self, path_or_rel: Union[str, Path]) -> Path:
        p = Path(path_or_rel)
        if p.is_absolute():
            return p
        return self.repo_root / p

    def require_file(self, path_or_rel: Union[str, Path], description: str = "") -> Path:
        p = self._resolve_repo_path(path_or_rel)
        if not p.is_file():
            label = f" ({description})" if description else ""
            raise MissingImplementationError(f"Required file missing{label}: {p}")
        return p

    def require_dir(self, path_or_rel: Union[str, Path], description: str = "") -> Path:
        p = self._resolve_repo_path(path_or_rel)
        if not p.is_dir():
            label = f" ({description})" if description else ""
            raise MissingImplementationError(f"Required directory missing{label}: {p}")
        return p

    def require_glob(
        self,
        base_dir: Union[str, Path],
        pattern: str,
        description: str = "",
    ) -> list[Path]:
        base = self._resolve_repo_path(base_dir)
        if not base.is_dir():
            label = f" ({description})" if description else ""
            raise MissingImplementationError(f"Required directory missing for glob {pattern!r}{label}: {base}")
        matches = sorted(p for p in base.glob(pattern) if p.exists())
        if not matches:
            label = f" ({description})" if description else ""
            raise MissingImplementationError(f"No files matching {pattern!r} in {base}{label}")
        return matches

    def find_binary(self, name: str) -> Path:
        candidates: list[Path] = []
        names = [name]
        if os.name == "nt" and not name.endswith(".exe"):
            names.append(f"{name}.exe")

        search_dirs = [
            self.dist_dir,
            self.dist_dir / "bin",
            self.repo_root / "dist",
            self.repo_root / "dist" / "bin",
            self.repo_root / "target" / "aarch64-unknown-linux-musl" / "release",
            self.repo_root / "target" / "aarch64-unknown-linux-musl" / "debug",
            self.repo_root / "target" / "release",
            self.repo_root / "target" / "debug",
        ]
        for sdir in search_dirs:
            for cand_name in names:
                cand = sdir / cand_name
                candidates.append(cand)
                if cand.is_file():
                    return cand

        raise MissingImplementationError(
            f"Binary {name!r} not found in any expected build/dist location: "
            + ", ".join(str(d) for d in search_dirs)
        )

    def find_package(self, kind: str, *, pattern: Optional[str] = None) -> Path:
        ext = kind.lower().lstrip(".")
        if ext not in ("apk", "ipk"):
            raise ValueError(f"Unsupported package kind {kind!r}; expected 'apk' or 'ipk'")
        glob_pat = pattern or f"*.{ext}"
        search_dirs = [self.dist_dir, self.repo_root / "dist"]
        for sdir in search_dirs:
            if sdir.is_dir():
                matches = sorted(sdir.rglob(glob_pat))
                if matches:
                    return matches[0]
        raise MissingImplementationError(
            f"No .{ext} package matching {glob_pat!r} found under {self.dist_dir}"
        )

    def run_cmd(
        self,
        args: Sequence[Union[str, Path]],
        *,
        cwd: Optional[Union[str, Path]] = None,
        env: Optional[dict[str, str]] = None,
        input_text: Optional[str] = None,
        timeout: float = 30.0,
        check: bool = False,
    ) -> CommandResult:
        str_args = [str(a) for a in args]
        run_cwd = str(self._resolve_repo_path(cwd)) if cwd is not None else str(self.repo_root)
        run_env = os.environ.copy()
        if env:
            run_env.update(env)

        t0 = time.perf_counter()
        timed_out = False
        try:
            proc = subprocess.run(
                str_args,
                cwd=run_cwd,
                env=run_env,
                input=input_text,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
            )
            rc = proc.returncode
            stdout = proc.stdout
            stderr = proc.stderr
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            rc = -1
            stdout = (exc.stdout or b"").decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            stderr = (exc.stderr or b"").decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        res = CommandResult(
            args=str_args,
            returncode=rc,
            stdout=stdout,
            stderr=stderr,
            duration_ms=elapsed_ms,
            timed_out=timed_out,
        )
        if check and (timed_out or rc != 0):
            raise TestFailure(
                f"Command failed (rc={rc}, timed_out={timed_out}): {str_args}\n"
                f"stdout:\n{stdout}\nstderr:\n{stderr}"
            )
        return res

    def get_router_session(self, *, local_backup_root: Optional[Path] = None) -> RouterSession:
        if self.mode != "live":
            raise RouterSafetyError(
                f"Router access is strictly forbidden in mode={self.mode!r}; only allowed in 'live' mode"
            )
        broot = local_backup_root or (self.tmp_dir / "router_backups")
        sess = RouterSession(
            self.router_cfg,
            local_backup_root=broot,
            allow_live=True,
        )
        self._router_sessions.append(sess)
        return sess


# ---------------------------------------------------------------------------
# Assertion Helpers
# ---------------------------------------------------------------------------

def assert_true(cond: Any, msg: str = "") -> None:
    if not cond:
        raise TestFailure(msg or f"Expected truthy condition, got {cond!r}")


def assert_false(cond: Any, msg: str = "") -> None:
    if cond:
        raise TestFailure(msg or f"Expected falsy condition, got {cond!r}")


def assert_eq(actual: Any, expected: Any, msg: str = "") -> None:
    if actual != expected:
        prefix = f"{msg}: " if msg else ""
        raise TestFailure(f"{prefix}expected {expected!r}, got {actual!r}")


def assert_ne(actual: Any, unexpected: Any, msg: str = "") -> None:
    if actual == unexpected:
        prefix = f"{msg}: " if msg else ""
        raise TestFailure(f"{prefix}expected value != {unexpected!r}")


def assert_in(member: Any, container: Any, msg: str = "") -> None:
    if member not in container:
        prefix = f"{msg}: " if msg else ""
        raise TestFailure(f"{prefix}{member!r} not found in {container!r}")


def assert_not_in(member: Any, container: Any, msg: str = "") -> None:
    if member in container:
        prefix = f"{msg}: " if msg else ""
        raise TestFailure(f"{prefix}{member!r} unexpectedly found in {container!r}")


def assert_matches(pattern: str, text: str, msg: str = "") -> re.Match[str]:
    m = re.search(pattern, text)
    if m is None:
        prefix = f"{msg}: " if msg else ""
        raise TestFailure(f"{prefix}pattern {pattern!r} did not match {text!r}")
    return m


def assert_raises(
    exc_type: type[BaseException] | tuple[type[BaseException], ...],
    fn: Callable[..., Any],
    *args: Any,
    match: Optional[str] = None,
    **kwargs: Any,
) -> BaseException:
    try:
        fn(*args, **kwargs)
    except exc_type as exc:
        if match is not None and re.search(match, str(exc)) is None:
            raise TestFailure(
                f"Exception {type(exc).__name__}({str(exc)!r}) did not match {match!r}"
            ) from exc
        return exc
    except BaseException as exc:
        raise TestFailure(
            f"Expected {exc_type}, but got {type(exc).__name__}: {exc}"
        ) from exc
    raise TestFailure(f"Expected {exc_type} to be raised, but call succeeded")


def assert_cmd_ok(res: CommandResult, msg: str = "") -> CommandResult:
    if res.timed_out or res.returncode != 0:
        prefix = f"{msg}: " if msg else ""
        raise TestFailure(
            f"{prefix}command failed (rc={res.returncode}, timed_out={res.timed_out}): {res.args}\n"
            f"stdout:\n{res.stdout}\nstderr:\n{res.stderr}"
        )
    return res


def assert_cmd_fails(
    res: CommandResult,
    *,
    expected_rc: Optional[int] = None,
    msg: str = "",
) -> CommandResult:
    if res.timed_out:
        raise TestFailure(f"{msg + ': ' if msg else ''}command timed out unexpectedly: {res.args}")
    if res.returncode == 0:
        raise TestFailure(
            f"{msg + ': ' if msg else ''}expected non-zero exit code, got 0: {res.args}\nstdout:\n{res.stdout}"
        )
    if expected_rc is not None and res.returncode != expected_rc:
        raise TestFailure(
            f"{msg + ': ' if msg else ''}expected exit code {expected_rc}, got {res.returncode}: {res.args}"
        )
    return res


# ---------------------------------------------------------------------------
# Coverage Threshold Auditor
# ---------------------------------------------------------------------------

def audit_coverage(
    tests: Sequence[TestCase],
    *,
    min_t1: int = 5,
    min_t2: int = 5,
    min_t3: int = 17,
    min_t4: int = 9,
) -> CoverageReport:
    per_feature: dict[str, dict[int, int]] = {
        feat: {1: 0, 2: 0} for feat in CANONICAL_FEATURES
    }
    tier0_count = 0
    tier3_count = 0
    tier4_count = 0

    for tc in tests:
        if tc.tier == 0:
            tier0_count += 1
        elif tc.tier in (1, 2) and tc.feature in per_feature:
            per_feature[tc.feature][tc.tier] += 1
        elif tc.tier == 3:
            tier3_count += 1
        elif tc.tier == 4:
            tier4_count += 1

    deficits: list[str] = []
    for feat in CANONICAL_FEATURES:
        c1 = per_feature[feat][1]
        c2 = per_feature[feat][2]
        if c1 < min_t1:
            deficits.append(f"{feat} Tier 1: {c1}/{min_t1} (missing {min_t1 - c1})")
        if c2 < min_t2:
            deficits.append(f"{feat} Tier 2: {c2}/{min_t2} (missing {min_t2 - c2})")

    if tier3_count < min_t3:
        deficits.append(f"Tier 3 Pairwise: {tier3_count}/{min_t3} (missing {min_t3 - tier3_count})")
    if tier4_count < min_t4:
        deficits.append(f"Tier 4 Scenarios: {tier4_count}/{min_t4} (missing {min_t4 - tier4_count})")

    return CoverageReport(
        passed=(len(deficits) == 0),
        deficits=deficits,
        per_feature=per_feature,
        tier0_count=tier0_count,
        tier3_count=tier3_count,
        tier4_count=tier4_count,
        thresholds={
            "min_t1": min_t1,
            "min_t2": min_t2,
            "min_t3": min_t3,
            "min_t4": min_t4,
        },
    )
