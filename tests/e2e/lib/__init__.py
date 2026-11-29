"""Shum opaque-box E2E test library."""

import os
import tempfile

if os.name == "nt":
    def _mkdtemp_permissive(suffix=None, prefix=None, dir=None):
        """Create temporary directories without the 0o700 DACL.

        Python 3.15 maps the POSIX 0o700 mode used by ``tempfile.mkdtemp`` to
        a restrictive Windows DACL. Under a restricted host sandbox that can
        leave the new directory unreadable even for the process that created
        it, so the E2E mocks cannot write their TLS certificates there.
        Creating with 0o777 keeps the directory usable; the random name still
        provides isolation.
        """
        import secrets

        base = dir or tempfile.gettempdir()
        stem = prefix if prefix is not None else tempfile.gettempprefix()
        tail = suffix or ""
        for _ in range(100):
            path = os.path.join(base, stem + secrets.token_hex(10) + tail)
            try:
                os.mkdir(path, 0o777)
                return path
            except FileExistsError:
                continue
        raise FileExistsError("could not create a unique temporary directory")

    tempfile.mkdtemp = _mkdtemp_permissive

from .framework import (
    CANONICAL_FEATURES,
    SPECIAL_FEATURES,
    VALID_MODES,
    ArtifactHelper,
    CommandResult,
    CoverageReport,
    MissingImplementationError,
    RouterConfig,
    TestCase,
    TestContext,
    TestFailure,
    TestResult,
    TestSkipped,
    assert_cmd_fails,
    assert_cmd_ok,
    assert_eq,
    assert_false,
    assert_in,
    assert_matches,
    assert_ne,
    assert_not_in,
    assert_raises,
    assert_true,
    audit_coverage,
    normalize_feature,
)
from .mocks import (
    EphemeralCert,
    MinimalH2Client,
    MockCfH2Server,
    MockCfWorkerServer,
    MockFactory,
    MockOriginServer,
    MockTelegramDcServer,
    MockWssServer,
)
from .router_safety import (
    ParamikoSSHTransport,
    RouterSafetyError,
    RouterSession,
    RouterSnapshot,
    SSHTransport,
)

__all__ = [
    "CANONICAL_FEATURES",
    "SPECIAL_FEATURES",
    "VALID_MODES",
    "ArtifactHelper",
    "CommandResult",
    "CoverageReport",
    "MissingImplementationError",
    "RouterConfig",
    "TestCase",
    "TestContext",
    "TestFailure",
    "TestResult",
    "TestSkipped",
    "assert_cmd_fails",
    "assert_cmd_ok",
    "assert_eq",
    "assert_false",
    "assert_in",
    "assert_matches",
    "assert_ne",
    "assert_not_in",
    "assert_raises",
    "assert_true",
    "audit_coverage",
    "normalize_feature",
    "EphemeralCert",
    "MinimalH2Client",
    "MockCfH2Server",
    "MockCfWorkerServer",
    "MockFactory",
    "MockOriginServer",
    "MockTelegramDcServer",
    "MockWssServer",
    "ParamikoSSHTransport",
    "RouterSafetyError",
    "RouterSession",
    "RouterSnapshot",
    "SSHTransport",
]
