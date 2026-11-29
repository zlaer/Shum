#!/usr/bin/env python3
"""Unified opaque-box E2E test runner CLI for Shum."""

from __future__ import annotations

import argparse
import datetime
import importlib.util
import json
import os
import sys
import time
import traceback
from pathlib import Path
from typing import Any, Optional

E2E_DIR = Path(__file__).resolve().parent
if str(E2E_DIR) not in sys.path:
    sys.path.insert(0, str(E2E_DIR))

from lib.framework import (  # noqa: E402
    CANONICAL_FEATURES,
    CoverageReport,
    MissingImplementationError,
    RouterConfig,
    TestCase,
    TestContext,
    TestFailure,
    TestResult,
    TestSkipped,
    audit_coverage,
    normalize_feature,
)


EXIT_OK = 0
EXIT_TEST_FAILURE = 1
EXIT_COVERAGE_FAILURE = 2
EXIT_NO_TESTS_MATCHED = 3


def discover_tests(suites_dir: Path) -> list[TestCase]:
    if not suites_dir.is_dir():
        raise FileNotFoundError(f"Suites directory not found: {suites_dir}")

    discovered: list[TestCase] = []
    seen_ids: dict[str, str] = {}

    for suite_path in sorted(suites_dir.glob("test_*.py")):
        stem = suite_path.stem
        mod_name = f"suites.{stem}"
        spec = importlib.util.spec_from_file_location(mod_name, suite_path)
        if spec is None or spec.loader is None:
            raise ImportError(f"Unable to load suite spec: {suite_path}")
        mod = importlib.util.module_from_spec(spec)
        sys.modules[mod_name] = mod
        spec.loader.exec_module(mod)

        get_tests = getattr(mod, "get_tests", None)
        if not callable(get_tests):
            raise AttributeError(f"Suite {suite_path} must define callable get_tests() -> list[TestCase]")

        suite_tests = get_tests()
        if not isinstance(suite_tests, list):
            raise TypeError(f"Suite {suite_path}.get_tests() must return a list[TestCase]")

        for tc in suite_tests:
            if not isinstance(tc, TestCase):
                raise TypeError(f"Suite {suite_path} yielded non-TestCase object: {tc!r}")
            tc.suite = stem
            if tc.id in seen_ids:
                raise ValueError(
                    f"Duplicate TestCase id {tc.id!r} in {stem} (already defined in {seen_ids[tc.id]})"
                )
            seen_ids[tc.id] = stem
            discovered.append(tc)

    return discovered


def _parse_feature_filters(raw_features: Optional[list[str]]) -> Optional[set[str]]:
    if not raw_features:
        return None
    out: set[str] = set()
    for item in raw_features:
        for part in item.split(","):
            part = part.strip()
            if part:
                out.add(normalize_feature(part))
    return out or None


def _parse_suite_filters(raw_suites: Optional[list[str]]) -> Optional[set[str]]:
    if not raw_suites:
        return None
    out: set[str] = set()
    for item in raw_suites:
        for part in item.split(","):
            part = part.strip()
            if not part:
                continue
            stem = part[:-3] if part.endswith(".py") else part
            out.add(stem)
            if not stem.startswith("test_"):
                out.add(f"test_{stem}")
    return out or None


def filter_tests(
    tests: list[TestCase],
    *,
    mode: Optional[str],
    tier: str,
    features: Optional[set[str]],
    suites: Optional[set[str]],
) -> list[TestCase]:
    selected: list[TestCase] = []
    for tc in tests:
        if mode == "self-test" and tc.mode != "self-test":
            continue
        elif mode == "offline" and tc.mode != "offline":
            continue
        elif mode == "live" and tc.mode != "live":
            continue
        elif mode == "all" and tc.mode not in ("offline", "live"):
            continue

        if tier != "all" and tc.tier != int(tier):
            continue
        if features is not None and tc.feature not in features:
            continue
        if suites is not None and tc.suite not in suites:
            continue
        selected.append(tc)

    if mode == "all":
        mode_rank = {"offline": 0, "live": 1}
        selected.sort(key=lambda t: (mode_rank.get(t.mode, 9), t.tier, t.suite, t.id))

    return selected


def run_single_test(
    tc: TestCase,
    *,
    repo_root: Path,
    dist_dir: Path,
    router_cfg: RouterConfig,
) -> TestResult:
    t0 = time.perf_counter()
    status = "PASS"
    err_msg: Optional[str] = None
    err_type: Optional[str] = None
    tb_str: Optional[str] = None

    try:
        with TestContext(
            repo_root=repo_root,
            dist_dir=dist_dir,
            router_cfg=router_cfg,
            mode=tc.mode,
        ) as ctx:
            tc.fn(ctx)
    except TestSkipped as exc:
        status = "SKIP"
        err_msg = str(exc)
        err_type = type(exc).__name__
        tb_str = traceback.format_exc()
    except MissingImplementationError as exc:
        status = "MISSING_IMPL"
        err_msg = str(exc)
        err_type = type(exc).__name__
        tb_str = traceback.format_exc()
    except (TestFailure, AssertionError) as exc:
        status = "FAIL"
        err_msg = str(exc)
        err_type = type(exc).__name__
        tb_str = traceback.format_exc()
    except Exception as exc:
        status = "ERROR"
        err_msg = str(exc)
        err_type = type(exc).__name__
        tb_str = traceback.format_exc()

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return TestResult(
        id=tc.id,
        tier=tc.tier,
        feature=tc.feature,
        mode=tc.mode,
        suite=tc.suite,
        title=tc.title,
        status=status,
        duration_ms=round(elapsed_ms, 3),
        error=err_msg,
        error_type=err_type,
        traceback=tb_str,
    )


def print_coverage_report(cov: CoverageReport, *, allow_partial: bool) -> None:
    print("=== E2E Coverage Audit ===")
    print(
        f"Thresholds: T1>={cov.thresholds['min_t1']}/feature, "
        f"T2>={cov.thresholds['min_t2']}/feature, "
        f"T3>={cov.thresholds['min_t3']}, T4>={cov.thresholds['min_t4']}"
    )
    print(f"Tier 0 (self-test): {cov.tier0_count}")
    for feat in CANONICAL_FEATURES:
        c1 = cov.per_feature[feat][1]
        c2 = cov.per_feature[feat][2]
        ok1 = "OK" if c1 >= cov.thresholds["min_t1"] else "DEFICIT"
        ok2 = "OK" if c2 >= cov.thresholds["min_t2"] else "DEFICIT"
        print(f"  {feat:>3}: Tier1={c1:>2} [{ok1:<7}]  Tier2={c2:>2} [{ok2:<7}]")
    print(f"  Tier 3 Pairwise : {cov.tier3_count} (min {cov.thresholds['min_t3']})")
    print(f"  Tier 4 Scenarios: {cov.tier4_count} (min {cov.thresholds['min_t4']})")

    if cov.deficits:
        status = "PARTIAL (allowed)" if allow_partial else "FAILED"
        print(f"Coverage status: {status} ({len(cov.deficits)} deficits)")
        for d in cov.deficits:
            print(f"  - {d}")
    else:
        print("Coverage status: PASSED")


def build_json_payload(
    *,
    mode: Optional[str],
    args: argparse.Namespace,
    results: list[TestResult],
    cov: Optional[CoverageReport],
) -> dict[str, Any]:
    counts = {"PASS": 0, "FAIL": 0, "MISSING_IMPL": 0, "ERROR": 0, "SKIP": 0}
    for r in results:
        counts[r.status] = counts.get(r.status, 0) + 1

    cov_dict: Optional[dict[str, Any]] = None
    if cov is not None:
        cov_dict = {
            "passed": cov.passed,
            "deficits": cov.deficits,
            "per_feature": {k: {str(t): n for t, n in v.items()} for k, v in cov.per_feature.items()},
            "tier0_count": cov.tier0_count,
            "tier3_count": cov.tier3_count,
            "tier4_count": cov.tier4_count,
            "thresholds": cov.thresholds,
        }

    return {
        "schema_version": 1,
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "mode": mode,
        "filters": {
            "tier": args.tier,
            "feature": args.feature,
            "suite": args.suite,
        },
        "summary": {
            "total": len(results),
            **counts,
        },
        "coverage": cov_dict,
        "results": [
            {
                "id": r.id,
                "tier": r.tier,
                "feature": r.feature,
                "mode": r.mode,
                "suite": r.suite,
                "title": r.title,
                "status": r.status,
                "duration_ms": r.duration_ms,
                "error": r.error,
                "error_type": r.error_type,
                "traceback": r.traceback,
            }
            for r in results
        ],
    }


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    default_repo = E2E_DIR.parent.parent
    parser = argparse.ArgumentParser(
        prog="run_e2e.py",
        description="Unified opaque-box E2E test runner for Shum",
    )
    parser.add_argument(
        "--mode",
        choices=["self-test", "offline", "live", "all"],
        default=None,
        help="Execution mode (defaults to 'offline' unless --check-coverage or --list is standalone)",
    )
    parser.add_argument(
        "--tier",
        choices=["0", "1", "2", "3", "4", "all"],
        default="all",
        help="Filter by test tier",
    )
    parser.add_argument(
        "--feature",
        action="append",
        help="Filter by feature (F1..F17, INFRA, PAIRWISE, SCENARIO; comma-separated or repeated)",
    )
    parser.add_argument(
        "--suite",
        action="append",
        help="Filter by suite name (e.g. test_infra_selftest)",
    )
    parser.add_argument("--list", action="store_true", help="List matching tests without executing")
    parser.add_argument("--check-coverage", action="store_true", help="Audit coverage thresholds")
    parser.add_argument(
        "--allow-partial-coverage",
        action="store_true",
        help="Do not fail on incomplete coverage thresholds (intended for E2E-M1 self-test)",
    )
    parser.add_argument("--json-out", type=Path, help="Write structured JSON report to path")
    parser.add_argument("-x", "--fail-fast", action="store_true", help="Stop on first failing test")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose per-test output")

    parser.add_argument(
        "--router-host",
        default=os.environ.get("SHUM_ROUTER_HOST", "192.168.1.1"),
        help="Target OpenWrt router host (only contacted in --mode live/all)",
    )
    parser.add_argument(
        "--router-port",
        type=int,
        default=int(os.environ.get("SHUM_ROUTER_PORT", "22")),
        help="Target router SSH port",
    )
    parser.add_argument(
        "--router-user",
        default=os.environ.get("SHUM_ROUTER_USER", "root"),
        help="Target router SSH username",
    )
    parser.add_argument(
        "--router-pass",
        default=os.environ.get("SHUM_ROUTER_PASS", ""),
        help="Target router SSH password (or SHUM_ROUTER_PASS env var)",
    )
    parser.add_argument("--repo-root", type=Path, default=default_repo, help="Repository root path")
    parser.add_argument("--dist-dir", type=Path, default=None, help="Dist/artifacts directory path")

    return parser.parse_args(argv)


def main(argv: Optional[list[str]] = None) -> int:
    args = parse_args(argv)
    repo_root = args.repo_root.resolve()
    dist_dir = (args.dist_dir if args.dist_dir is not None else (repo_root / "dist")).resolve()

    features = _parse_feature_filters(args.feature)
    suites = _parse_suite_filters(args.suite)

    all_tests = discover_tests(E2E_DIR / "suites")

    # Determine effective mode
    standalone_coverage = args.check_coverage and args.mode is None and not args.list
    effective_mode = args.mode
    if effective_mode is None and not standalone_coverage and not args.list:
        effective_mode = "offline"

    cov_report: Optional[CoverageReport] = None
    run_cov = args.check_coverage or effective_mode == "self-test"
    if run_cov:
        cov_report = audit_coverage(all_tests, min_t1=5, min_t2=5, min_t3=17, min_t4=9)

    if args.list:
        matched = filter_tests(
            all_tests,
            mode=effective_mode,
            tier=args.tier,
            features=features,
            suites=suites,
        )
        for tc in matched:
            print(f"{tc.id:<14} tier={tc.tier} feature={tc.feature:<8} mode={tc.mode:<9} [{tc.suite}] {tc.title}")
        print(f"Total listed: {len(matched)}")
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(
                json.dumps(build_json_payload(mode=effective_mode, args=args, results=[], cov=cov_report), indent=2),
                encoding="utf-8",
            )
        return EXIT_OK

    if standalone_coverage:
        assert cov_report is not None
        print_coverage_report(cov_report, allow_partial=args.allow_partial_coverage)
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(
                json.dumps(build_json_payload(mode="coverage", args=args, results=[], cov=cov_report), indent=2),
                encoding="utf-8",
            )
        if not cov_report.passed and not args.allow_partial_coverage:
            return EXIT_COVERAGE_FAILURE
        return EXIT_OK

    assert effective_mode is not None
    selected = filter_tests(
        all_tests,
        mode=effective_mode,
        tier=args.tier,
        features=features,
        suites=suites,
    )
    if not selected:
        print(
            f"ERROR: 0 tests matched filters (mode={effective_mode}, tier={args.tier}, "
            f"feature={args.feature}, suite={args.suite})",
            file=sys.stderr,
        )
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(
                json.dumps(build_json_payload(mode=effective_mode, args=args, results=[], cov=cov_report), indent=2),
                encoding="utf-8",
            )
        return EXIT_NO_TESTS_MATCHED

    router_cfg = RouterConfig(
        host=args.router_host,
        port=args.router_port,
        username=args.router_user,
        password=args.router_pass,
    )

    print(
        f"Running {len(selected)} tests (mode={effective_mode}, tier={args.tier}, "
        f"repo_root={repo_root})"
    )

    results: list[TestResult] = []
    any_failed = False

    for tc in selected:
        res = run_single_test(tc, repo_root=repo_root, dist_dir=dist_dir, router_cfg=router_cfg)
        results.append(res)
        if res.status == "PASS":
            if args.verbose:
                print(f"[PASS]         {res.id:<14} ({res.duration_ms:.1f}ms) {res.title}")
            else:
                print(f"[PASS] {res.id} - {res.title}")
        elif res.status == "SKIP":
            print(f"[SKIP]         {res.id:<14} ({res.duration_ms:.1f}ms) {res.title}")
            if res.error:
                print(f"  Reason: {res.error}")
        else:
            any_failed = True
            print(f"[{res.status:<12}] {res.id:<14} ({res.duration_ms:.1f}ms) {res.title}")
            if res.error:
                print(f"  Reason: {res.error}")
            if args.verbose and res.traceback:
                print(res.traceback)
            if args.fail_fast:
                break

    passed_n = sum(1 for r in results if r.status == "PASS")
    failed_n = sum(1 for r in results if r.status == "FAIL")
    missing_n = sum(1 for r in results if r.status == "MISSING_IMPL")
    err_n = sum(1 for r in results if r.status == "ERROR")
    skip_n = sum(1 for r in results if r.status == "SKIP")
    print(
        f"\nSummary: total={len(results)} pass={passed_n} fail={failed_n} "
        f"missing_impl={missing_n} error={err_n} skip={skip_n}"
    )

    if cov_report is not None:
        print()
        print_coverage_report(cov_report, allow_partial=args.allow_partial_coverage)

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(
            json.dumps(build_json_payload(mode=effective_mode, args=args, results=results, cov=cov_report), indent=2),
            encoding="utf-8",
        )

    if any_failed:
        return EXIT_TEST_FAILURE
    if cov_report is not None and not cov_report.passed and not args.allow_partial_coverage:
        return EXIT_COVERAGE_FAILURE
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
