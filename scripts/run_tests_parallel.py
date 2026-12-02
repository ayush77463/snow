"""Parallel Python unittest runner for SNOW using standard-library ProcessPoolExecutor."""

from __future__ import annotations

import argparse
from concurrent.futures import ProcessPoolExecutor, as_completed
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any
import json

REPO_ROOT = Path(__file__).resolve().parents[1]

_CHILD_RUNNER_CODE = r"""
import io
import json
import sys
import time
import traceback
import unittest

mod_name = sys.argv[1]
out_path = sys.argv[2]
t0 = time.perf_counter()
buf = io.StringIO()
data = {
    "module": mod_name,
    "tests_run": 0,
    "failures": [],
    "errors": [],
    "skipped": [],
    "expected_failures": 0,
    "unexpected_successes": [],
    "duration_sec": 0.0,
    "runner_output": "",
}
try:
    suite = unittest.defaultTestLoader.loadTestsFromName(mod_name)
    runner = unittest.TextTestRunner(stream=buf, verbosity=1)
    res = runner.run(suite)
    data["tests_run"] = int(res.testsRun)
    data["failures"] = [[str(test), tb] for test, tb in res.failures]
    data["errors"] = [[str(test), tb] for test, tb in res.errors]
    data["skipped"] = [[str(test), str(reason)] for test, reason in res.skipped]
    data["expected_failures"] = len(res.expectedFailures)
    data["unexpected_successes"] = [str(test) for test in res.unexpectedSuccesses]
except Exception:
    data["errors"] = [[mod_name, traceback.format_exc()]]
finally:
    data["duration_sec"] = round(time.perf_counter() - t0, 3)
    data["runner_output"] = buf.getvalue()[-8000:]
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(data, fh)
"""


def discover_test_modules(repo_root: Path, filters: list[str] | None = None) -> list[str]:
    """Discover all tests/test_*.py modules sorted deterministically."""
    tests_dir = repo_root / "tests"
    modules = [f"tests.{p.stem}" for p in sorted(tests_dir.glob("test_*.py"))]
    if filters:
        clean = [f.strip().lower() for f in filters if f.strip()]
        modules = [
            m for m in modules
            if any(flt in m.lower() or flt in m.split(".")[-1].lower() for flt in clean)
        ]
    return modules


def _run_module_worker(module_name: str, repo_root_str: str, timeout_sec: float = 180.0) -> dict[str, Any]:
    """Run a single unittest module in an isolated temp-dir subprocess."""
    repo_root = Path(repo_root_str)
    worker_tmp = Path(tempfile.mkdtemp(prefix=f"snow_par_{module_name.split('.')[-1]}_"))
    t0 = time.perf_counter()
    try:
        snow_data = worker_tmp / "snow_data"
        home_dir = worker_tmp / "home"
        local_app_data = home_dir / "AppData" / "Local"
        roaming_app_data = home_dir / "AppData" / "Roaming"
        tmp_dir = worker_tmp / "tmp"
        snow_data.mkdir(parents=True, exist_ok=True)
        home_dir.mkdir(parents=True, exist_ok=True)
        local_app_data.mkdir(parents=True, exist_ok=True)
        roaming_app_data.mkdir(parents=True, exist_ok=True)
        tmp_dir.mkdir(parents=True, exist_ok=True)
        result_file = worker_tmp / "result.json"

        env = os.environ.copy()
        env["SNOW_DATA_DIR"] = str(snow_data)
        env["HOME"] = str(home_dir)
        env["USERPROFILE"] = str(home_dir)
        env["LOCALAPPDATA"] = str(local_app_data)
        env["APPDATA"] = str(roaming_app_data)
        env["TEMP"] = str(tmp_dir)
        env["TMP"] = str(tmp_dir)
        env["TMPDIR"] = str(tmp_dir)
        env["PYTHONUNBUFFERED"] = "1"
        src_path = str(repo_root / "src")
        root_path = str(repo_root)
        existing_pp = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = os.pathsep.join(p for p in (src_path, root_path, existing_pp) if p)

        try:
            proc = subprocess.run(
                [sys.executable, "-c", _CHILD_RUNNER_CODE, module_name, str(result_file)],
                cwd=repo_root_str,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_sec,
            )
        except subprocess.TimeoutExpired:
            return {
                "module": module_name,
                "tests_run": 0,
                "failures": [],
                "errors": [[module_name, f"Timed out after {timeout_sec:.1f}s"]],
                "skipped": [],
                "expected_failures": 0,
                "unexpected_successes": [],
                "duration_sec": round(time.perf_counter() - t0, 3),
                "crash_output": "",
            }

        if result_file.is_file():
            payload = json.loads(result_file.read_text(encoding="utf-8"))
            payload["duration_sec"] = round(time.perf_counter() - t0, 3)
            return payload

        combined = "\n".join(part for part in (proc.stdout, proc.stderr) if part).strip()
        return {
            "module": module_name,
            "tests_run": 0,
            "failures": [],
            "errors": [[module_name, f"Process exited with code {proc.returncode} without writing result.json"]],
            "skipped": [],
            "expected_failures": 0,
            "unexpected_successes": [],
            "duration_sec": round(time.perf_counter() - t0, 3),
            "crash_output": combined[-8000:],
        }
    finally:
        shutil.rmtree(worker_tmp, ignore_errors=True)


def run_parallel(modules: list[str], *, max_workers: int, timeout_sec: float = 180.0) -> int:
    """Execute discovered test modules concurrently and print summary."""
    if not modules:
        sys.stderr.write("No test modules discovered.\n")
        return 1

    wall_t0 = time.perf_counter()
    results: list[dict[str, Any]] = []
    worker_count = max(1, min(max_workers, len(modules)))
    print(f"Running {len(modules)} test modules with {worker_count} parallel workers...")

    with ProcessPoolExecutor(max_workers=worker_count) as pool:
        future_map = {
            pool.submit(_run_module_worker, mod, str(REPO_ROOT), timeout_sec): mod
            for mod in modules
        }
        for fut in as_completed(future_map):
            mod = future_map[fut]
            try:
                res = fut.result()
            except Exception as exc:
                res = {
                    "module": mod,
                    "tests_run": 0,
                    "failures": [],
                    "errors": [[mod, f"Worker exception: {exc}"]],
                    "skipped": [],
                    "expected_failures": 0,
                    "unexpected_successes": [],
                    "duration_sec": 0.0,
                    "crash_output": "",
                }
            results.append(res)
            n_run = int(res.get("tests_run", 0))
            n_fail = len(res.get("failures", [])) + len(res.get("unexpected_successes", []))
            n_err = len(res.get("errors", []))
            n_skip = len(res.get("skipped", []))
            dur = float(res.get("duration_sec", 0.0))
            tag = "PASS" if (n_fail == 0 and n_err == 0 and n_run > 0) else ("SKIP_ONLY" if (n_fail == 0 and n_err == 0) else "FAIL")
            print(f"[{tag}] {mod} (run={n_run}, fail={n_fail}, err={n_err}, skip={n_skip}, {dur:.2f}s)")

    wall_elapsed = time.perf_counter() - wall_t0
    results.sort(key=lambda item: item["module"])

    total_run = sum(int(r.get("tests_run", 0)) for r in results)
    total_fail = sum(len(r.get("failures", [])) + len(r.get("unexpected_successes", [])) for r in results)
    total_err = sum(len(r.get("errors", [])) for r in results)
    total_skip = sum(len(r.get("skipped", [])) for r in results)

    if total_fail > 0 or total_err > 0:
        print("\n" + "=" * 78)
        print("FAILURES AND ERRORS")
        print("=" * 78)
        for r in results:
            for test_name, tb in r.get("failures", []):
                print(f"\n[FAILURE] {r['module']} :: {test_name}\n{tb}")
            for test_name in r.get("unexpected_successes", []):
                print(f"\n[UNEXPECTED SUCCESS] {r['module']} :: {test_name}")
            for test_name, tb in r.get("errors", []):
                print(f"\n[ERROR] {r['module']} :: {test_name}\n{tb}")
            if r.get("crash_output"):
                print(f"\n[CRASH OUTPUT] {r['module']}\n{r['crash_output']}")

    print("\n" + "=" * 78)
    print(
        f"SUMMARY: modules={len(results)} total={total_run} "
        f"passed={max(0, total_run - total_fail - total_err - total_skip)} "
        f"skipped={total_skip} failures={total_fail} errors={total_err} "
        f"wall_time={wall_elapsed:.2f}s"
    )
    print("=" * 78)

    if total_fail == 0 and total_err == 0 and total_run > 0:
        return 0
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run SNOW Python unittest modules in parallel.")
    parser.add_argument(
        "filters",
        nargs="*",
        help="Optional substring filters for test module names (runs all tests/test_*.py if omitted).",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=min(os.cpu_count() or 4, 6),
        help="Maximum parallel worker processes (default: min(cpu_count, 6)).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=180.0,
        help="Per-module timeout in seconds (default: 180).",
    )
    args = parser.parse_args(argv)
    modules = discover_test_modules(REPO_ROOT, filters=args.filters)
    return run_parallel(modules, max_workers=args.workers, timeout_sec=args.timeout)


if __name__ == "__main__":
    raise SystemExit(main())
