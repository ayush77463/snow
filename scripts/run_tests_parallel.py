"""Parallel unittest runner with strict per-worker temp/data-dir isolation."""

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


REPO_ROOT = Path(__file__).resolve().parent.parent


def _resolve_test_targets(raw_targets: list[str]) -> list[Path]:
    tests_dir = REPO_ROOT / "tests"
    if not raw_targets:
        return sorted(tests_dir.glob("test_*.py"))
    resolved: list[Path] = []
    for item in raw_targets:
        p = Path(item)
        if not p.is_absolute():
            p = (REPO_ROOT / item).resolve()
        if p.is_dir():
            resolved.extend(sorted(p.glob("test_*.py")))
        elif p.is_file():
            resolved.append(p)
        else:
            cand = tests_dir / (item if item.endswith(".py") else f"{item}.py")
            if cand.is_file():
                resolved.append(cand.resolve())
            else:
                raise FileNotFoundError(f"Test target not found: {item}")
    # Deduplicate preserving order
    seen: set[Path] = set()
    unique: list[Path] = []
    for p in resolved:
        rp = p.resolve()
        if rp not in seen:
            seen.add(rp)
            unique.append(rp)
    return unique


def _run_single_test_file(test_path_str: str, verbose: bool = False) -> dict[str, Any]:
    test_path = Path(test_path_str).resolve()
    rel = test_path.relative_to(REPO_ROOT)
    mod_name = ".".join(rel.with_suffix("").parts)
    work_root = Path(tempfile.mkdtemp(prefix=f"snow_par_{test_path.stem}_"))
    t0 = time.monotonic()
    try:
        home_dir = work_root / "home"
        data_dir = work_root / "snow_data"
        data_dir.mkdir(parents=True, exist_ok=True)

        env = os.environ.copy()
        env["SNOW_DATA_DIR"] = str(data_dir)
        if not _is_cdp_browser_module(test_path):
            home_dir.mkdir(parents=True, exist_ok=True)
            env["HOME"] = str(home_dir)
            env["USERPROFILE"] = str(home_dir)
        env["PYTHONUTF8"] = "1"
        src_path = str(REPO_ROOT / "src")
        prev_pp = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = f"{src_path}{os.pathsep}{prev_pp}" if prev_pp else src_path

        cmd = [sys.executable, "-m", "unittest"]
        if verbose:
            cmd.append("-v")
        cmd.append(mod_name)

        proc = subprocess.run(
            cmd,
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=300,
        )
        elapsed = time.monotonic() - t0
        return {
            "module": mod_name,
            "path": str(rel),
            "returncode": proc.returncode,
            "elapsed": elapsed,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
        }
    finally:
        shutil.rmtree(work_root, ignore_errors=True)


def _is_cdp_browser_module(path: Path) -> bool:
    return path.stem in {
        "test_m41_unit2_lifecycle_web",
        "test_m45_ui_parity_recovery_and_oauth",
        "test_m46_web_ui_and_cdp_audit",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run SNOW unittest modules in isolated parallel workers.")
    parser.add_argument("targets", nargs="*", help="Test file paths, module names, or directories.")
    parser.add_argument("-w", "--workers", type=int, default=0, help="Number of parallel worker processes.")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose unittest output.")
    args = parser.parse_args(argv)

    targets = _resolve_test_targets(args.targets)
    if not targets:
        print("No test files matched.", file=sys.stderr)
        return 1

    cpu = os.cpu_count() or 4
    workers = args.workers if args.workers > 0 else max(1, min(cpu, len(targets), 6))
    t_start = time.monotonic()
    results: list[dict[str, Any]] = []

    cdp_targets = [p for p in targets if _is_cdp_browser_module(p)]
    parallel_targets = [p for p in targets if not _is_cdp_browser_module(p)]

    if workers == 1 or len(parallel_targets) <= 1:
        for p in parallel_targets:
            results.append(_run_single_test_file(str(p), verbose=args.verbose))
    else:
        with ProcessPoolExecutor(max_workers=workers) as pool:
            futs = {
                pool.submit(_run_single_test_file, str(p), args.verbose): p
                for p in parallel_targets
            }
            for fut in as_completed(futs):
                results.append(fut.result())

    # Serialize headless browser CDP suites so concurrent Edge/Chrome launches don't contend on startup.
    for p in cdp_targets:
        results.append(_run_single_test_file(str(p), verbose=args.verbose))

    results.sort(key=lambda r: r["module"])
    failed = [r for r in results if r["returncode"] != 0]

    for r in results:
        status = "PASS" if r["returncode"] == 0 else f"FAIL({r['returncode']})"
        print(f"[{status}] {r['module']} ({r['elapsed']:.2f}s)")
        if args.verbose or r["returncode"] != 0:
            if r["stdout"]:
                print(r["stdout"].rstrip())
            if r["stderr"]:
                print(r["stderr"].rstrip())

    total_time = time.monotonic() - t_start
    print(
        f"\nParallel suite finished: {len(results) - len(failed)}/{len(results)} modules passed "
        f"in {total_time:.2f}s (workers={workers})."
    )
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
