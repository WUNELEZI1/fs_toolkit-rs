#!/usr/bin/env python3
"""Verify fs-toolkit-rs: formatting, tests, lints, docs, targets and CLI smoke.

Cross-platform runner (Windows / Linux / macOS) with no third-party packages.
It mirrors scripts/check.ps1 and scripts/check.sh.

Usage:
    python scripts/check.py                       # all default steps
    python scripts/check.py --only test,clippy    # selected steps
    python scripts/check.py --skip docs,msvc      # exclude steps
    python scripts/check.py --linux               # force Linux target for Rust steps
    python scripts/check.py --msvc                # also check MSVC target
    python scripts/check.py --cli-smoke           # run CLI smoke tests
    python scripts/check.py --report report.json  # write a JSON report

Exit code is 0 only when every selected step passes.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HOST_LINUX = "x86_64-unknown-linux-gnu"
HOST_MSVC = "x86_64-pc-windows-msvc"

ALL_STEPS = ("fmt", "test", "clippy", "docs", "msvc", "cli-smoke")
DEFAULT_STEPS = ("fmt", "test", "clippy", "docs")


@dataclass
class StepResult:
    name: str
    ok: bool
    seconds: float
    command: str = ""
    detail: str = ""


@dataclass
class Report:
    started: str
    finished: str = ""
    platform: str = ""
    python: str = ""
    rustc: str = ""
    cargo: str = ""
    steps: list[StepResult] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return all(s.ok for s in self.steps)


def tool_version(name: str) -> str:
    try:
        out = subprocess.run(
            [name, "--version"], capture_output=True, text=True, timeout=15, cwd=ROOT
        )
        return out.stdout.strip().splitlines()[0] if out.returncode == 0 else "unavailable"
    except (OSError, subprocess.SubprocessError):
        return "unavailable"


def run_step(
    report: Report,
    name: str,
    cmd: list[str],
    *,
    env: dict[str, str] | None = None,
    timeout: int = 900,
) -> bool:
    label = " ".join(cmd)
    print(f"==> {name}: {label}", flush=True)
    start = time.monotonic()
    try:
        proc = subprocess.run(
            cmd, cwd=ROOT, env=env, capture_output=True, text=True, timeout=timeout
        )
        ok = proc.returncode == 0
        detail = (proc.stdout + proc.stderr).strip()
    except subprocess.TimeoutExpired as exc:
        ok = False
        detail = f"timeout after {timeout}s: {exc}"
    except OSError as exc:
        ok = False
        detail = str(exc)

    elapsed = time.monotonic() - start
    report.steps.append(StepResult(name, ok, round(elapsed, 2), label, detail[-4000:]))
    print(f"    {'PASS' if ok else 'FAIL'} ({elapsed:.1f}s)", flush=True)
    if not ok:
        print("\n".join(detail.splitlines()[-20:]), file=sys.stderr, flush=True)
    return ok


def find_binary(target_args: list[str]) -> Path | None:
    """Locate the fstool binary built by cargo (MSVC adds .exe)."""
    profile = ROOT / "target"
    if not profile.is_dir():
        return None
    candidates: list[Path] = []
    # Cargo puts binaries under target/<triple>/<profile>/, so scan two levels.
    for triple in profile.iterdir():
        if not triple.is_dir():
            continue
        for profile_dir in triple.iterdir():
            if profile_dir.is_dir() and ("debug" in profile_dir.name or "release" in profile_dir.name):
                candidates.append(profile_dir / "fstool.exe")
                candidates.append(profile_dir / "fstool")
        candidates.append(triple / "fstool.exe")
        candidates.append(triple / "fstool")
    if target_args:
        target = target_args[-1]
        candidates.sort(key=lambda p: 0 if target in p.parts else 1)
    return next((p for p in candidates if p.is_file()), None)


def cli_smoke(report: Report, target_args: list[str]) -> None:
    binary = find_binary(target_args)
    if binary is None:
        if not run_step(report, "build", ["cargo", "build", *target_args]):
            return
        binary = find_binary(target_args)
    if binary is None:
        report.steps.append(
            StepResult("cli-smoke", False, 0.0, "locate fstool", "binary not found")
        )
        print("    FAIL: fstool binary not found", file=sys.stderr)
        return

    image = ROOT / "tests" / "fixtures" / "erofs-system-like.img"
    cases = [
        ("help", [str(binary)], 0),
        ("detect", [str(binary), "detect", str(image)], 0),
        ("erofs-info", [str(binary), "erofs", "info", str(image)], 0),
        ("erofs-list", [str(binary), "erofs", "list", str(image)], 0),
    ]
    start = time.monotonic()
    ok = True
    for name, cmd, expected in cases:
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30, cwd=ROOT)
            if proc.returncode != expected:
                ok = False
                print(
                    f"    cli-smoke/{name}: exit {proc.returncode}, expected {expected}",
                    file=sys.stderr,
                )
        except (OSError, subprocess.SubprocessError) as exc:
            ok = False
            print(f"    cli-smoke/{name}: {exc}", file=sys.stderr)
    elapsed = time.monotonic() - start
    report.steps.append(
        StepResult("cli-smoke", ok, round(elapsed, 2), "fstool help/detect/info/list")
    )
    print(f"    cli-smoke {'PASS' if ok else 'FAIL'} ({elapsed:.1f}s)", flush=True)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--only", help="comma-separated steps to run")
    ap.add_argument("--skip", help="comma-separated steps to exclude")
    ap.add_argument("--linux", action="store_true", help="force Linux target")
    ap.add_argument("--msvc", action="store_true", help="also check MSVC target")
    ap.add_argument("--cli-smoke", action="store_true", help="include CLI smoke tests")
    ap.add_argument("--report", type=Path, help="write a JSON report")
    ap.add_argument("--timeout", type=int, default=900, help="per-step timeout in seconds")
    args = ap.parse_args()

    steps = list(DEFAULT_STEPS)
    if args.msvc:
        steps.append("msvc")
    if args.cli_smoke:
        steps.append("cli-smoke")
    if args.only:
        steps = [s.strip() for s in args.only.split(",") if s.strip()]
        if args.cli_smoke and 'cli-smoke' not in steps:
            steps.append('cli-smoke')
        if args.msvc and 'msvc' not in steps:
            steps.append('msvc')
    if args.skip:
        skip = {s.strip() for s in args.skip.split(",")}
        steps = [s for s in steps if s not in skip]
    unknown = [s for s in steps if s not in ALL_STEPS and s != "build"]
    if unknown:
        ap.error(f"unknown steps: {', '.join(unknown)} (choose from {', '.join(ALL_STEPS)})")

    report = Report(
        started=time.strftime("%Y-%m-%dT%H:%M:%S"),
        platform=platform.platform(),
        python=sys.version.split()[0],
        rustc=tool_version("rustc"),
        cargo=tool_version("cargo"),
    )

    target = ["--target", HOST_LINUX] if args.linux else []
    env = dict(os.environ, RUSTDOCFLAGS="-D warnings")

    if "fmt" in steps:
        run_step(report, "fmt", ["cargo", "fmt", "--all", "--", "--check"], timeout=args.timeout)
    if "test" in steps:
        run_step(report, "test", ["cargo", "test", *target], timeout=args.timeout)
    if "clippy" in steps:
        run_step(
            report,
            "clippy",
            ["cargo", "clippy", *target, "--all-targets", "--", "-D", "warnings"],
            timeout=args.timeout,
        )
    if "docs" in steps:
        run_step(
            report, "docs", ["cargo", "doc", "--no-deps", *target],
            env=env, timeout=args.timeout,
        )
    if "msvc" in steps:
        run_step(
            report, "msvc", ["cargo", "check", "--target", HOST_MSVC], timeout=args.timeout
        )
    if "cli-smoke" in steps:
        cli_smoke(report, target)

    report.finished = time.strftime("%Y-%m-%dT%H:%M:%S")
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(
            json.dumps(
                {
                    "started": report.started,
                    "finished": report.finished,
                    "platform": report.platform,
                    "python": report.python,
                    "rustc": report.rustc,
                    "cargo": report.cargo,
                    "ok": report.ok,
                    "steps": [s.__dict__ for s in report.steps],
                },
                indent=2,
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        print(f"==> report written to {args.report}", flush=True)

    total = sum(s.seconds for s in report.steps)
    print(
        f"{'OK' if report.ok else 'FAILED'}: "
        f"{sum(s.ok for s in report.steps)}/{len(report.steps)} steps passed in {total:.1f}s",
        flush=True,
    )
    return 0 if report.ok else 1


if __name__ == "__main__":
    sys.exit(main())
