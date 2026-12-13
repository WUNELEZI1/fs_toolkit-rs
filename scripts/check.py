#!/usr/bin/env python3
"""Cross-platform verification runner.

Mirrors scripts/check.sh but uses subprocess so it works on Windows without
a Bash shell. Usage: python scripts/check.py [--linux] [--msvc]
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys

HOST = "x86_64-unknown-linux-gnu"
MSVC = "x86_64-pc-windows-msvc"


def run(cmd: list[str], label: str) -> None:
    print(f"==> {label}", flush=True)
    result = subprocess.run(cmd, cwd=os.path.dirname(os.path.dirname(__file__)))
    if result.returncode != 0:
        sys.exit(result.returncode)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--msvc", action="store_true", help="also check the Windows MSVC target")
    ap.add_argument("--linux", action="store_true", help="force the Linux host target")
    args = ap.parse_args()

    # Default to the toolchain's host target: forcing a target whose std is not
    # installed fails with E0463 ("can't find crate for test").
    target = ["--target", HOST] if args.linux else []

    run(["cargo", "fmt", "--all", "--", "--check"], "fmt check")
    run(["cargo", "test", *target], "tests")
    run(
        ["cargo", "clippy", *target, "--all-targets", "--", "-D", "warnings"],
        "clippy",
    )
    env = dict(os.environ, RUSTDOCFLAGS="-D warnings")
    print("==> rustdoc", flush=True)
    if subprocess.run(["cargo", "doc", "--no-deps", *target], env=env).returncode != 0:
        sys.exit(1)
    if args.msvc and shutil.which("cargo") is not None:
        run(["cargo", "check", "--target", MSVC], "windows target check")

    print("OK: all checks passed")


if __name__ == "__main__":
    main()
