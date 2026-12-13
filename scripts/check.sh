#!/usr/bin/env bash
# One-shot verification: formatting, tests, clippy (all targets), docs, MSVC check.
# Usage: ./scripts/check.sh
set -euo pipefail

cd "$(dirname "$0")/.."

echo "==> fmt check"
cargo fmt --all -- --check

echo "==> tests"
cargo test

echo "==> clippy"
cargo clippy --all-targets -- -D warnings

echo "==> rustdoc"
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps

echo "==> windows target check"
cargo check --target x86_64-pc-windows-msvc

echo "OK: all checks passed"
