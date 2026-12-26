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

echo "==> windows target check (optional)"
if rustup target list --installed | grep -q x86_64-pc-windows-msvc; then
  cargo check --target x86_64-pc-windows-msvc
else
  echo "skipped: x86_64-pc-windows-msvc not installed"
fi

echo "OK: all checks passed"
