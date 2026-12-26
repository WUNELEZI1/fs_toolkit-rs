#!/usr/bin/env bash
# Publish the workspace crates in dependency order.
# Requires CARGO_REGISTRY_TOKEN (or prior `cargo login`).
# Usage: CARGO_REGISTRY_TOKEN=<token> ./scripts/publish.sh
set -euo pipefail

cd "$(dirname "$0")/.."

for p in fs-toolkit-base fs-toolkit-crypto fs-toolkit-archive fs-toolkit-image fs-toolkit-fs fs-toolkit; do
  echo "==> publishing $p"
  cargo publish -p "$p" --allow-dirty
  echo "==> waiting for crates.io index sync"
  sleep 45
done
