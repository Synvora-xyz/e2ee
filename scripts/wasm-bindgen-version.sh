#!/usr/bin/env bash
# Prints the wasm-bindgen version pinned by the crate (the CLI must match it).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
sed -nE 's/^wasm-bindgen = \{ version = "=([0-9.]+)".*/\1/p' "$ROOT/crates/synvora-e2ee/Cargo.toml"
