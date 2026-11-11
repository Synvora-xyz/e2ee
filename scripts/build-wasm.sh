#!/usr/bin/env bash
# Build the E2EE core for the web client: WASM + JS bindings in
# web/src/lib/e2ee/pkg (the module the web code and tests import).
#
# Requires the wasm32-unknown-unknown target (rust-toolchain.toml installs it)
# and wasm-bindgen-cli at the exact version the crate pins:
#   cargo install wasm-bindgen-cli --locked --version "$(scripts/wasm-bindgen-version.sh)"
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/web/src/lib/e2ee/pkg"
WANT="$("$ROOT/scripts/wasm-bindgen-version.sh")"
HAVE="$(wasm-bindgen --version 2>/dev/null | awk '{print $2}' || true)"
if [[ "$HAVE" != "$WANT" ]]; then
  echo "wasm-bindgen-cli $WANT required (found: ${HAVE:-none})" >&2
  exit 1
fi

cd "$ROOT"
cargo build -p synvora-e2ee --features wasm --target wasm32-unknown-unknown --release --locked
rm -rf "$OUT"
wasm-bindgen \
  --target web \
  --out-dir "$OUT" \
  --out-name synvora_e2ee \
  --remove-name-section \
  --remove-producers-section \
  "$ROOT/target/wasm32-unknown-unknown/release/synvora_e2ee.wasm"
if command -v wasm-opt >/dev/null 2>&1; then
  wasm-opt -Oz -o "$OUT/synvora_e2ee_bg.wasm" "$OUT/synvora_e2ee_bg.wasm"
fi
echo "Built $(du -h "$OUT/synvora_e2ee_bg.wasm" | cut -f1) -> $OUT"
