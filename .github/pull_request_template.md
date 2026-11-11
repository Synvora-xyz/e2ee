<!--
This repository is published automatically from the Synvora monorepo, so pull
requests are not merged here directly: an accepted change is applied upstream
and then appears in this repository. See CONTRIBUTING.md.
-->

## What and why

## How it was tested

- [ ] `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo test`
- [ ] `scripts/build-wasm.sh` and `cd web && npm test` (if web or the core changed)
- [ ] Test vectors regenerated and both clients updated (if the wire format changed)
