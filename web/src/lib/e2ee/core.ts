/// Lazy loader for the shared Rust E2EE core (crates/synvora-e2ee,
/// built by scripts/build-e2ee-wasm.sh). The ~230 KB module is fetched the
/// first time an encrypted v3 operation needs it, never on page load.

import init, * as core from './pkg/synvora_e2ee.js'
import wasmUrl from './pkg/synvora_e2ee_bg.wasm?url'

export type E2eeCore = typeof core

let ready: Promise<E2eeCore> | null = null

export function loadE2eeCore(): Promise<E2eeCore> {
  ready ??= init({ module_or_path: wasmUrl })
    .then(() => core)
    .catch(error => {
      ready = null
      throw error
    })
  return ready
}
