# Synvora E2EE

[![CI](https://github.com/synvora-xyz/e2ee/actions/workflows/ci.yml/badge.svg)](https://github.com/synvora-xyz/e2ee/actions/workflows/ci.yml)
[![Security audit](https://github.com/synvora-xyz/e2ee/actions/workflows/audit.yml/badge.svg)](https://github.com/synvora-xyz/e2ee/actions/workflows/audit.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

The end-to-end encryption code of [Synvora](https://synvora.xyz), published
so it can be reviewed: the cryptographic core shared by every client, the
client modules that decide who receives keys and how they are stored and
moved, the shared conformance vectors, and the design records.

The server never receives private keys or the plaintext of encrypted
conversations; what it does see is listed in
[docs/protocol.md](docs/protocol.md#scope-and-claims).

## What you can verify here

| Area | Here | Code |
|---|---|---|
| Message, attachment and reaction encryption (v3 Olm/Megolm, v2 envelope), signatures, binding to author and conversation | Yes: core, client modules, vectors, tests | [`crates/synvora-e2ee`](crates/synvora-e2ee), [`web/src/lib`](web/src/lib), [`mobile/lib/core/crypto`](mobile/lib/core/crypto) |
| Who receives keys and whose content is accepted: recipient and sender policy, device pins, cross-signing, identity records | Yes | `recipientPolicy.ts`, `messageDevicePins.ts`, `e2ee/crossSigning.ts`, `cross_signing.rs` |
| Key backup (web): recovery-key encryption and the backup/restore flow | Yes (the server's compare-and-set on upload is described, not included) | `e2eeBackup.ts`, `e2ee/backup.ts`, `browserKeyVault.ts` |
| History transfer between own devices, and history shared by chat members | Yes, both clients: wire format (shared vector), who may send it, and the local store that keeps the imported text for one account, chat and author only | `deviceHistoryTransfer.ts`, `e2ee/historyTransfer.ts`, `historyShare.ts`, `historyShareSeal.ts`, `importedHistoryStore.ts`, `history_transfer*.dart`, `history_share*.dart`, `imported_history_store.dart` |
| Calls | Partly: how the room key is generated and shared (web); which keys a device accepts; when a call may connect at all (never without media encryption, DMs peer-to-peer only); what a device signs over its offer/answer and how it is checked (both clients, shared vectors); the frame-encryption worker | `e2ee/voiceKeys.ts`, `e2ee/voiceKeyRules.ts`, `voice_key_rules.dart`, `messageE2ee.ts` (`verifyDeviceStatement`), `workers/livekitE2ee.worker.ts` |

What is **not** here:

- **Frame encryption itself.** It is LiveKit's end-to-end encryption, in
  the open-source [livekit-client](https://github.com/livekit/client-sdk-js).
  The call manager that connects the room and installs the key is part of
  the app.
- **The call managers** (web and mobile). They connect the call and
  apply the rules in `voiceKeyRules.ts` / `voice_key_rules.dart` (refuse an
  unencrypted setup, sign and check offers and answers, install a room key),
  but they live in the app: that they call those rules at the right places
  cannot be checked here.
- **The chat screens** that display imported history. They look it up
  with the message's own chat and author through `importedHistoryStore.ts` /
  `imported_history_store.dart`.
- **DM calls' media.** Plain WebRTC (DTLS-SRTP), with no app-level
  encryption layer: what makes them end-to-end is the signed fingerprint
  check above. Calls with apps older than level 2 do not have it.
- **The server and the apps' UI, network and storage layers.** The client
  modules here are excerpts that import those layers. They are typechecked
  and tested in the app repository's CI. Here, the tests that load only the
  module under test run.

## Protocol at a glance

- **v3 (current):** Olm for device-to-device channels and Megolm for
  per-sender conversation sessions, built on
  [vodozemac](https://github.com/matrix-org/vodozemac) (Apache-2.0, audited
  in 2022). Megolm plaintext is bound to the channel, the sender and a nonce,
  and receivers reject a ciphertext replayed as another message.
- **v2 (frozen, still readable):** a per-recipient envelope. An AES-GCM-256
  content key is wrapped for each device with RSA-OAEP-2048 and signed with
  Ed25519. It is still written for conversations that include devices
  without v3 support, and in strict mode. Unsigned envelopes are always
  rejected.
- **Identity:** each account has cross-signing keys (master, self-signing,
  user-signing). Contacts verify each other with a 60-digit safety code or a
  QR code, and a new device of your own must be approved from one you
  already trust.
- **Who receives keys, and whose content counts:** a single rule, shared
  by both clients, decides which devices get a key for messages,
  attachments, reactions and call rooms, and the same rule decides whose
  content is accepted: a device its user's identity did not approve can
  neither receive nor author anything. Anything uncertain fails closed.
  Trust records belong to the signed-in account.
- **Backup and device-to-device transfer:** the backup is protected by a
  random 160-bit recovery key. History moves between your own devices only
  to devices your account approved, with the key sent over Olm.

Details, the trust model and the known limitations are in
[docs/protocol.md](docs/protocol.md).

## Repository layout

| Path | Contents |
|---|---|
| [`crates/synvora-e2ee`](crates/synvora-e2ee) | Rust core: Olm/Megolm sessions, device bundles, cross-signing, recipient policy, identity records. Pure: no I/O, no clock, no storage. |
| [`web/`](web) | Web/desktop client modules, which use the core via WASM, and their tests. |
| [`mobile/`](mobile) | Flutter client modules, which use the core via `dart:ffi`, and their tests, for reference. |
| [`test-vectors/`](test-vectors) | Vectors both clients must match byte for byte. |
| [`docs/`](docs) | [Protocol guide for reviewers](docs/protocol.md) and [architecture decision records](docs/adr). |
| [`scripts/`](scripts) | WASM build and test-vector generator. |

## Building and testing

Requirements: [rustup](https://rustup.rs) (the toolchain in
`rust-toolchain.toml` installs itself) and Node.js 20 or newer.

```bash
# Core
cargo test --locked
cargo clippy --all-targets --all-features -- -D warnings

# WASM build of the core (needs wasm-bindgen-cli at the version the crate pins)
cargo install wasm-bindgen-cli --locked --version "$(scripts/wasm-bindgen-version.sh)"
scripts/build-wasm.sh

# Web tests: v2 vectors, v3 core (on the WASM build), contact code,
# recipient policy, identity sync, key backup, history transfer,
# imported history, call room keys
cd web && npm ci && npm test
```

CI runs the same steps on every push; see
[`.github/workflows`](.github/workflows).

## Using the core

The crate is consumed in three ways:

- **Rust:** the public API in [`src/lib.rs`](crates/synvora-e2ee/src/lib.rs)
  (`DeviceAccount`, `OlmChannel`, `OutboundGroupSession`,
  `InboundGroupSession`, cross-signing and policy modules).
- **WASM** (`--features wasm`): JavaScript bindings in
  [`src/wasm.rs`](crates/synvora-e2ee/src/wasm.rs); the typed wrapper is
  [`web/src/lib/e2ee/core.ts`](web/src/lib/e2ee/core.ts).
- **C ABI:** a single stateless entry point, `synvora_e2ee_call(json) ->
  json`, in [`src/ffi.rs`](crates/synvora-e2ee/src/ffi.rs). Each request
  carries the pickled state it needs and each response returns the updated
  state, so the caller owns persistence and no object lifetimes cross the
  boundary.

The core is built for Synvora's clients. It is not published on crates.io
and its API can change without notice.

## How this repository is maintained

Synvora is developed in a private monorepo. This repository is generated
from it automatically: every change to the files above is pushed here as a
commit (`Update from upstream …`), so `main` always matches what the apps
ship. Pull requests are welcome for discussion, but an accepted change is
applied upstream and arrives here through that sync; see
[CONTRIBUTING.md](CONTRIBUTING.md).

## Security

Please report vulnerabilities privately, as described in
[SECURITY.md](SECURITY.md). Do not open public issues for security problems.

## License

Licensed under the [Apache License, Version 2.0](LICENSE). See
[NOTICE](NOTICE).
