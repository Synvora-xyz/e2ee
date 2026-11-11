# ADR 0002 — E2EE v3: Olm + Megolm (vodozemac), one shared Rust core

**Status:** Accepted (2026-10-04, decision by project owner)
**Supersedes:** the *protocol* part of ADR 0001 for new messages. ADR 0001's
envelope (`v: 2`) stays the format of every message written before the switch
and remains readable forever.

## Context

ADR 0001 shipped a working per-recipient envelope scheme (AES-GCM-256 content
key wrapped with each device's RSA-OAEP-2048 key, Ed25519 sender signature,
TOFU pins). Its accepted limitations — no forward secrecy, no post-compromise
security, server-asserted group membership, O(devices) cost per message —
plus a weakness found in the 2026-10 review (the signature does not bind the
channel or a message id, so a malicious server can replay a signed message or
re-post it into another conversation that shares a recipient) make it the
wrong long-term base for a Discord-scale product whose security story should
stand next to Signal's.

ADR 0001 also showed a structural problem: the protocol is implemented twice
by hand (TypeScript web, Dart mobile). The 2026-09/10 reviews found three
security-relevant divergences between them (pins unused on mobile, unsigned
voice room keys on mobile, sender device missing from its own recipients).

Revisit triggers from ADR 0001 now apply: large encrypted channels and forward
secrecy are product goals.

## Decision

1. **Protocol: Olm + Megolm via [vodozemac]** (Apache-2.0, audited 2022, used in
   production by Element/Matrix).
   - **Olm** (Double Ratchet over X3DH-style prekeys, Curve25519/Ed25519) for
     device-to-device traffic: distributing group session keys, device history
     transfer, voice room keys.
   - **Megolm** for conversation content (DMs, group DMs, encrypted channels):
     one outbound session per sending device per conversation, rotated on
     membership change and after N messages / T time; recipients get the
     session key over Olm.
   - Chosen over **MLS** because Megolm natively supports what the product
     already offers — sharing history with members who join later, encrypted
     key backup, multi-device history — which MLS's forward secrecy model
     works against; and over **libsignal** because of its AGPL-3.0 licence and
     weak large-group story.
2. **One implementation: a shared Rust core** (`crates/synvora-e2ee`),
   compiled to WASM for the web/desktop client and bound to Flutter via
   a stateless JSON C ABI over `dart:ffi` for mobile (see Implementation status). Protocol logic, wire formats, trust rules
   and validation live there once; clients only provide storage, networking and
   UI. The never-used `synvora-crypto` crate is removed.
3. **v3 wire format** binds every message to its context: the Megolm plaintext
   is a JSON payload carrying `channel_id` and a client message nonce, checked
   on decrypt, and receivers reject a reused `(session_id, message_index)`
   carrying a different message id (replay). Room keys received over Olm are
   bound to the sending device's pinned Ed25519 identity.

## Compatibility guarantees (users are in production)

- **No message ever becomes unreadable.** The v2 decrypt path is kept forever
  (frozen, read-only once writing switches). Device RSA keys are never deleted
  and keep travelling with backups and device transfers, so old devices, new
  devices (via transfer/backup/history share) and history all keep working.
- **Read before write.** Clients first ship the ability to *read* v3 while
  still *writing* v2. A conversation switches to writing v3 only when every
  member device advertises v3 support (capability flag on device
  registration). No flag day; an outdated client sees "update to read this
  message", never data loss.
- **The v2 format is frozen**: no new features are added to it.

## Consequences

- Forward secrecy for content (per Megolm session ratchet; full FS for Olm
  traffic) and post-compromise recovery through session rotation.
- O(devices) Olm work only when a session is (re)shared, not per message.
- New backend surface: device key bundles, one-time key upload/claim,
  to-device message queue, per-device capability flags.
- CI gains a Rust→WASM build for web and a Rust toolchain for mobile jobs.
- History shared with late joiners moves from per-message keys (v2) to Megolm
  session exports at a message index.

## Rollout phases

0. This ADR; remove `synvora-crypto`; correct docs.
1. `synvora-e2ee` core: device account, Olm, Megolm, v3 payload, replay and
   context checks, pickling, history export — fully unit-tested in Rust.
2. Bindings: WASM (web/desktop), JSON C ABI over `dart:ffi` (Android/iOS).
3. Backend: key bundles, one-time keys, to-device queue, capability flags.
4. Clients read v3 (still write v2); conformance vectors for v3.
5. Per-conversation switch to writing v3 when all member devices support it.

[vodozemac]: https://github.com/matrix-org/vodozemac

## Implementation status (2026-10-04)

Phases 0–5 shipped. Where the implementation refines the plan above:

- **Mobile bindings:** one stateless entry point `synvora_e2ee_call(json) →
  json` (`src/ffi.rs`) instead of flutter_rust_bridge — Dart owns every
  pickle, no object lifetimes cross the boundary. Built by
  `scripts/build-e2ee-mobile.sh` (Android `.so` via cargo-ndk, iOS
  xcframework via a local pod).
- **Capability flag:** a device "supports v3" when it has published a signed
  bundle (`devices.olm_device_keys`); no separate flag. v2-only devices idle
  for more than `SYNVORA_E2EE_STALE_DEVICE_DAYS` (default 30, activity =
  WebSocket connect) are left out of the directory so a forgotten session
  cannot pin a conversation to v2; if it returns it reads only what is sent
  after it upgrades, like a newly linked device.
- **Pending vs undecryptable:** senders queue the room key before posting the
  message, so a key still missing after a to-device sync that started after
  the message was first seen will never arrive; the message is treated as
  undecryptable (hidden, as with v2) until new keys are imported.
- **Replay records:** clients store one `(session, index) → message id` record
  per message (IndexedDB transaction on web, append-only log on mobile) rather
  than the serialized `ReplayGuard` map, which grew with every chat. Same
  rule, constant cost.
- **Coverage beyond text:** attachments carry their AES file key + metadata
  in a Megolm message (`attachment:<id>` as replay id); server-voice room keys
  go over Olm with room/version inside the ciphertext; history shares and the
  web passphrase backup export Megolm sessions (imported as *forwarded*;
  clients label such messages "unverified history").
- **Device verification carries over:** each device signs its v3 bundle with
  its v2 identity key (the Ed25519 key behind the safety fingerprint; signing
  input `DeviceKeys::identity_signing_input`). The server checks it on upload,
  clients check it again; a present-but-invalid signature disables the
  bundle. A device the user verified is therefore verified for v3 too, and
  **strict mode** writes v3 only when every member device is verified and
  vouched for this way (otherwise it stays on v2, which skips unverified
  devices). A device appearing next to known ones raises the same "new
  device" notice as v2.
- **Shared protocol rules (`policy` module):** who a conversation is
  encrypted to (rollout rule, strict mode, per-device usability), directory
  entry checks (bundle bound to its listed user/device, self-signed, v2
  identity vouching), the attachment payload format and voice-key room
  binding live in the core and are exposed to both clients (WASM functions /
  FFI ops). Clients keep storage, network, locks, the pending→undecryptable
  timer and signing with the v2 identity (non-extractable on the web).
