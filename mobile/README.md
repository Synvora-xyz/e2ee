# Mobile client modules

The E2EE modules of Synvora's Flutter app (iOS and Android). The core is
the same Rust crate as on the web, called through a JSON C ABI
(`crates/synvora-e2ee/src/ffi.rs`) from
`lib/core/crypto/e2ee_v3/core_ffi.dart`.

| Module | Role |
|---|---|
| `lib/core/crypto/e2ee_v3/` | FFI binding, v3 engine, v3 attachments |
| `lib/core/crypto/message_e2ee.dart` | v2 envelope |
| `lib/core/crypto/recipient_policy.dart` | Which devices may receive a key |
| `lib/core/crypto/message_device_pins.dart` | Trust-on-first-use pins |
| `lib/core/crypto/cross_signing.dart` | Cross-signing |
| `lib/core/crypto/identity_sync.dart` | Verified identities across own devices |
| `lib/core/crypto/contact_safety_code.dart` | Contact safety code |
| `lib/core/crypto/encrypted_reactions.dart` | Encrypted reactions |
| `lib/core/crypto/history_share.dart`, `history_share_seal.dart` | History sharing with new members (sealed share, key over Olm) |
| `lib/core/crypto/history_transfer.dart`, `history_transfer_flow.dart` | History transfer between own approved devices (key over Olm) |
| `lib/core/crypto/e2ee_viewer.dart` | Keeps pins and strict mode per signed-in account |

These files are excerpts: they import the app's network, storage and model
layers, so they do not build on their own here. The tests in `test/` run in
the Synvora app's CI (`flutter test`), against the same vectors as the web
client (`test-vectors/`), so the two implementations are held to identical
results.
