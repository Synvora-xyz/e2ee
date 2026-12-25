# Synvora end-to-end encryption: guide for security reviewers

This guide is for external auditors and researchers. It says what is
encrypted, how, where the code is, and how to check the claims made on the
public page [synvora.xyz/encryption](https://synvora.xyz/encryption). Design
decisions are in [`docs/adr/`](adr/). Report findings as described in
[SECURITY.md](../SECURITY.md).

## Scope and claims

| Surface | End-to-end encrypted | Notes |
|---|---|---|
| Direct messages and group DMs | Always | v3 (Megolm) when every member device supports it, v2 otherwise |
| Server text channels | Only when an admin turns encryption on | Otherwise the server reads them (search, moderation) |
| Attachments in encrypted chats | Yes: content, name, type, preview | Server sees the ciphertext size |
| Edits, history shared with new members | Yes | History share: max 100 messages / 14 days |
| Reactions in encrypted chats | Yes (since 2026-10-20) | Server sees *that* a user reacted to a message, not the emoji |
| Server voice/video (LiveKit) | Yes | Frame encryption; room key made by a "leader" device, sent over Olm. The apps refuse to join a room the server sets up without it |
| DM calls | Yes, between apps from 2026-10 on | WebRTC peer-to-peer (DTLS-SRTP); each device signs the DTLS fingerprints of its offer and answer. With older apps the call is encrypted but the signaling server is trusted, until `SYNVORA_MIN_CLIENT_LEVEL=2` |
| Push notifications | No content for encrypted chats | Settings can also hide sender, server and channel names |
| Profile, server/channel/group names, reactions in unencrypted channels | No | |

The server always sees metadata: who talks to whom, when, sizes, devices
and their public keys, presence and typing indicators.

## Wire formats

Readers pick the format from the `v` field of the base64 JSON in
`messages.ciphertext` and `attachments.e2ee_key_ciphertext`.

### v3 — Olm + Megolm (current, ADR 0002)

- Library: [vodozemac] (Apache-2.0, audited 2022), wrapped by the shared
  Rust crate `crates/synvora-e2ee`:
  - `group.rs`: Megolm sessions, payload binding and replay check;
  - `olm_channel.rs`: Olm device-to-device messages;
  - `device.rs`: device bundles and their signatures;
  - `policy.rs`: who a conversation is encrypted to, and how directory
    entries are checked.
- One implementation for all clients:
  - web/desktop use WASM, built by `scripts/build-wasm.sh` into
    `web/src/lib/e2ee/pkg`;
  - mobile uses a JSON C ABI over `dart:ffi`
    (`crates/synvora-e2ee/src/ffi.rs`).

  The app repository's CI fails when the binaries it ships were not built
  from the current crate sources.
- The Megolm plaintext binds `channel_id`, the sender and a nonce. Receivers
  also keep one record per `(session_id, message_index) → message id`, so
  the server cannot replay a ciphertext as another message.
- Room keys travel over Olm *before* the message. A key still missing after
  a key sync that started after the message was seen is treated as
  "never coming": the message is hidden, not shown as an error.

### v2 — per-recipient envelope (frozen, readable forever)

- AES-GCM-256 content key, wrapped with each recipient device's RSA-OAEP-2048
  (SHA-256) key, and an Ed25519 signature by the sender device.
- Still written for conversations with v2-only devices and in strict mode,
  but never to a device this account once saw with a valid v3 bundle: the
  server decides who lists a bundle, and hiding one must not push a
  conversation back to v2, whose signature binds no conversation or message
  id. Such a conversation is not written at all (`web/src/lib/e2ee/v3WritePolicy.ts`,
  `mobile/lib/core/crypto/e2ee_v3/v3_write_policy.dart`, shared cases in
  `test-vectors/v3-write-policy-vectors.json`); call room keys follow the same rule.
  A build switch (`V2_WRITE_BUILD_ALLOWED` / `ApiClient.v2WriteBuildAllowed`)
  stops v2 writes entirely; it is off since 2026-11-11: a conversation that
  cannot be written in v3 is not written, and v2 stays readable.
- Two independent implementations (TypeScript and Dart), held together by
  shared vectors in `test-vectors/e2ee-test-vectors.json`:
  - web: `npm run test:e2ee-vectors`;
  - mobile: `flutter test test/e2ee_vectors_test.dart`.
- Every envelope must carry a valid signature. Unsigned (v1) payloads are
  rejected whatever their date: they prove no author, and the message id
  that would date them is chosen by the server.
- The signer must be the author the server shows: for messages and, on
  both clients, for attachments (an attachment moved into another user's
  message is rejected).

### Encrypted reactions

- The server stores an opaque random id (`e2ee:<32 hex>`) and a ciphertext
  of `{type: "reaction", message_id, reaction_id, emoji}`, encrypted like a
  message. v2 reactions must be signed.
- Clients reject a payload whose message id or reaction id does not match
  where the server put it.
- Code: `web/src/lib/reactions.ts`, `mobile/lib/core/crypto/encrypted_reactions.dart`.

### Calls

- **Setup fails closed.** The server says how a call is carried and
  whether its media is encrypted; the apps do not take its word for it
  (`callSetupRefusal` in `voiceKeyRules.ts` / `voice_key_rules.dart`, shared
  cases in `test-vectors/voice-key-vectors.json`): a DM call is peer-to-peer only, and
  a server call over LiveKit is joined only with media encryption on, a
  named leader and a room key, before any track is published. A server
  call whose configuration cannot be loaded is not joined.
- **Peer-to-peer calls (DMs; server rooms without an SFU).** DTLS-SRTP
  encrypts the media, and WebRTC checks the peer's certificate against the
  fingerprints in the SDP; so each device signs, with its v2 identity key,
  `callSdpStatement` (the call, both users, its device id and identity key,
  the SDP's fingerprints). The receiver rebuilds it from the SDP it got and
  applies it only if the signature holds and the device passes the sender
  rule (approved by its user, as for messages). A signaling server that
  swaps the fingerprints to sit in the middle cannot sign the swap. Offers
  without a signature come from apps below level 2: refused, since
  `LEVEL1_PEERS_BUILD_ALLOWED` / `ApiClient.level1PeersBuildAllowed` is
  false (2026-11-11).
- **Server voice/video (LiveKit).** Audio, video and screen share are
  encrypted frame by frame in the client by LiveKit's end-to-end encryption
  (the `livekit-client` E2EE worker, AES-GCM; web:
  `web/src/workers/livekitE2ee.worker.ts`); the SFU forwards encrypted
  frames. The 256-bit room key is generated by one participant device (the
  "leader") and sent to the others over Olm, or as a signed v2 envelope to
  devices without v3, never to a device the trust policy excludes. The
  encrypted content always names the room and key version (v2:
  `{type: "synvora-voice-room-key-v2", server_id, channel_id, e2ee_version, key}`).
  A device decrypts a key only for the call it is in or joining, only from
  the participant device that relayed it (Olm channel, or a v2 signature by
  that device), and only if the content names that room and version; it
  installs it only for a version newer than its current key and only if it
  came from the device named leader for that version — which must be a
  device its user's identity approved (the sender rule below): the server
  names the leader, but cannot name a device of its own. The relay cannot
  replay a key from another room, deliver an old one late, substitute
  another participant's, or appoint a leader it controls. Code: `web/src/lib/e2ee/voiceKeys.ts`,
  `web/src/lib/e2ee/voiceKeyRules.ts`, `mobile/lib/core/crypto/voice_key_rules.dart`
  (shared cases: `test-vectors/voice-key-vectors.json`), `crates/synvora-e2ee/src/policy.rs`
  (`validate_voice_key`). The call managers that use them are part of the app.
- **DM calls.** WebRTC peer to peer, protected by DTLS-SRTP; there is no
  extra application-level layer.

## Trust model

- **Pins (trust on first use).** Each client pins every contact device's
  keys on first sight (`web/src/lib/messageDevicePins.ts`,
  `mobile/lib/core/crypto/message_device_pins.dart`). A changed key raises
  a warning. Pins, sender pins and strict mode belong to the signed-in
  account (stored per account and contact: `web/src/lib/e2ee/viewer.ts`,
  `mobile/lib/core/crypto/e2ee_viewer.dart`), so another account signing in
  on the same device never inherits them.
- **Vouching for v3 keys.** Each device signs its v3 bundle with its v2
  Ed25519 identity. The server checks the signature on upload and clients
  check it again; an invalid signature disables the bundle.
- **Verification.** Contacts are verified by comparing a 60-digit safety
  code or scanning a QR. The code is SHA-512 over
  `synvora-contact-safety-v2` and both users' sorted
  `userId:deviceId|identityKey|publicKey` tuples. Shared vectors are in
  `test-vectors/contact-safety-code-vectors.json`, and CI runs them on both clients.
- **Cross-signing (ADR 0003).** Each account has a master key that signs a
  self-signing key (signs the account's devices) and a user-signing key
  (signs verified contacts' master keys). Contacts compare a safety code
  over both accounts' master keys and the hash of each one's newest
  verified device list (`synvora-contact-safety-v4`, QR prefix
  `synvora-verify:3:`; v3, over the master keys only, when neither account
  has a device list). The verification is kept on the master key, so a
  device added later does not undo it, but the code itself changes with the
  lists. A new own device is approved by comparing a 60-digit device code
  (covering the device list and the approving device) with that device; the
  private keys then travel over Olm, only to the compared identity's v3
  bundle. A device approved before it could receive them (its v3 bundle not
  published yet) asks the account's approved devices for them, with
  backoff, and the approving device also retries for a few minutes; a
  request is answered only for a device the identity signed whose v3 bundle
  that signed identity key vouches for. Code: `crates/synvora-e2ee/src/cross_signing.rs`,
  `web/src/lib/e2ee/crossSigning.ts`, `mobile/lib/core/crypto/cross_signing.dart`.
- **Who receives.** One rule for every key (messages, attachments,
  reactions, call room keys), checked before encrypting
  (`web/src/lib/recipientPolicy.ts`, `mobile/lib/core/crypto/recipient_policy.dart`):
  for a contact with cross-signing, only devices their identity signed —
  the identity the user verified, or the one first seen; a changed identity
  stops sending until checked or accepted. Strict mode: only devices the
  user verified. Never-verified contacts without cross-signing remain
  trust-on-first-use with warnings (only while the server admits older
  apps). Verified and first-seen identities are kept in a sealed,
  versioned manifest shared by the account's approved devices
  (`crates/synvora-e2ee/src/identity_records.rs`); anything
  uncertain (device not approved, records not synced) fails closed.
  Manifests form a hash chain (parent hash sealed inside and signed on
  upload); devices verify every link and pin a hash per version, and
  exchange acknowledged checkpoints over Olm: server equivocation is
  detected once one checkpoint gets through between two devices (not if the
  server withholds all of them: no transparency log).
- **Whose content is accepted.** The same rule, applied to the sender
  (`senderVerdict` in the same files), before content is shown or used:
  v2 envelopes (messages, attachments, reactions, history shares, call
  keys), Megolm messages (checked at decryption against the device that
  sent the session, so a trust change applies to keys already received),
  and Olm payloads such as call room keys. A device its user's identity did
  not approve — e.g. one the server lists under them — cannot author
  anything, even with valid signatures of its own; a pinned key that
  changes is refused unless the user's identity vouches for the new one.
  Content claiming this very device (its user and device ids) is accepted
  only with this device's own key, never judged as another device's.
  When trust cannot be judged yet (this device not approved, records not
  synced) the content waits and is read again later, it is never shown as
  the sender's first. A device no longer listed — removed, or revoked by
  its identity's device list — keeps exactly the content this device
  accepted from it before (recorded per envelope signature or Megolm
  message) and nothing new: no new messages, Megolm indices, Olm payloads
  or call offers, whoever holds its keys. Payloads between the account's
  own devices (identity keys, records checkpoints, key requests, history)
  are accepted only from a device current in the verified device list whose
  current v3 bundle is the key Olm authenticated (`approvedOwnSender`). Each decision is taken against one trust generation
  (`stableTrust.ts` / `stable_trust.dart`): if an identity, device or
  connection change happens while it reads the state or writes its pins,
  the verdict is dropped, the writes are undone and it is taken again
  (after three unsettled tries the content waits). Accepted senders are
  remembered for at most 30 seconds, and only within one generation. Forwarded Megolm copies (history shares by someone
  else, backups) are labelled "unverified history"; the device that
  forwarded them passed the rule when the share was opened.
- **Device lists and revocation.** The account's private keys are shared
  by its approved devices, so a signature by them proves nothing about which
  device speaks. Removal is enforced by a device list chain (ADR 0003
  addendum, `DeviceList` in `cross_signing.rs`): each version is signed by
  the account's self-signing key and by its author device's own identity
  key, the author must be current in the previous version, versions are
  hash-chained, revocations only grow and a revoked key is never current
  again; devices are added only by an explicit approval. Clients verify the
  chain from their last verified version and fail closed on a fork or a
  rollback; a signed device is accepted only when the newest verified
  version names it, and an approval sends the account keys only once the
  verified list names the new device. A removed device's key cannot be
  registered again, and its sessions end with it (each session binds itself
  to its device when it starts, in the same transaction as the
  registration). A device being approved starts without a checkpoint: the
  approval code covers the hash of the newest list version each side
  verified, so a server cannot show it a version from before a removal, and
  it adopts the account keys only once its verified list names it and
  passes through the version the sender sent with them. Any list version
  another own device vouches for (or the backup holds) is a required point:
  the verified history must contain exactly it, a higher version is not
  enough. A device restored from the backup checks the list from the
  backup's checkpoint and keeps its own list in quarantine until it is
  approved by a code comparison with one named device (no confirmation from
  a device the quarantined list itself names counts). The approval code
  covers the approving device's id and identity key, and the new device
  takes the keys and its first checkpoints only from that device.
- **Contact codes.** The contact safety code covers both master keys and
  the hash of each account's newest verified device list, so both sides
  must see the same devices when they compare.
- **Identity records and their author.** The records are sealed with a key
  every approved device holds, a removed one too. Each version is therefore
  also signed by its author device (the server keeps that signature), and a
  new newest version is accepted only from a device current in the verified
  device list (or vouched for by one over Olm); devices rewrite a newest
  version whose author is no longer current. Signatures of the
  user-signing key over contacts never count as a verification. Limits: no transparency log (a client that never saw a newer
  version can be shown a fork from before it); a removed device still holds
  the account keys, so it can read the records and, with the master key,
  replace the account's identity, which contacts see as an identity change.
  After removing a device that may be in someone else's hands, reset the
  identity.
- **Account-level key retired (S-4).** Clients encrypt only to per-device
  keys; the server stops serving the old account key once
  `SYNVORA_MIN_CLIENT_LEVEL >= 1`.

## Keys at rest and recovery

- **Web.** The device keys are used through non-extractable WebCrypto keys
  in IndexedDB. A copy of the private keys, sealed under a local
  non-extractable AES key, is kept for the optional backup
  (`web/src/lib/browserKeyVault.ts`): code running in the page can use it,
  as it can use the keys themselves.
- **Mobile.** Keys are in the platform secure storage (Keychain or
  Keystore).
- **Key backup (web).** Optional, stored by the server. Encrypted with
  AES-GCM under a random 160-bit recovery key that the app generates and
  shows once (HKDF-SHA256, `web/src/lib/e2eeBackup.ts`); the key is never
  stored on the device, and updating the backup requires it. An upload
  names the backup it replaces (SHA-256 of its blob, or none); the server
  refuses it (409) if another device stored a newer one meanwhile, so a
  recovery key just shown to the user cannot be silently invalidated. Backups made
  before October 2026 used a user-chosen passphrase (PBKDF2-SHA256,
  210,000 iterations): they can still be restored, but no client writes
  that format and the server refuses new uploads in it. Flow: `web/src/lib/e2ee/backup.ts`.
- **History transfer between own devices.** The history is encrypted
  under a fresh AES-GCM key bound to the account, the transfer and both
  device ids; the key and the blob's hash go over Olm, only to a device the
  account's cross-signing identity approved, and the receiver accepts them
  only from such a device. There is no code to compare and the relay can
  neither read nor replace the history (`web/src/lib/deviceHistoryTransfer.ts`,
  `web/src/lib/e2ee/historyTransfer.ts`,
  `mobile/lib/core/crypto/history_transfer.dart`; shared vector
  `test-vectors/history-transfer-vectors.json`).
- **Imported history at rest.** Text received by a history transfer or a
  history share is kept on the device for the account that imported it and
  for its chat, message and author, and shown only for that exact
  combination: the server cannot have it displayed in another chat or
  under another author by reusing a message id, and another account
  signing in on the same device sees none of it (`web/src/lib/importedHistoryStore.ts`,
  `mobile/lib/core/storage/imported_history_store.dart`).
- **History sharing with new members.** The share (per-message keys for v2
  messages, Megolm sessions from the oldest shared message on for v3 ones)
  is encrypted under a fresh AES-GCM-256 key bound to the chat, the sharing
  device and the recipient, and stored on the server. The key and the
  blob's SHA-256 go over Olm, before the share is stored, to the
  recipient's devices the sender's recipient rule allows. The recipient
  opens it only with a key Olm authenticated from a device its owner
  approved, whose user and chat match the server's record
  (`web/src/lib/historyShareSeal.ts`, `web/src/lib/historyShare.ts`,
  `mobile/lib/core/crypto/history_share_seal.dart`,
  `mobile/lib/core/crypto/history_share.dart`; shared vector
  `test-vectors/history-share-vectors.json`). Shares from before 2026-11 are signed
  v2 envelopes, still read.
- **Server-side data.** Account passwords are hashed with Argon2. The server
  never receives private keys or plaintext of encrypted conversations.

## Known limitations

- **v2 secrecy.** v2 has no forward secrecy or post-compromise security.
- **Megolm secrecy.** Megolm gives forward secrecy only per session
  rotation, by design, so history can be shared.
- **Replay of v2 content.** A v2 signature covers the content, not the
  conversation or message id: the server can show an old v2 message again,
  or in another conversation the same reader is in. New writes avoid v2
  wherever v3 was ever available (above); old v2 content stays readable.
- **Group membership.** Membership is asserted by the server.
  - A malicious server can add a device or member to a conversation.
  - Clients show a "new device" notice when that happens.
  - Strict mode blocks it for verified contacts.
- **Which channels are encrypted.** Direct messages and groups always are:
  clients do not ask the server. For a server's channels encryption is a
  setting, and the server says whether it is on.
- **One-time keys.** Claiming a device's keys takes a shared server,
  conversation or friendship, and an account gets at most 10 a day per
  device. Several accounts together can still use up an offline device's keys;
  there is no fallback key yet, so new Olm sessions to that device then wait
  until it uploads more.
- **Metadata.** Metadata is visible to the server (see above).
- **Older app versions.** Old versions can still send reactions in the
  clear in encrypted chats. The server accepts them for compatibility.
- **Apps from before 2026-11-11.** The three build switches are off in
  current apps (`LEGACY_TOFU_BUILD_ALLOWED`, `V2_WRITE_BUILD_ALLOWED`,
  `LEVEL1_PEERS_BUILD_ALLOWED`). Older level-2 apps keep them on but follow
  the minimum level the server announces (`SYNVORA_MIN_CLIENT_LEVEL=2`);
  against a server announcing 0 to a fresh install of such an app:
  - a contact without cross-signing is trusted on first use;
  - a conversation never seen with a v3 device can be written in v2 when the
    server lists only v2 devices for it;
  - a call with a level-1 app trusts the signaling server for the DTLS
    fingerprints.
- **Removing a device is not an identity reset.** A removed device keeps
  the account's keys: it can no longer write the device list or the
  identity records, but it can read the records and, with the master key,
  replace the identity (visible to contacts). Reset the identity after
  removing a device someone else may hold.

## How to reproduce the checks

```bash
cargo test --locked                 # core protocol tests (Rust)
scripts/build-wasm.sh               # WASM build of the core, used by the web tests
cd web && npm ci && npm test        # typecheck, vectors, v3 core, contact code, recipient policy,
                                    # identity sync, backup, history transfer, imported history,
                                    # call setup and signed offers, v3/v2 write policy,
                                    # stable trust decisions
```

The Dart tests in `mobile/test/` run inside the Synvora app, whose modules
they import; see [`mobile/README.md`](../mobile/README.md).

[vodozemac]: https://github.com/matrix-org/vodozemac
