# ADR 0003 — Contact verification shared across a user's own devices

**Status:** Accepted (2026-10-20): option B, cross-signing. Built on web,
desktop and mobile; see "Decision" and "Implementation" below.
**Related:** ADR 0002 (E2EE v3), `docs/D-e2ee-plan.md`.

## Context

Contact verification (safety code / QR, shipped 2026-10) is stored per
device: `verifiedAt` on the TOFU pins in `web/src/lib/messageDevicePins.ts`
(localStorage) and `mobile/lib/core/crypto/message_device_pins.dart` (secure
storage). Consequences:

- A user who verifies Bob on their phone sees Bob as unverified on their
  laptop and must compare the code again on every device.
- Linking a new device (transfer, backup restore) starts with no
  verifications, so strict mode on that device blocks every verified chat
  until each contact is re-verified.
- Trust is per *device*: each device has its own v2 Ed25519 identity, which
  also vouches for its v3 bundle (ADR 0002). There is no per-user key, so
  when Bob adds a device, Alice's verification of Bob does not extend to it.
  She has to verify again, which teaches users to ignore the prompt.

Signal solves the first two with a per-account identity. Matrix uses
cross-signing: a master key, a self-signing key for one's own devices, and a
user-signing key for verified contacts.

## Options

### A. Sync verification records between one's own devices (no new keys)

A device that verifies a contact sends the record to the user's other
devices over Olm (to-device kind `verification`). The record is
`{user_id, devices: [{device_id, identity_key, public_key}], verified_at}`,
or `{user_id, revoked_at}` to stop trusting. The record is also included in
the encrypted backup and in device transfers.

- Receivers accept a record only from a device of their own account whose
  identity they already trust: a device that is verified, or the sender of
  the transfer that set this device up. They apply it only if the listed
  keys match what the directory and their own pins show for that contact.
  An imported record never upgrades a key the receiver has not seen.
- No change to the wire format of messages, no server changes beyond
  queueing to-device messages (already there).
- Does **not** solve "Bob added a device": per-device trust stays.
- Effort: about a week on both clients, plus tests. Low risk; the server
  learns only that encrypted to-device messages were exchanged.

### B. Cross-signing (per-user master key)

Each account gets a master key (Ed25519), held encrypted in the backup and
on devices the user approves. The master key signs:

1. a self-signing key that signs each of the user's own devices;
2. a user-signing key that signs the master keys of contacts the user has
   verified.

Verifying Bob once (comparing master-key-based codes) then covers all of
Bob's current and future devices that his self-signing key signs. The
signatures are published through the server, so verifications appear on
every device of the user.

- Solves all three problems. This is the model of Matrix/Element, so it is
  well understood; vodozemac does not ship it, so the signing rules would
  live in `synvora-e2ee` (`policy`) for both clients.
- Needs: new key tables and endpoints, a bootstrap flow on the first
  device, master-key recovery (passphrase/backup), migration of existing
  verifications (re-sign pinned devices the first time the master key is
  set up), safety codes over master keys (new code version; v2 codes stay
  readable for devices without one), strict mode rules over signatures.
- Effort: several weeks; touches the trust root, so it deserves an external
  review before release.

## Recommendation

Ship **A** now: it removes most of the daily friction with small risk and
no format change. Plan **B** as the next E2EE milestone, with its own ADR
amendment covering key recovery and the code format. If B ships, A's record
format becomes a migration input: verified pins are re-signed with the
user-signing key.

## Decision

The project owner chose **B directly** (2026-10-20). Option A is not built.
The account's private keys may be stored in the passphrase-encrypted backup
(web): restoring it approves a new device.

## Implementation

Core rules live once in `crates/synvora-e2ee/src/cross_signing.rs`
(WASM for web/desktop, FFI for mobile); clients only store, fetch and call.

**Keys.** Three Ed25519 keys per account: master (identity), self-signing
(signs own devices), user-signing (signs verified contacts' master keys). The
master signs the other two. Signed strings are domain-tagged
(`synvora-xsign/1/...`) and newline-joined; fields are decimal ids and base64
keys, so they cannot be confused.

**Device signature.** The self-signing key signs
`(user, device_id, v2 identity key, RSA message key)`. The v2 identity
already signs the device's v3 bundle, so one chain covers every key a message
can be encrypted to. Each device also *endorses* the master key with its v2
identity: that lets a contact who verified the device the old way (per
device) carry the verification over to the master key without comparing a
code again (`migrateLegacyVerification`).

**Anchor.** A device trusts only the master key it anchored: one it created,
one restored from the backup, or one confirmed by comparing a 60-digit
device-approval code (or QR) with an already approved device. The code is
SHA-512 over `synvora-device-approval-v1`, the user id, the master key as the
approved device knows it, and the new device's keys as it knows them, so a
match rules out a swapped master key and a swapped device. After a match the
approved device signs the new one and sends it the private keys over Olm, only
to the v3 bundle signed by the compared identity; the new device adopts them
only if they are the private half of the master key it anchored. The old
"device history transfer" pairing code is short, so it never carries these
keys.

**Contacts.** The safety code is SHA-512 over `synvora-contact-safety-v4` and
both users' `user_id:master_key:device_list_hash` (QR prefix
`synvora-verify:3:`; `-` for an account without a device list); when neither
account has one it is v3, over `user_id:master_key` only (QR prefix
`synvora-verify:2:`). The verification is kept on the master key, so adding
a device does not undo it, but the code changes with either device list
(see the addendum). A contact is:
- *verified* when this user's (anchored) user-signing key signed their
  current master key and every key a message could be encrypted to is
  cross-signed;
- *verified, unapproved device* when one of their devices is not signed by
  their self-signing key (the "Bob added a device" case is now visible
  instead of silent);
- *changed* when this user signed an older master key of theirs.
When either side has no cross-signing yet, the per-device code (v2) and pins
still apply.

**Who receives keys** (messages, attachments, reactions, call room keys):
one pure rule, `recipientPolicy.ts` / `recipient_policy.dart`, applied
before encrypting. For a contact with cross-signing, only devices its owner
signed — under the identity the user verified or, if never verified, under
the identity first seen (trust on first use of the *identity*, so the
server cannot slip in a device: it cannot sign one). If the identity
changes, sending stops until the user compares codes or accepts the change.
Verified contacts also keep devices verified by code; strict mode accepts
only verified devices; own devices need the account's signature. The
verified and first-seen identities live in an identity manifest shared by
the account's approved devices (`identity_records.rs`): sealed under a key
derived from the user-signing secret, versioned (server accepts only
increasing versions; devices refuse anything below the highest version they
know, and the approving device passes that floor to a new device over Olm),
merged entry by entry by causal revision (never by clock; concurrent
decisions resolve to the more restrictive); uploads are signed by an approved device's
identity, one version at a time, each naming the hash of the one it
replaces (a hash chain the server stores and serves; devices verify every
link from the last version they verified, so no gap or graft is accepted).
Devices remember the hash of every version they know and exchange
checkpoints (version + hash) over Olm, acknowledged and retried until
acknowledged, so a server showing devices different histories is caught as
soon as one checkpoint gets through (the account is then closed until an
identity reset); a server that withholds every such message indefinitely
is not detected (no transparency log). Freshness counts only within the current
session (cleared on account events and reconnects); first-sight records are
created under a lock and used only once uploaded; approvals require a
successful sync; the passphrase backup carries the sealed records and their
checkpoint (the exact sealed text, checked against it on restore; the
identity is derived from the backup's own keys and never replaces one the
device already trusts, and nothing is restored when it does not match;
the server stores a backup only while the identity it was made under is
still the account's, checked atomically against resets); a
restored device verifies the chain from it, reads the backed-up records as
unverified and trusts no first sight until an established (not restored)
device vouches for a checkpoint at least as recent as the backup's. The
server bounds history per account (versions, bytes, upload rate); a device
too far behind stays restricted until the user explicitly realigns it on a
vouched checkpoint (never automatically, which could hide a fork). Until a device is approved and synced, every contact
with an identity is `unknown` (closed). Older-app trust on first use also
needs the app build to allow it (`LEGACY_TOFU_BUILD_ALLOWED`), so a release
can close it independently of the server (closed in the 2026-11-11 builds). Only never-verified
contacts without cross-signing, while the server admits older apps (it
announces its minimum level; clients only let it go up), remain
trust-on-first-use per device.

**Server** (`routes/cross_signing.rs`, migration 056): stores public keys,
device signatures, endorsements and user signatures (served only to their
signer), checks every signature with the same core to keep garbage out, and
serializes first uploads. Replacing keys ("reset identity") requires the
password (and 2FA when enabled); accounts with neither (social login only)
confirm with a one-time code sent by email (`step_up.rs`). The endpoint is in
the strictest rate-limit class. A reset drops the account's device and user
signatures. The *first* upload needs no re-authentication, so the identity
can be created silently on update: a stolen session that claims it first
gains nothing hidden, since the user's devices then ask to be approved and
the user can reset with the password. Clients never rely on the server's checks.

**Bootstrap.** The first device of an account that updates creates the
identity. The account's other devices show "approve this device" until
approved; messaging keeps working meanwhile.

**Limits.** The master key private part lives on every approved device (no
offline master); a compromised approved device can approve devices and sign
contacts until the identity is reset. Device signatures cannot be revoked
except by revoking the device or resetting the identity.

## Addendum (2026-10-26): signed device list and revocation

A self-signing signature over a device cannot be withdrawn, and the
account's private keys (master, self-signing) are shared by its approved
devices: a stolen device holds them too and can sign any device. Removal is
therefore enforced by a **device list** (`synvora-e2ee` `DeviceList`) whose
authority is per device, not per account:

- each version names its devices and every device ever revoked as
  (device id, identity key) pairs, its version and its parent's hash;
- it is signed by the self-signing key **and by its author device's own
  identity key**; the author must be current in the previous version
  (`check_device_transition`), so a revoked device cannot write a version
  that re-admits it;
- revocations only grow, and no revoked key can be current again; a device
  that leaves the list must be revoked, not just dropped;
- devices are added only by an explicit approval on a current device,
  never because the server lists a signed device (a stolen device can sign
  any device with the shared keys).

The server keeps the whole history and accepts only the next version of the
stored one (it runs the same transition check and requires the author to be
an active device). Clients keep a checkpoint — the newest version they
verified, whole, with its hash — and verify the chain from it
(`check_device_chain`): a different list at the same version is a fork, an
older or missing one a rollback; either fails closed. Without a checkpoint
the chain is verified from version 1, page by page (the server returns
500 versions at a time; each page is verified from the previous one). The
checkpoint moves only forward, under the trust commit lock, and a check is
redone if another tab moved it meanwhile. A signed device is accepted only
when the newest verified version names it with that exact key; an approval
sends the account keys only once the verified list names the new device,
and payloads between the account's own devices are accepted only from a
device the list names.

The server side also makes removal stick: a removed device's key can never
be registered again (a new key is needed, approved like any new device),
and removing a device ends the sessions bound to it. Every session binds
itself to its device when it starts (registration and binding are one
transaction), and the apps do no E2EE work until that succeeded.

A device being approved has no checkpoint yet, so the device-approval code
(`synvora-device-approval-v2`) also covers the hash of the newest list
version each side verified: the codes differ if the server shows the new
device an older version (from before a removal) or a branch a removed
device forked. On confirming, the new device's checkpoint must still be
that version or a later one, and it adopts the account keys only once its
verified list names it and passes through the version the sender sends
with them. Every list version another own device vouches for (with the
keys, with a records checkpoint) or the passphrase backup holds is a
required point: the verified history must contain exactly that version, a
higher one is not enough (it may be another branch). The backup carries the
list checkpoint; a restored device keeps its own list in quarantine until
it is approved by a code comparison with one named device — a confirmation
from a device that only the quarantined list vouches for does not count.
The approval code also covers the approving device (id and identity key),
and the new device takes the keys and its first checkpoints only from it. Without a list the code is the
original one. The contact safety code likewise covers each account's newest
verified list hash (`synvora-contact-safety-v4`).

The identity records are sealed with a key every approved device holds, a
removed one too, so each version also carries its author: the server keeps
the device's upload signature with it, and clients accept a new newest
version only when its author is current in the verified list (or a current
device vouched for exactly that version over Olm). A device whose newest
version has an author that is no longer current writes the next one, so
the others can follow. The user-signing signature over a contact never counts
as a verification.

Limits: a client that never saw the newer versions can be shown a fork from
before them (no transparency log). A removed device keeps the account's
keys: it cannot write the list or the records, but it can read the records,
and with the master key it can still replace the account's identity;
contacts then see an identity change (and stop sending until it is
checked), so the takeover is visible but not prevented. Removing a device
that may be in someone else's hands should be followed by an identity
reset.
