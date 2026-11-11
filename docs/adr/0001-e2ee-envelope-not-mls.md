# ADR 0001 — E2EE: per-recipient envelopes, not MLS

**Status:** Accepted (2026-07-12, decision by project owner; MLS code removed the same day)
**Supersedes:** the MLS (RFC 9420) target architecture described in the historical sections of `docs/D-e2ee-plan.md`

## Context

Synvora's design documents originally targeted MLS via `openmls`. In practice
MLS never shipped: `synvora-crypto::mls` was an 84-line stub, the `/mls/*` API
stored opaque blobs no client consumed for encryption, and the crypto that
actually protects messages has always been the client-side envelope scheme.
Keeping both in the tree created real bugs (dead endpoints, dead tables,
misleading docs) and a false public claim ("MLS RFC 9420").

On 2026-07-12 the project owner decided to remove MLS entirely. All MLS code,
endpoints, events, tables (migration `20260712000046_drop_mls.sql`) and client
machinery were deleted.

## Decision

The E2EE protocol for DMs and opt-in channels **is** the envelope scheme:

- per message: fresh AES-GCM-256 content key, unique 96-bit IV;
- the content key is wrapped with **each recipient device's** RSA-OAEP-256
  public key (per-device keys registered at `/users/@me/e2ee/devices/{id}/message-key`;
  an account-level legacy key exists only for never-migrated clients and is
  scheduled for removal — K-6/S-4);
- envelopes are versioned (`v: 2`) and carry a mandatory Ed25519 sender
  signature bound to the sender's registered device identity; receivers pin
  sender device keys (TOFU) and reject signature-stripped payloads;
- attachments use the same scheme with a separate per-attachment key and
  encrypted metadata;
- history moves between devices via the E2E-encrypted device transfer flow,
  never through server-readable storage.

## Consequences — accepted limitations

Stated plainly so nobody oversells the crypto:

1. **No forward secrecy.** Device RSA keys are long-lived; compromising a
   device private key decrypts every past message wrapped to that key.
2. **No post-compromise security.** There is no ratchet; a one-time key theft
   stays useful until the key is rotated manually.
3. **No cryptographic group membership.** Removing a member stops *future*
   envelopes from including them, but nothing re-keys the past and membership
   changes are server-asserted, not cryptographically agreed.
4. **O(n·devices) wrapping cost** per message; acceptable for DMs and small
   channels, painful for very large encrypted rooms.

These are acceptable for the current product (DMs + small opt-in encrypted
channels). They are **not** acceptable claims-wise: marketing and docs must
say "end-to-end encrypted", not "forward secret" or "MLS".

## Revisit triggers

Reopen this decision (a new ADR) if any of these become product goals:

- large encrypted group channels as a headline feature;
- forward secrecy / post-compromise security as a marketed property;
- federation or third-party clients needing a standardized protocol;
- compliance/audit requirements that reference standardized messaging crypto.

If reopened, MLS is the leading candidate and the migration must be designed
as a versioned protocol transition (envelope `v2` → MLS-backed `v3`), never a
flag-day swap.
