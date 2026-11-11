/**
 * Which devices of one user may receive a key (message, attachment,
 * reaction, call room key). Pure and dependency-free so the same rules are
 * tested here and in mobile/lib/core/crypto/recipient_policy.dart; keep the
 * two identical.
 *
 * The server lists devices but is not trusted to: a device it adds (or one
 * added with a stolen session) must never receive a readable copy unless
 * the user, or the device's owner, vouched for it.
 *
 * Identity of the user, as this device knows it:
 * - `verified`: the user compared codes over this identity (local record or
 *   their user-signing signature checked against our anchor);
 * - `previously_verified`: they verified an earlier identity — it changed;
 * - `tofu`: identity seen before, never verified, unchanged since first seen;
 * - `tofu_changed`: never verified and different from the one first seen;
 * - `unknown`: anything uncertain — the identity could not be read, this
 *   device is not approved (or its identity records are not synced yet),
 *   the cross-signing module is not running — treated as changed (fail
 *   closed);
 * - `none`: the server says the user has no cross-signing identity (older
 *   app) and this device has no record of one. Open only while the server
 *   still admits older apps (`legacyAllowed`).
 */

export type IdentityStatus =
  | 'verified'
  | 'previously_verified'
  | 'tofu'
  | 'tofu_changed'
  | 'unknown'
  | 'none'

export interface PolicyDevice {
  deviceId: string
  /** v2 identity key (Ed25519, base64): also signs the device's v3 bundle. */
  identityKey: string
  /** RSA message key (base64). */
  publicKey: string
}

export interface PolicyInput {
  strict: boolean
  identity: IdentityStatus
  /** Devices the server lists for the user. */
  devices: PolicyDevice[]
  /** Pins whose exact keys the user verified by code, by device id. */
  verifiedPins: Map<string, { identityKey: string; publicKey: string }>
  /** Devices signed by the user's current self-signing key, by device id. */
  crossSigned: Map<string, { identityKey: string; publicKey: string }>
  /** Whether any device of the user was ever verified by code. */
  everVerified: boolean
  /** The server still admits apps without cross-signing (minimum level 0). */
  legacyAllowed: boolean
}

/**
 * Allowed devices (device id → identity key), or null when every listed
 * device may receive (a never-verified user without cross-signing, while
 * the server admits older apps: trust on first use, with warnings — the
 * only fail-open case left, gone once the minimum app level is raised).
 */
export function allowedDevices(input: PolicyInput): Map<string, string> | null {
  const sameKeys = (a: { identityKey: string; publicKey: string } | undefined, b: PolicyDevice) =>
    Boolean(a && a.identityKey === b.identityKey && a.publicKey === b.publicKey)

  // Owner-approved devices count when the user trusts this identity: by
  // verification, or (outside strict mode) on first use of an identity that
  // has not changed since.
  const ownerApproved = input.identity === 'verified'
    || (input.identity === 'tofu' && !input.strict)
  const legacyOpen = input.identity === 'none' && input.legacyAllowed && !input.strict && !input.everVerified
  if (legacyOpen) return null

  const allowed = new Map<string, string>()
  for (const device of input.devices) {
    if (!device.deviceId || !device.identityKey) continue
    if (sameKeys(input.verifiedPins.get(device.deviceId), device)
      || (ownerApproved && sameKeys(input.crossSigned.get(device.deviceId), device))) {
      allowed.set(device.deviceId, device.identityKey)
    }
  }
  return allowed
}

/* ───────────────────────── senders ───────────────────────── */

/**
 * Whether content authenticated as coming from one device (v2 envelope
 * signature, Olm channel, Megolm session, call room key, call offer) is
 * accepted as its user's: the recipient rule applied to the sender, so a
 * device the server adds can neither receive keys nor speak for the user.
 *
 * - `accept`: the device is one the user may receive keys on (`allowedDevices`
 *   over that device, with the identity key the content is bound to), or —
 *   only while trust on first use is open (`allowed` null) — a listed device.
 *   The caller records the content as accepted.
 * - `history`: the device is no longer listed (removed, or revoked by its
 *   identity's device list) and this device accepted exactly that key
 *   before. Only content recorded as accepted back then stays readable;
 *   nothing new, and no live signal (call offers, Olm payloads), is
 *   accepted from it — whoever holds a removed device's keys cannot speak
 *   for its user any more.
 * - `wait`: not decidable yet (identity `unknown`: this device not approved,
 *   records not synced, device list not trusted…): keep the content and
 *   decide again later.
 * - `reject`: anything else, including a key different from the one pinned
 *   for that device that the user's identity does not vouch for.
 */
export type SenderVerdict = 'accept' | 'history' | 'wait' | 'reject'

/** This device's pin for a sender device: none, the same key, or another. */
export type SenderPin = 'none' | 'same' | 'different'

export interface SenderInput {
  /** `allowedDevices` for the sender's user, over the sender device. */
  allowed: Map<string, string> | null
  identity: IdentityStatus
  deviceId: string
  /** The v2 identity key the content is bound to (null: none vouches for it). */
  identityKey: string | null
  /** The server still lists this device for the user. */
  listed: boolean
  pin: SenderPin
}

export function senderVerdict(input: SenderInput): SenderVerdict {
  // Approved by the user's identity (or verified by code) for this exact key.
  if (input.allowed && input.identityKey && input.allowed.get(input.deviceId) === input.identityKey) return 'accept'
  if (input.pin === 'different') return 'reject'
  // No longer listed: what was accepted from it before, nothing new.
  if (!input.listed) {
    if (input.pin === 'same') return 'history'
    return input.identity === 'unknown' ? 'wait' : 'reject'
  }
  // No cross-signing anywhere, while older apps are admitted: first use.
  if (input.allowed === null) return 'accept'
  return input.identity === 'unknown' ? 'wait' : 'reject'
}
