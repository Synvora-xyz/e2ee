import { setBrowserStoredValue } from './browserSecretStore'
import { isCodeDevice } from './contactSafetyCode'
import { allowedDevices, senderVerdict, type IdentityStatus, type SenderPin, type SenderVerdict } from './recipientPolicy'
import { legacyClientsAdmitted } from './clientLevel'
import { e2eeViewer, readViewerScoped, readViewerScopedFlag } from './e2ee/viewer'
import { bumpTrustGeneration } from './e2ee/trustGeneration'

/**
 * Trust-on-first-use (TOFU) pinning for recipient device identity keys.
 *
 * The server is the only source of a recipient's device list, so a malicious
 * operator with database access could inject a "ghost device" (a row carrying
 * the attacker's public key) and silently receive a decryptable copy of every
 * future message. Pinning defends against this: the first time we see a
 * recipient's device we remember its identity key; if the key later changes, or
 * a brand-new device appears, we surface it to the user instead of trusting it
 * blindly. In strict mode we refuse to encrypt to unpinned/unverified devices
 * entirely, which makes ghost-device injection cryptographically useless.
 */

// Pins and strict mode belong to the signed-in account (`viewer:contact`):
// another account signing in on this browser starts from its own records.
const DEVICE_PIN_STORAGE_PREFIX = 'synvora_message_device_pins:v2:'
const UNSCOPED_DEVICE_PIN_STORAGE_PREFIX = 'synvora_message_device_pins:'
const STRICT_MODE_STORAGE_PREFIX = 'synvora_message_e2ee_strict_mode:v2:'
const UNSCOPED_STRICT_MODE_STORAGE_KEY = 'synvora_message_e2ee_strict_mode:v1'

export interface PinnedDevice {
  deviceId: string
  /** Ed25519 identity key (base64) the device signs with; may be absent on legacy rows. */
  identityKey?: string
  /** RSA message public key (base64) we wrap message keys to. */
  publicKey: string
  firstSeenAt: string
  /**
   * Set only when the user verified this exact key out of band (compared the
   * contact's security code or scanned their QR). Trust-on-first-use pins
   * leave it unset: "seen before" is not "verified".
   */
  verifiedAt?: string
}

export interface DeviceKeyDiff {
  userId: string
  /** Devices never seen before for this recipient. */
  added: PinnedDevice[]
  /** Devices whose identity or message key changed since we pinned them. */
  changed: PinnedDevice[]
  /** Device IDs that are pinned and match the server-advertised key this run. */
  trusted: Set<string>
}

type PinMap = Record<string, PinnedDevice>

function storageKey(userId: string): string {
  return `${DEVICE_PIN_STORAGE_PREFIX}${e2eeViewer()}:${userId}`
}

async function loadPins(userId: string): Promise<PinMap> {
  const raw = await readViewerScoped<unknown>(storageKey(userId), `${UNSCOPED_DEVICE_PIN_STORAGE_PREFIX}${userId}`)
  if (!raw || typeof raw !== 'object') return {}
  return raw as PinMap
}

async function savePins(userId: string, pins: PinMap): Promise<void> {
  await setBrowserStoredValue(storageKey(userId), pins)
  // Pins and verifications decide who is trusted: decisions start over.
  bumpTrustGeneration()
}

/** A device cross-signed under an identity the user verified (ADR 0003). */
export interface CrossSignedDevice {
  identityKey: string
  publicKey: string
}

type CrossSignedTrustProvider = (userId: string) => Promise<Map<string, CrossSignedDevice>>
let crossSignedProvider: CrossSignedTrustProvider | null = null

/** Set by the cross-signing module (kept out of this leaf module's imports). */
export function registerCrossSignedTrust(provider: CrossSignedTrustProvider): void {
  crossSignedProvider = provider
}

/**
 * Devices of `userId` that are cross-signed under an identity this user
 * verified (for themselves: under their own anchored identity), by device
 * id. Empty when cross-signing is unavailable; never throws.
 */
export async function crossSignedTrust(userId: string): Promise<Map<string, CrossSignedDevice>> {
  try {
    return (await crossSignedProvider?.(userId)) ?? new Map()
  } catch {
    return new Map()
  }
}

type IdentityViewProvider = (viewerId: string, userId: string) => Promise<{
  status: IdentityStatus
  crossSigned: Map<string, CrossSignedDevice>
}>
let identityViewProvider: IdentityViewProvider | null = null

/** Set by the cross-signing module (kept out of this leaf module's imports). */
export function registerIdentityView(provider: IdentityViewProvider): void {
  identityViewProvider = provider
}

let identityViewExpiry: ((userIds: string[]) => void) | null = null

/** Set by the cross-signing module (kept out of this leaf module's imports). */
export function registerIdentityViewExpiry(expire: (userIds: string[]) => void): void {
  identityViewExpiry = expire
}

/** The next decision about these people reads their identities from the server again. */
export function expireIdentityViews(userIds: string[]): void {
  identityViewExpiry?.(userIds)
}

/**
 * Devices of `userId` that may receive a key from `viewerId` (device id →
 * identity key), or null when every listed device may (see
 * recipientPolicy.ts). Every send path — messages v2 and v3, attachments,
 * reactions, call room keys — goes through this, before encrypting.
 * `devices` without `publicKey` (v3 directory entries) are matched on the
 * identity key alone, which is what signs their v3 bundle.
 */
export async function allowedRecipientDevices(
  viewerId: string,
  userId: string,
  devices: Array<{ deviceId?: string; identityKey?: string; publicKey?: string }>,
): Promise<Map<string, string> | null> {
  return (await recipientDecision(viewerId, userId, devices)).allowed
}

/**
 * Whether content authenticated as coming from `userId`'s device `deviceId`
 * (bound to the v2 identity key `identityKey`; null when none vouches for it)
 * is accepted as theirs: the recipient rule applied to the sender
 * (recipientPolicy.ts `senderVerdict`). Every receive path — v2 envelopes,
 * Megolm sessions, Olm payloads, call room keys — goes through this.
 */
export async function senderVerdictFor(
  viewerId: string,
  userId: string,
  deviceId: string,
  identityKey: string | null,
  known: { listed: boolean; pin: SenderPin },
): Promise<SenderVerdict> {
  const { allowed, status } = await recipientDecision(viewerId, userId, [{ deviceId, identityKey: identityKey ?? undefined }])
  return senderVerdict({ allowed, identity: status, deviceId, identityKey, ...known })
}

async function recipientDecision(
  viewerId: string,
  userId: string,
  devices: Array<{ deviceId?: string; identityKey?: string; publicKey?: string }>,
): Promise<{ allowed: Map<string, string> | null; status: IdentityStatus }> {
  // No cross-signing module running, or it failed: fail closed.
  let view: { status: IdentityStatus; crossSigned: Map<string, CrossSignedDevice> } = {
    status: 'unknown',
    crossSigned: new Map(),
  }
  if (identityViewProvider) {
    try {
      view = await identityViewProvider(viewerId, userId)
    } catch {
      view = { status: 'unknown', crossSigned: new Map() }
    }
  }
  const pins = await loadPins(userId)
  const verifiedPins = new Map<string, { identityKey: string; publicKey: string }>()
  let everVerified = false
  for (const pin of Object.values(pins)) {
    if (!pin.verifiedAt) continue
    everVerified = true
    if (pin.identityKey) verifiedPins.set(pin.deviceId, { identityKey: pin.identityKey, publicKey: pin.publicKey })
  }
  // v3 entries carry no message key: compare identity keys only.
  const keyed = (map: Map<string, { identityKey: string; publicKey: string }>, withMessageKey: boolean) =>
    withMessageKey ? map : new Map([...map].map(([id, value]) => [id, { identityKey: value.identityKey, publicKey: '' }]))
  const withMessageKey = devices.some(device => device.publicKey !== undefined)
  const allowed = allowedDevices({
    strict: isStrictModeEnabled(),
    identity: view.status,
    devices: devices
      .filter(device => device.deviceId && device.identityKey)
      .map(device => ({
        deviceId: device.deviceId!,
        identityKey: device.identityKey!,
        publicKey: withMessageKey ? device.publicKey ?? '' : '',
      })),
    verifiedPins: keyed(verifiedPins, withMessageKey),
    crossSigned: keyed(view.crossSigned, withMessageKey),
    everVerified,
    legacyAllowed: legacyClientsAdmitted(),
  })
  return { allowed, status: view.status }
}

export interface RecipientDeviceSnapshot {
  deviceId?: string
  identityKey?: string
  publicKey: string
}

/**
 * Reconcile the server-provided device list for a recipient against our pins.
 *
 * Returns the diff (new / changed devices) for UI surfacing and, as a side
 * effect, records first-seen devices (TOFU). Changed devices are NOT
 * auto-updated: the caller decides whether to accept them, so a key that
 * silently changes stays flagged until explicitly re-pinned.
 */
export async function reconcileRecipientDevices(
  userId: string,
  snapshots: RecipientDeviceSnapshot[],
  options: { autoPin?: boolean } = {},
): Promise<DeviceKeyDiff> {
  // Auto-pin (trust-on-first-use) is right for the warn-once UX, but must be
  // OFF in strict mode: there we only trust devices the user explicitly accepts,
  // so a freshly-injected device stays untrusted (and thus excluded) until then.
  const autoPin = options.autoPin ?? true
  const pins = await loadPins(userId)
  const crossSigned = await crossSignedTrust(userId)
  const added: PinnedDevice[] = []
  const changed: PinnedDevice[] = []
  const trusted = new Set<string>()
  let mutated = false

  for (const snapshot of snapshots) {
    if (!snapshot.deviceId) continue // legacy account-level keys are not pinnable
    const existing = pins[snapshot.deviceId]
    // Cross-signed under a verified identity: the owner vouched for this
    // device, so it is trusted (and pinned as verified) without a warning.
    const vouched = crossSigned.get(snapshot.deviceId)
    if (vouched && vouched.identityKey === snapshot.identityKey && vouched.publicKey === snapshot.publicKey) {
      if (!existing?.verifiedAt || !samePinnedKeys(existing, snapshot)) {
        pins[snapshot.deviceId] = {
          deviceId: snapshot.deviceId,
          identityKey: snapshot.identityKey,
          publicKey: snapshot.publicKey,
          firstSeenAt: existing?.firstSeenAt ?? new Date().toISOString(),
          verifiedAt: new Date().toISOString(),
        }
        mutated = true
      }
      trusted.add(snapshot.deviceId)
      continue
    }
    if (!existing) {
      const pin: PinnedDevice = {
        deviceId: snapshot.deviceId,
        identityKey: snapshot.identityKey,
        publicKey: snapshot.publicKey,
        firstSeenAt: new Date().toISOString(),
      }
      added.push(pin)
      if (autoPin) {
        pins[snapshot.deviceId] = pin
        trusted.add(snapshot.deviceId)
        mutated = true
      }
      continue
    }

    const identityChanged = Boolean(
      existing.identityKey && snapshot.identityKey && existing.identityKey !== snapshot.identityKey,
    )
    const publicKeyChanged = existing.publicKey !== snapshot.publicKey
    if (identityChanged || publicKeyChanged) {
      changed.push({
        deviceId: snapshot.deviceId,
        identityKey: snapshot.identityKey,
        publicKey: snapshot.publicKey,
        firstSeenAt: existing.firstSeenAt,
      })
    } else {
      trusted.add(snapshot.deviceId)
    }
  }

  if (mutated) {
    await savePins(userId, pins)
  }

  return { userId, added, changed, trusted }
}

function samePinnedKeys(pin: PinnedDevice | undefined, snapshot: RecipientDeviceSnapshot): boolean {
  return Boolean(
    pin
    && pin.publicKey === snapshot.publicKey
    && (pin.identityKey ?? '') === (snapshot.identityKey ?? ''),
  )
}

/**
 * Explicitly accept a device's current key, clearing a "changed"/"new" flag.
 * With `verified`, the key is also recorded as verified out of band; without
 * it, an existing verification survives only if the key is unchanged.
 */
export async function acceptRecipientDevice(
  userId: string,
  snapshot: RecipientDeviceSnapshot,
  options: { verified?: boolean } = {},
): Promise<void> {
  if (!snapshot.deviceId) return
  const pins = await loadPins(userId)
  const existing = pins[snapshot.deviceId]
  const keptVerification = samePinnedKeys(existing, snapshot) ? existing?.verifiedAt : undefined
  pins[snapshot.deviceId] = {
    deviceId: snapshot.deviceId,
    identityKey: snapshot.identityKey,
    publicKey: snapshot.publicKey,
    firstSeenAt: existing?.firstSeenAt ?? new Date().toISOString(),
    verifiedAt: options.verified ? new Date().toISOString() : keptVerification,
  }
  await savePins(userId, pins)
  emitContactVerificationChange(userId)
}

/** Record every listed device of `userId` as verified (security code matched). */
export async function markContactVerified(
  userId: string,
  snapshots: RecipientDeviceSnapshot[],
): Promise<void> {
  const pins = await loadPins(userId)
  const now = new Date().toISOString()
  for (const snapshot of snapshots) {
    // Same filter as the security code: only devices whose full key tuple
    // went into the compared code are marked verified.
    if (!isCodeDevice(snapshot)) continue
    const deviceId = snapshot.deviceId!
    pins[deviceId] = {
      deviceId,
      identityKey: snapshot.identityKey,
      publicKey: snapshot.publicKey,
      firstSeenAt: pins[deviceId]?.firstSeenAt ?? now,
      verifiedAt: now,
    }
  }
  await savePins(userId, pins)
  emitContactVerificationChange(userId)
}

/**
 * Drop the verification of every device of `userId`. In strict mode the pins
 * go too, since there a pin is what lets a device receive messages: removing
 * verification must also stop trusting the devices. Otherwise the pins stay
 * as plain trust-on-first-use.
 */
export async function clearContactVerification(userId: string): Promise<void> {
  if (isStrictModeEnabled()) {
    await savePins(userId, {})
  } else {
    const pins = await loadPins(userId)
    for (const pin of Object.values(pins)) delete pin.verifiedAt
    await savePins(userId, pins)
  }
  emitContactVerificationChange(userId)
}

export type ContactVerificationState = 'verified' | 'unverified' | 'changed' | 'unavailable'

/** A device from the v3 (Olm) directory, as checked by the shared core. */
export interface V3DeviceVoucher {
  deviceId: string
  /** False when the core rejected the bundle (never encrypted to). */
  usable: boolean
  /** The v2 identity key that validly signed the bundle, if any. */
  vouchedBy: string | null
}

/**
 * Whether `userId` is verified right now. Every key a message could be
 * encrypted to must be covered by a verification:
 * - every v2 row (`snapshots`, all of them, legacy and incomplete included)
 *   must be a valid device whose exact keys were verified;
 * - every usable v3 device must be signed by the identity key of a verified
 *   device with the same id.
 * Anything else (a new device, a changed key, a row that cannot be committed
 * to, an unsigned v3 bundle) drops the contact back to unverified / changed.
 */
export async function contactVerificationState(
  userId: string,
  snapshots: RecipientDeviceSnapshot[],
  v3Devices: V3DeviceVoucher[] = [],
): Promise<ContactVerificationState> {
  const devices = snapshots.filter(isCodeDevice)
  if (devices.length === 0) return 'unavailable'
  const pins = await loadPins(userId)
  let everVerified = false
  // A row that is not a valid device cannot be in the code, so it can never
  // be verified: its mere presence blocks the "verified" state.
  let allVerified = devices.length === snapshots.length
  for (const device of devices) {
    const pin = pins[device.deviceId!]
    if (pin?.verifiedAt) everVerified = true
    if (!pin?.verifiedAt || !samePinnedKeys(pin, device)) allVerified = false
  }
  for (const v3 of v3Devices) {
    if (!v3.usable) continue
    const pin = pins[v3.deviceId]
    const current = devices.find(device => device.deviceId === v3.deviceId)
    if (!pin?.verifiedAt || !current || !samePinnedKeys(pin, current) || v3.vouchedBy !== pin.identityKey) {
      allVerified = false
    }
  }
  if (allVerified) return 'verified'
  // Some device was verified before but the set no longer matches: tell the
  // user something changed rather than silently looking "never verified".
  return everVerified ? 'changed' : 'unverified'
}

const verificationListeners = new Set<(userId: string) => void>()

/** Notified when a contact's verification changes (badge refresh). */
export function onContactVerificationChange(listener: (userId: string) => void): () => void {
  verificationListeners.add(listener)
  return () => verificationListeners.delete(listener)
}

export function emitContactVerificationChange(userId: string): void {
  for (const listener of verificationListeners) {
    try {
      listener(userId)
    } catch {
      // A misbehaving UI listener must not break verification.
    }
  }
}

export async function getPinnedDevice(
  userId: string,
  deviceId: string,
): Promise<PinnedDevice | null> {
  const pins = await loadPins(userId)
  return pins[deviceId] ?? null
}

export async function listPinnedDevices(userId: string): Promise<PinnedDevice[]> {
  const pins = await loadPins(userId)
  return Object.values(pins)
}

/** Remove a pin so the device must be re-accepted (used when revoking trust). */
export async function unpinRecipientDevice(userId: string, deviceId: string): Promise<void> {
  const pins = await loadPins(userId)
  if (!pins[deviceId]) return
  delete pins[deviceId]
  await savePins(userId, pins)
  emitContactVerificationChange(userId)
}

/**
 * Human-comparable safety fingerprint of a device's Ed25519 identity key.
 *
 * Two users compare this string out of band (in person, over the phone). If it
 * matches on both ends, no operator-injected key sits between them. Rendered as
 * groups of 5 digits derived from a SHA-256 of the key, in the spirit of
 * Signal's safety numbers.
 */
export async function deviceSafetyFingerprint(identityKeyBase64: string): Promise<string> {
  if (!identityKeyBase64 || typeof crypto === 'undefined' || !crypto.subtle) return '—'
  const bytes = Uint8Array.from(atob(identityKeyBase64), char => char.charCodeAt(0))
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))
  // Take 30 bytes → 6 groups of 5 decimal digits (mod 100000) for readability.
  const groups: string[] = []
  for (let i = 0; i < 6; i += 1) {
    let value = 0
    for (let j = 0; j < 5; j += 1) {
      value = (value * 256 + digest[i * 5 + j]) % 100000
    }
    groups.push(value.toString().padStart(5, '0'))
  }
  return groups.join(' ')
}

/**
 * Strict mode: when enabled, messages are encrypted only to recipient devices
 * the user has cryptographically verified (server trust_level >= 1). This makes
 * an operator-injected ghost device unable to receive plaintext, at the cost of
 * requiring users to verify each other's devices before messaging new ones.
 */
export function isStrictModeEnabled(): boolean {
  if (typeof window === 'undefined') return false
  return readViewerScopedFlag(`${STRICT_MODE_STORAGE_PREFIX}${e2eeViewer()}`, UNSCOPED_STRICT_MODE_STORAGE_KEY) === '1'
}

export function setStrictModeEnabled(enabled: boolean): void {
  if (typeof window === 'undefined') return
  const key = `${STRICT_MODE_STORAGE_PREFIX}${e2eeViewer()}`
  // Off is stored explicitly, so an unscoped "on" is never adopted later.
  window.localStorage.setItem(key, enabled ? '1' : '0')
  bumpTrustGeneration()
}

type DeviceKeyChangeListener = (diff: DeviceKeyDiff) => void

const listeners = new Set<DeviceKeyChangeListener>()

/** Subscribe to recipient device changes so the UI can warn about new/rotated devices. */
export function onRecipientDeviceChange(listener: DeviceKeyChangeListener): () => void {
  listeners.add(listener)
  return () => listeners.delete(listener)
}

export function emitRecipientDeviceChange(diff: DeviceKeyDiff): void {
  if (diff.added.length === 0 && diff.changed.length === 0) return
  bumpTrustGeneration()
  for (const listener of listeners) {
    try {
      listener(diff)
    } catch {
      // A misbehaving UI listener must never break message encryption.
    }
  }
}

export { bumpTrustGeneration, currentTrustGeneration } from './e2ee/trustGeneration'

/**
 * Thrown when a sender cannot be judged yet (`senderVerdictFor` said
 * `wait`): the content is kept and read again once this device's identity
 * state settles (CROSS_SIGNING_EVENT), never shown as the sender's before.
 */
export class SenderPendingError extends Error {
  constructor() {
    super('The sender of this content cannot be verified yet')
    this.name = 'SenderPendingError'
  }
}
