/// E2EE v3 engine for the web/desktop client (ADR 0002): Olm + Megolm through
/// the shared Rust core. This file only orchestrates storage and networking;
/// every cryptographic rule (signatures, context binding, replay, rotation)
/// lives in crates/synvora-e2ee.
///
/// Rollout rules (production users!):
/// * v2 stays readable forever — `isV3Ciphertext` routes only v3 here.
/// * A conversation writes v3 only when *every* member device publishes a v3
///   key bundle (`canWriteV3`); otherwise callers keep the v2 path.
/// * Each bundle is signed by its device's v2 identity (the key behind the
///   safety fingerprint), so verifying a device verifies its v3 keys too.
///   Strict mode writes v3 only when every device is verified that way;
///   otherwise it stays on the v2 path, which skips unverified devices.
///
/// Concurrency: all state lives in IndexedDB and every mutating operation runs
/// under one cross-tab lock, so two tabs never advance the same Olm ratchet.

import { ApiError, e2eeV3Api, type User, type V3DeviceKeys, type V3DeviceListing, type V3SignedOneTimeKey } from '../api'
import { getOrCreateDeviceIdentity, getStoredDeviceId } from '../deviceIdentity'
import { ensureSessionDevice } from '../messageE2ee'
import {
  allowedRecipientDevices,
  currentTrustGeneration,
  emitRecipientDeviceChange,
  expireIdentityViews,
  isStrictModeEnabled,
  SenderPendingError,
  senderVerdictFor,
  type V3DeviceVoucher,
} from '../messageDevicePins'
import type { SenderPin, SenderVerdict } from '../recipientPolicy'
import { loadE2eeCore, type E2eeCore } from './core'
import { kvClaim, kvDelete, kvGet, kvKeys, kvSet, loadPickleKey } from './store'
import { ownsUnscopedRecords } from './viewer'
import { requestRenamedLock } from '../legacyNames'
import { V2_WRITE_BUILD_ALLOWED } from '../clientLevel'
import { v3Downgrades, writeDecision } from './v3WritePolicy'
import { decideAtStableTrust } from './stableTrust'
import { withTrustCommitLock } from './trustGeneration'
import { track } from '../telemetry'

export const E2EE_V3_KEYS_EVENT = 'synvora:e2ee-v3-keys'

/// Kill switch for writing v3 (reading is always on). Set VITE_E2EE_V3=off to
/// keep every conversation on v2.
const V3_WRITE_ENABLED = import.meta.env.VITE_E2EE_V3 !== 'off'
const ONE_TIME_KEY_TARGET = 50
const DEVICE_QUERY_TTL_MS = 30_000

interface Context {
  core: E2eeCore
  userId: string
  deviceId: string
  pickleKey: Uint8Array
}

/* ───────────────────────── wire helpers ───────────────────────── */

/// True when a stored `ciphertext` is a v3 (Megolm) message. Cheap: no WASM.
export function isV3Ciphertext(ciphertext: string | null | undefined): boolean {
  if (!ciphertext) return false
  try {
    const head = JSON.parse(atob(ciphertext)) as { v?: unknown }
    return head?.v === 3
  } catch {
    return false
  }
}

/* ───────────────────────── locking ───────────────────────── */

let localQueue: Promise<unknown> = Promise.resolve()

function withLock<T>(body: () => Promise<T>): Promise<T> {
  if (typeof navigator !== 'undefined' && 'locks' in navigator) {
    // Also the pre-rename lock: a tab of an older version takes only that one.
    return requestRenamedLock('synvora-e2ee-v3', body)
  }
  const next = localQueue.then(body, body)
  localQueue = next.catch(() => undefined)
  return next
}

/* ───────────────────────── context / account ───────────────────────── */

const scopeOf = (userId: string, deviceId: string) => `${userId}:${deviceId}`

async function context(userId: string): Promise<Context | null> {
  const deviceId = getStoredDeviceId(userId)
  if (!deviceId) return null
  // Only once this session is bound to the device (messageE2ee.ts
  // `ensureSessionDevice`): a session the device's removal would not end
  // does no E2EE work for it.
  if ((await ensureSessionDevice({ id: userId }).catch(() => null)) !== deviceId) return null
  const [core, pickleKey] = await Promise.all([
    loadE2eeCore(),
    loadPickleKey(scopeOf(userId, deviceId)),
    adoptUnscopedPins(userId),
  ])
  return { core, userId, deviceId, pickleKey }
}

/* ───────────────────────── device pins ───────────────────────── */

// Pins of other devices' v3 keys, per signed-in account (another account
// on this browser starts from its own): the key first accepted, and the
// last changed key announced.
const pinKey = (viewer: string, userId: string, deviceId: string) => `pin:v3:${viewer}:${userId}:${deviceId}`
const pinNoticeKey = (viewer: string, userId: string, deviceId: string) => `pin-changed:v3:${viewer}:${userId}:${deviceId}`

const adoptingPins = new Map<string, Promise<void>>()

/// Pins written before they were scoped (`olm-pin:user:device`) carry no
/// account. They go to the only account that ever registered a device on
/// this browser (e2ee/viewer.ts `ownsUnscopedRecords`) and are otherwise
/// dropped, never handed to the wrong account. Adopted ones count as
/// first-use trust: they never keep a removed device speaking.
function adoptUnscopedPins(viewer: string): Promise<void> {
  let pending = adoptingPins.get(viewer)
  if (!pending) {
    pending = (async () => {
      const pins = await kvKeys('olm-pin:')
      const notices = await kvKeys('olm-pin-changed:')
      if (pins.length + notices.length === 0) return
      const owner = ownsUnscopedRecords(viewer)
      const moves: Array<[string, string]> = [
        ...pins.map(key => [key, `pin:v3:${viewer}:${key.slice('olm-pin:'.length)}`] as [string, string]),
        ...notices.map(key => [key, `pin-changed:v3:${viewer}:${key.slice('olm-pin-changed:'.length)}`] as [string, string]),
      ]
      for (const [legacy, scoped] of moves) {
        if (owner) {
          const value = await kvGet<string>(legacy)
          if (typeof value === 'string' && (await kvGet<string>(scoped)) === undefined) await kvSet(scoped, value)
        }
        await kvDelete(legacy)
      }
    })()
    pending.catch(() => adoptingPins.delete(viewer))
    adoptingPins.set(viewer, pending)
  }
  return pending.catch(() => undefined)
}

/// This device's own v3 signing key (fixed for its account pickle).
const ownSigningKeys = new Map<string, string>()

async function ownSigningKey(ctx: Context): Promise<string> {
  const scope = scopeOf(ctx.userId, ctx.deviceId)
  const known = ownSigningKeys.get(scope)
  if (known) return known
  const device = await loadDevice(ctx)
  try {
    const key = (JSON.parse(device.deviceKeys()) as V3DeviceKeys).ed25519
    ownSigningKeys.set(scope, key)
    return key
  } finally {
    device.free()
  }
}

/// Load (or create) this device's account; the caller must `free()` it.
async function loadDevice(ctx: Context) {
  const pickled = await kvGet<string>(`account:${scopeOf(ctx.userId, ctx.deviceId)}`)
  return pickled
    ? ctx.core.Device.fromPickle(pickled, ctx.pickleKey)
    : new ctx.core.Device(ctx.userId, ctx.deviceId)
}

async function saveDevice(ctx: Context, device: InstanceType<E2eeCore['Device']>) {
  await kvSet(`account:${scopeOf(ctx.userId, ctx.deviceId)}`, device.pickle(ctx.pickleKey))
}

let readyFor: string | null = null

/// Publish this device's v3 key bundle and keep its one-time keys topped up.
/// This device's v2 identity key changed (rotated, or restored from a
/// backup): vouch for its v3 bundle again with the new key, or other apps
/// stop counting the device as v3 (and refuse to write to it at all, since
/// it had v3 before).
export async function resignV3Bundle(user: Pick<User, 'id'>): Promise<boolean> {
  const ctx = await context(user.id)
  if (!ctx) return false
  await kvDelete(`identity-signed:${scopeOf(ctx.userId, ctx.deviceId)}`)
  readyFor = null
  return ensureV3Ready(user)
}

/// Safe to call often; does nothing when the device is not registered yet.
export async function ensureV3Ready(user: Pick<User, 'id'>): Promise<boolean> {
  const ctx = await context(user.id)
  if (!ctx) return false
  await withLock(async () => {
    const device = await loadDevice(ctx)
    try {
      const scope = scopeOf(ctx.userId, ctx.deviceId)
      const published = await kvGet<boolean>(`published:${scope}`)
      const signed = await kvGet<boolean>(`identity-signed:${scope}`)
      const { one_time_key_count: serverCount } = published
        ? await e2eeV3Api.oneTimeKeyCount(ctx.deviceId)
        : { one_time_key_count: 0 }
      const missing = Math.max(0, Math.min(ONE_TIME_KEY_TARGET, device.maxOneTimeKeys() / 2) - serverCount)
      if (published && signed && missing === 0) return
      // Keys made for an upload that failed are still unpublished: send them
      // again rather than piling new ones on top, and never more than the
      // server lacks (it rejects a bundle with over 100).
      let oneTimeKeys: V3SignedOneTimeKey[] = []
      if (missing > 0) {
        const pending = JSON.parse(device.unpublishedOneTimeKeys()) as V3SignedOneTimeKey[]
        oneTimeKeys = (pending.length >= missing
          ? pending
          : (JSON.parse(device.generateOneTimeKeys(missing - pending.length)) as V3SignedOneTimeKey[])
        ).slice(0, missing)
      }
      // Persist before upload: the private halves must survive a crash.
      await saveDevice(ctx, device)
      const deviceKeys = JSON.parse(device.deviceKeys()) as V3DeviceKeys
      const identitySignature = signed ? undefined : await signWithDeviceIdentity(ctx.core, deviceKeys)
      try {
        await e2eeV3Api.uploadKeys(ctx.deviceId, {
          device_keys: deviceKeys,
          one_time_keys: oneTimeKeys,
          identity_signature: identitySignature,
        })
        if (identitySignature) await kvSet(`identity-signed:${scope}`, true)
      } catch (error) {
        // The server checks the signature against the identity it registered
        // for this device; if they disagree, publish unsigned (v3 still works,
        // just not in strict mode) rather than not at all.
        if (!identitySignature || !(error instanceof ApiError) || error.status !== 400) throw error
        console.warn('E2EE v3: device identity signature rejected; publishing unsigned')
        await e2eeV3Api.uploadKeys(ctx.deviceId, { device_keys: deviceKeys, one_time_keys: oneTimeKeys })
      }
      device.markKeysAsPublished()
      await saveDevice(ctx, device)
      await kvSet(`published:${scope}`, true)
    } finally {
      device.free()
    }
  })
  readyFor = scopeOf(ctx.userId, ctx.deviceId)
  return true
}

/* ───────────────────────── device directory + pins ───────────────────────── */

// Which listed devices are usable, and who a conversation is encrypted to,
// are decided by the shared core (synvora-e2ee `policy`): the same rules on
// web and mobile, tested once in Rust.

interface DirectoryEntry {
  deviceId: string
  keys: V3DeviceKeys | null
  /// The v2 identity key that validly signed `keys`, if any.
  vouchedBy: string | null
}

const deviceCache = new Map<string, { at: number; listings: V3DeviceListing[]; devices: DirectoryEntry[] }>()

const toBase64 = (bytes: ArrayBuffer) => btoa(String.fromCharCode(...new Uint8Array(bytes)))

/// Vouch for this device's v3 bundle with its v2 identity (the key behind its
/// safety fingerprint). Signed here: the browser never exports that key.
async function signWithDeviceIdentity(core: E2eeCore, keys: V3DeviceKeys): Promise<string | undefined> {
  try {
    const identity = await getOrCreateDeviceIdentity()
    const input = core.identitySigningInput(JSON.stringify(keys))
    return toBase64(await crypto.subtle.sign('Ed25519', identity.privateKey, new TextEncoder().encode(input)))
  } catch {
    return undefined
  }
}

async function queryDevices(userIds: string[], force = false) {
  const now = Date.now()
  const stale = userIds.filter(id => force || (deviceCache.get(id)?.at ?? 0) + DEVICE_QUERY_TTL_MS < now)
  if (stale.length > 0) {
    const core = await loadE2eeCore()
    const { users } = await e2eeV3Api.queryDevices(stale)
    for (const userId of stale) {
      const listings = users[userId] ?? []
      deviceCache.set(userId, {
        at: now,
        listings,
        devices: listings.map(listing => {
          const checked = JSON.parse(core.checkDevice(userId, JSON.stringify(listing))) as {
            device_id: string
            keys: V3DeviceKeys | null
            vouched_by: string | null
          }
          return { deviceId: checked.device_id, keys: checked.keys, vouchedBy: checked.vouched_by }
        }),
      })
    }
  }
  return new Map(userIds.map(id => [id, deviceCache.get(id)?.devices ?? []]))
}

interface ConversationPlan {
  write_v3: boolean
  blocker: string | null
  members: Array<[string, string]>
  recipients: V3DeviceKeys[]
  /// Devices (`user:device`) that offered a v3 bundle before and are now
  /// listed without one (see `canWriteV3`).
  downgraded: string[]
}

/* ───────────────────────── downgrade memory ───────────────────────── */

// Devices this account saw with a valid v3 bundle, kept for good: the
// server decides who has a bundle, and one that disappears from a device
// that had it is not a reason to write v2 (which binds no conversation or
// message id, ADR 0002) to it again.
const capableKey = (viewer: string, userId: string, deviceId: string) => `v3-capable:${viewer}:${userId}:${deviceId}`

/// Whether `viewer` ever saw `userId`'s device `deviceId` with a v3 bundle.
export async function wasV3Capable(viewer: string, userId: string, deviceId: string): Promise<boolean> {
  return (await kvGet<boolean>(capableKey(viewer, userId, deviceId))) === true
}

async function anyV3Capable(viewer: string, userIds: string[]): Promise<boolean> {
  for (const userId of new Set(userIds)) {
    if ((await kvKeys(`v3-capable:${viewer}:${userId}:`)).length > 0) return true
  }
  return false
}

/// Thrown instead of falling back to v2 when a conversation must be written
/// in v3 and cannot be: a device that had a v3 bundle no longer lists one,
/// the devices could not be checked although some had v3, or this build no
/// longer writes v2 (`V2_WRITE_BUILD_ALLOWED`). The message is an English
/// UI string (translated by the caller).
export class V3RequiredError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'V3RequiredError'
  }
}

/// Ask the core who `userIds`' conversation is encrypted to (ADR 0002 rule,
/// strict mode included). A conversation is never refused on a remembered
/// answer: someone who signed up a moment ago is listed first and publishes
/// their keys right after, and would stay unreachable until it expired.
async function planConversation(ctx: Context, userIds: string[]): Promise<ConversationPlan> {
  const plan = await planFromDirectory(ctx, userIds, false)
  if (plan.write_v3 && plan.downgraded.length === 0) return plan
  return planFromDirectory(ctx, userIds, true)
}

async function planFromDirectory(ctx: Context, userIds: string[], fresh: boolean): Promise<ConversationPlan> {
  const ids = Array.from(new Set(userIds))
  if (fresh) expireIdentityViews(ids)
  await queryDevices(ids, fresh)
  const strict = isStrictModeEnabled()
  const directory: Record<string, V3DeviceListing[]> = {}
  const pins: Record<string, string> = {}
  const downgraded: string[] = []
  for (const userId of ids) {
    const cached = deviceCache.get(userId)
    const listings = cached?.listings ?? []
    // Who may receive (recipientPolicy.ts), decided before encrypting: the
    // other devices are left out of the conversation entirely. This device
    // always stays (it is never a recipient of its own keys).
    const allowed = await allowedRecipientDevices(
      ctx.userId,
      userId,
      listings.map(listing => ({ deviceId: listing.device_id, identityKey: listing.identity_key })),
    )
    directory[userId] = allowed === null
      ? listings
      : listings.filter(listing =>
        (userId === ctx.userId && listing.device_id === ctx.deviceId)
        || (listing.identity_key !== undefined && allowed.get(listing.device_id) === listing.identity_key))
    const usable = new Map((cached?.devices ?? []).map(device => [device.deviceId, device.keys !== null]))
    const planned = directory[userId]
      .filter(listing => !(userId === ctx.userId && listing.device_id === ctx.deviceId))
      .map(listing => ({ slot: listing.device_id, usable: usable.get(listing.device_id) === true }))
    const known = new Set<string>()
    for (const device of planned) {
      if (await wasV3Capable(ctx.userId, userId, device.slot)) known.add(device.slot)
    }
    const found = v3Downgrades(planned, known)
    for (const deviceId of found.capable) await kvSet(capableKey(ctx.userId, userId, deviceId), true)
    downgraded.push(...found.downgraded.map(deviceId => `${userId}:${deviceId}`))
    if (strict && allowed) {
      for (const [deviceId, identityKey] of allowed) pins[`${userId}:${deviceId}`] = identityKey
    }
  }
  const plan = JSON.parse(ctx.core.planConversation(JSON.stringify({
    self_user_id: ctx.userId,
    self_device_id: ctx.deviceId,
    directory,
    strict,
    pins,
  }))) as Omit<ConversationPlan, 'downgraded'>
  return { ...plan, downgraded }
}

/// Trust-on-first-use for v3 device identities (Ed25519), same policy as the
/// v2 pins: first sight pins, a later change warns (and the new key is used,
/// as in v2's default mode — strict mode never reaches v3).
async function checkPin(ctx: Context, keys: V3DeviceKeys): Promise<void> {
  const slot = pinKey(ctx.userId, keys.user_id, keys.device_id)
  const pinned = await kvGet<string>(slot)
  if (pinned === keys.ed25519) return
  // A device appearing next to ones we already know is announced (as v2
  // does); the very first contact with someone is not.
  const knownOthers = pinned ? 0 : (await kvKeys(`pin:v3:${ctx.userId}:${keys.user_id}:`)).length
  if (pinned) {
    // A changed identity is never adopted silently: the pin keeps the old
    // key, and the change is announced once per new key.
    const noticeKey = pinNoticeKey(ctx.userId, keys.user_id, keys.device_id)
    if ((await kvGet<string>(noticeKey)) === keys.ed25519) return
    await kvSet(noticeKey, keys.ed25519)
  } else {
    await kvSet(slot, keys.ed25519)
  }
  if (!pinned && knownOthers > 0) {
    emitRecipientDeviceChange({
      userId: keys.user_id,
      added: [{ deviceId: keys.device_id, identityKey: keys.ed25519, publicKey: keys.curve25519, firstSeenAt: new Date().toISOString() }],
      changed: [],
      trusted: new Set(),
    })
  }
  if (pinned) {
    emitRecipientDeviceChange({
      userId: keys.user_id,
      added: [],
      changed: [{ deviceId: keys.device_id, identityKey: keys.ed25519, publicKey: keys.curve25519, firstSeenAt: new Date().toISOString() }],
      trusted: new Set(),
    })
  }
}

let lastBlocker: string | null = null

/// Why the last `canWriteV3` said no (`no_devices`, `v2_only_device`,
/// `unverified_device`), for telemetry.
/// The v3 directory of `userId` as the core checked it, fetched fresh: who
/// signed each bundle decides whether a verified contact stays verified.
/// Errors propagate: an unknown directory must not count as "no devices".
export async function contactV3Devices(userId: string): Promise<V3DeviceVoucher[]> {
  const devices = (await queryDevices([userId], true)).get(userId) ?? []
  return devices.map(device => ({
    deviceId: device.deviceId,
    usable: device.keys !== null,
    vouchedBy: device.vouchedBy,
  }))
}

export function lastV3Blocker(): string | null {
  return lastBlocker
}

/// Whether a conversation can be written in v3: every device of every member
/// (this user's other devices included) publishes a v3 bundle. False means
/// the caller may write v2; a conversation that must not go back to v2
/// throws `V3RequiredError` instead: a device that offered v3 before is now
/// listed without it (the server can hide bundles, not forge them), the
/// check failed while some member had v3, or this build writes no v2.
export async function canWriteV3(user: Pick<User, 'id'>, memberUserIds: string[]): Promise<boolean> {
  const members = [...memberUserIds, user.id]
  // Writing v3 switched off for this build (VITE_E2EE_V3=off).
  if (!V3_WRITE_ENABLED) {
    if (!V2_WRITE_BUILD_ALLOWED) throw new V3RequiredError('Not sent: encryption is unavailable in this build.')
    return false
  }
  let plan: ConversationPlan | null = null
  try {
    const ctx = await context(user.id)
    if (ctx && (readyFor === scopeOf(ctx.userId, ctx.deviceId) || (await ensureV3Ready(user)))) {
      plan = await planConversation(ctx, members)
    }
  } catch {
    plan = null
  }
  lastBlocker = plan ? plan.blocker : 'unchecked'
  const decision = writeDecision({
    plan: plan ? { writeV3: plan.write_v3, downgraded: plan.downgraded.length } : null,
    knownV3: plan ? false : await anyV3Capable(user.id, members).catch(() => true),
    v2Allowed: V2_WRITE_BUILD_ALLOWED,
  })
  if ('write' in decision) return decision.write === 'v3'
  switch (decision.blocked) {
    case 'unchecked':
      throw new V3RequiredError('Not sent: the encryption keys of this conversation could not be checked. Try again in a moment.')
    case 'downgraded':
      track('e2ee_v3_downgrade_refused')
      throw new V3RequiredError('Not sent: a device in this conversation no longer offers the current encryption (v3) it used before. The server may be trying to force the older protocol; check the devices from the shield icon.')
    case 'v2_only':
      throw new V3RequiredError('Not sent: a device in this conversation only supports the older encryption, which this app no longer writes. It must be updated first.')
  }
}

/* ───────────────────────── Olm channels ───────────────────────── */

type Device = InstanceType<E2eeCore['Device']>

export interface V3OlmCiphertext {
  message_type: number
  body: string
}

interface ToDeviceMessage {
  sender_user_id: string
  sender_device_id: string
  kind: string
  content: unknown
}

const deviceSlot = (userId: string, deviceId: string) => `${userId}:${deviceId}`

const channelKey = (ctx: Context, peerUserId: string, peerDeviceId: string) =>
  `olm:${scopeOf(ctx.userId, ctx.deviceId)}:${peerUserId}:${peerDeviceId}`

/// Up to a few pickled channels per peer (newest first): a peer may open a new
/// one while an older one is still in flight.
async function loadChannels(ctx: Context, peerUserId: string, peerDeviceId: string) {
  return (await kvGet<string[]>(channelKey(ctx, peerUserId, peerDeviceId))) ?? []
}

async function saveChannels(ctx: Context, peerUserId: string, peerDeviceId: string, pickles: string[]) {
  await kvSet(channelKey(ctx, peerUserId, peerDeviceId), pickles.slice(0, 3))
}

/// Decrypt one Olm message from `sender`: an existing channel first, else a
/// pre-key message opens a new one. The core checks that the payload names
/// this device as recipient and `sender` as author. Caller holds the lock and
/// persists `device` (accepting a channel consumes a one-time key).
async function olmDecrypt(
  ctx: Context,
  device: Device,
  sender: V3DeviceKeys,
  ciphertext: V3OlmCiphertext,
): Promise<ToDeviceMessage | null> {
  // No pin here: whether the sender may speak for its user is decided where
  // its content is used (`senderVerdictV3`), and a device is pinned only
  // once accepted there.
  const ciphertextJson = JSON.stringify(ciphertext)
  const pickles = await loadChannels(ctx, sender.user_id, sender.device_id)
  let plaintext: string | null = null
  for (let i = 0; i < pickles.length && plaintext === null; i += 1) {
    const channel = ctx.core.Channel.fromPickle(pickles[i], ctx.pickleKey)
    try {
      plaintext = channel.decrypt(device, ciphertextJson)
      pickles[i] = channel.pickle(ctx.pickleKey)
    } catch {
      // Not this channel.
    } finally {
      channel.free()
    }
  }
  if (plaintext === null && ciphertext.message_type === 0) {
    const accepted = device.acceptChannel(JSON.stringify(sender), 0, ciphertext.body)
    try {
      plaintext = accepted.message()
      const channel = accepted.takeChannel()
      pickles.unshift(channel.pickle(ctx.pickleKey))
      channel.free()
    } finally {
      accepted.free()
    }
  }
  if (plaintext === null) return null
  await saveChannels(ctx, sender.user_id, sender.device_id, pickles)
  return JSON.parse(plaintext) as ToDeviceMessage
}

/// Encrypt `contentJson` for each recipient device over Olm, opening channels
/// with claimed one-time keys where needed. A device with no channel and no
/// one-time key left is missing from the result. Caller holds the lock.
async function olmEncrypt(
  ctx: Context,
  device: Device,
  recipients: V3DeviceKeys[],
  kind: string,
  contentJson: string,
): Promise<Map<string, V3OlmCiphertext>> {
  const channels = new Map<string, string[]>()
  const needChannel: V3DeviceKeys[] = []
  for (const keys of recipients) {
    const pickles = await loadChannels(ctx, keys.user_id, keys.device_id)
    channels.set(deviceSlot(keys.user_id, keys.device_id), pickles)
    if (pickles.length === 0) needChannel.push(keys)
  }
  if (needChannel.length > 0) {
    const { claimed } = await e2eeV3Api.claimOneTimeKeys(
      needChannel.map(keys => ({ user_id: keys.user_id, device_id: keys.device_id })),
    )
    for (const claim of claimed) {
      const keys = needChannel.find(k => k.user_id === claim.user_id && k.device_id === claim.device_id)
      if (!keys || !claim.one_time_key) continue
      const channel = device.openChannel(JSON.stringify(keys), JSON.stringify(claim.one_time_key))
      channels.set(deviceSlot(keys.user_id, keys.device_id), [channel.pickle(ctx.pickleKey)])
      channel.free()
    }
  }

  const out = new Map<string, V3OlmCiphertext>()
  for (const keys of recipients) {
    const slot = deviceSlot(keys.user_id, keys.device_id)
    const pickles = channels.get(slot) ?? []
    if (pickles.length === 0) continue
    const channel = ctx.core.Channel.fromPickle(pickles[0], ctx.pickleKey)
    try {
      out.set(slot, JSON.parse(channel.encrypt(device, kind, contentJson)) as V3OlmCiphertext)
      pickles[0] = channel.pickle(ctx.pickleKey)
      await saveChannels(ctx, keys.user_id, keys.device_id, pickles)
    } finally {
      channel.free()
    }
  }
  return out
}

/// The v3 bundle of one device, refreshing the directory once if it is not
/// known yet (a device linked a moment ago).
async function deviceKeysOf(userId: string, deviceId: string): Promise<V3DeviceKeys | null> {
  const find = (directory: Map<string, Array<{ deviceId: string; keys: V3DeviceKeys | null }>>) =>
    directory.get(userId)?.find(entry => entry.deviceId === deviceId)?.keys ?? null
  return find(await queryDevices([userId])) ?? find(await queryDevices([userId], true))
}

/// Accepted senders, briefly: a chat decrypts many messages of one device.
/// A decision holds only while nothing it depends on changed (trust
/// generation, messageDevicePins.ts), and at most this long.
const acceptedSenders = new Map<string, { verdict: 'accept'; generation: number; until: number }>()
const ACCEPTED_SENDER_TTL_MS = 30_000

/**
 * Whether content from `sender` (a device's v3 key, as bound to an Olm
 * channel or a Megolm session) is accepted as its user's: the recipient rule
 * applied to the sender (recipientPolicy.ts `senderVerdict`). Its current
 * bundle must be that key and be vouched for by a v2 identity key the user's
 * identity approved. A device no longer listed is accepted with the key
 * this device accepted while its identity vouched for it; one only trusted
 * on first use gets `history` (the caller accepts recorded content only).
 * A changed key the identity does not vouch for is refused.
 */
async function senderVerdictV3(
  ctx: Context,
  sender: { userId: string; deviceId: string; ed25519: string },
): Promise<SenderVerdict> {
  // This very device only with its own key: the server knows both ids and
  // could pair them with a key of its own.
  if (sender.userId === ctx.userId && sender.deviceId === ctx.deviceId) {
    return sender.ed25519 === (await ownSigningKey(ctx)) ? 'accept' : 'reject'
  }
  const memo = `${ctx.userId}:${sender.userId}:${sender.deviceId}:${sender.ed25519}`
  const remembered = acceptedSenders.get(memo)
  if (remembered && remembered.generation === currentTrustGeneration() && remembered.until > Date.now()) {
    return remembered.verdict
  }
  acceptedSenders.delete(memo)
  // Evaluated and committed against one trust generation (stableTrust.ts):
  // a change meanwhile (here or in another tab) discards the verdict, and
  // the pin is written as a compare-and-set under the trust commit lock.
  const slot = pinKey(ctx.userId, sender.userId, sender.deviceId)
  const decided = await decideAtStableTrust<{ verdict: SenderVerdict; changed: string | null }>(currentTrustGeneration, async () => {
    const generation = currentTrustGeneration()
    const find = (directory: Map<string, DirectoryEntry[]>) =>
      directory.get(sender.userId)?.find(entry => entry.deviceId === sender.deviceId && entry.keys)
    const entry = find(await queryDevices([sender.userId])) ?? find(await queryDevices([sender.userId], true))
    const previous = await kvGet<string>(slot)
    const pin: SenderPin = !previous ? 'none' : previous === sender.ed25519 ? 'same' : 'different'
    const sameBundle = entry?.keys?.ed25519 === sender.ed25519
    const verdict = await senderVerdictFor(
      ctx.userId,
      sender.userId,
      sender.deviceId,
      sameBundle ? entry?.vouchedBy ?? null : null,
      { listed: Boolean(entry), pin },
    )
    if (verdict !== 'accept') return { result: { verdict, changed: null } }
    const write = pin !== 'same'
    return {
      result: { verdict, changed: pin === 'different' ? entry?.keys?.curve25519 ?? '' : null },
      commit: async () => {
        if (write) {
          if ((await kvGet<string>(slot)) !== previous) return false
          await kvSet(slot, sender.ed25519)
        }
        acceptedSenders.set(memo, { verdict: 'accept', generation, until: Date.now() + ACCEPTED_SENDER_TTL_MS })
        return true
      },
      rollback: async () => {
        acceptedSenders.delete(memo)
        // Only our own write: a value set since by someone else stays.
        if (write && (await kvGet<string>(slot)) === sender.ed25519) {
          if (previous === undefined) await kvDelete(slot)
          else await kvSet(slot, previous)
        }
      },
    }
  }, { verdict: 'wait', changed: null }, { lock: withTrustCommitLock })
  if (decided.changed !== null) {
    // The identity vouches for the new key: adopted, and announced (after
    // the decision: the announcement itself moves the trust generation).
    emitRecipientDeviceChange({
      userId: sender.userId,
      added: [],
      changed: [{ deviceId: sender.deviceId, identityKey: sender.ed25519, publicKey: decided.changed, firstSeenAt: new Date().toISOString() }],
      trusted: new Set(),
    })
  }
  return decided.verdict
}

/// The sender recorded in a stored session copy.
function sessionSender(pickled: string): { userId: string; deviceId: string; ed25519: string } | null {
  try {
    const value = JSON.parse(pickled) as { sender_user_id?: unknown; sender_device_id?: unknown; sender_ed25519?: unknown }
    return typeof value.sender_user_id === 'string' && typeof value.sender_device_id === 'string' && typeof value.sender_ed25519 === 'string'
      ? { userId: value.sender_user_id, deviceId: value.sender_device_id, ed25519: value.sender_ed25519 }
      : null
  } catch {
    return null
  }
}

/* ───────────────────────── inbound session store ───────────────────────── */

// A session can be held twice: the copy received from its sender device
// (direct, `inbound:`) and a forwarded copy (history share by someone else,
// backup — `inbound-fwd:`), which may reach further back. Decrypting tries
// the direct one first, so messages read with it are never labelled
// "unverified history"; the forwarded one only fills in older indices.
// (Before this layout, a forwarded copy could sit in `inbound:`; it is moved
// aside as soon as the direct key arrives.)

const directSlot = (scope: string, sessionId: string) => `inbound:${scope}:${sessionId}`
const forwardedSlot = (scope: string, sessionId: string) => `inbound-fwd:${scope}:${sessionId}`

function isForwardedPickle(pickled: string): boolean {
  try {
    return (JSON.parse(pickled) as { authenticity?: string }).authenticity === 'forwarded'
  } catch {
    return false
  }
}

/// Store a session copy; false when nothing new was kept.
async function storeInbound(scope: string, sessionId: string, pickled: string, forwarded: boolean): Promise<boolean> {
  const current = await kvGet<string>(directSlot(scope, sessionId))
  if (forwarded) {
    if (current || (await kvGet<string>(forwardedSlot(scope, sessionId)))) return false
    await kvSet(forwardedSlot(scope, sessionId), pickled)
    return true
  }
  if (current && !isForwardedPickle(current)) return false
  if (current) await kvSet(forwardedSlot(scope, sessionId), current)
  await kvSet(directSlot(scope, sessionId), pickled)
  return true
}

/// The held copies of a session, direct first.
async function loadInbound(scope: string, sessionId: string): Promise<string[]> {
  const copies = await Promise.all([
    kvGet<string>(directSlot(scope, sessionId)),
    kvGet<string>(forwardedSlot(scope, sessionId)),
  ])
  return copies.filter((copy): copy is string => Boolean(copy))
}

/* ───────────────────────── to-device processing ───────────────────────── */

const TO_DEVICE_PAGE = 200
const DRAIN_RETRY_MS = 15_000

/// Start time of the newest drain that completed. A Megolm key is always
/// queued *before* the message it unlocks is posted, so once a drain that
/// started after we first saw a message has finished without delivering its
/// key, the key is never coming (e.g. the message predates this device or
/// this member): the message is undecryptable, not pending.
let lastDrainStartedAt = 0
/// Messages waiting for a key → when they were first seen.
const awaitingKeys = new Map<string, number>()
/// Bumped whenever new session keys are stored; a message found undecryptable
/// is re-checked only after that (so failures never loop into new drains).
let keysGeneration = 0
const failedAtGeneration = new Map<string, number>()

export interface V3KeysEventDetail {
  /// New session keys were stored: undecryptable messages may now decrypt.
  newKeys: boolean
}

function emitKeysEvent(newKeys: boolean) {
  if (newKeys) keysGeneration += 1
  window.dispatchEvent(new CustomEvent<V3KeysEventDetail>(E2EE_V3_KEYS_EVENT, { detail: { newKeys } }))
}
let drainQueued: Promise<void> | null = null
let drainChain: Promise<void> = Promise.resolve()
let drainRetry: ReturnType<typeof setTimeout> | null = null

/// Drain this device's to-device queue (room keys arrive here). Triggered on
/// startup, on the `TO_DEVICE` gateway event and by messages waiting for a
/// key. Resolves once a drain that started after this call has finished;
/// never rejects.
export function processToDevice(user: Pick<User, 'id'>): Promise<void> {
  if (drainQueued) return drainQueued
  const run = drainChain.then(() => {
    drainQueued = null
    return doProcessToDevice(user)
  })
  drainQueued = run
  drainChain = run
  return run
}

/// Handlers for to-device payload kinds other than room keys, e.g.
/// `cross_signing_secrets`. They run after the drain, outside the lock.
/// `senderKey` is the v3 signing key Olm authenticated the payload against:
/// a handler accepts the payload only from a device whose current bundle is
/// that key (see `currentBundleKeyV3`).
type ToDeviceHandler = (senderUserId: string, senderDeviceId: string, content: unknown, senderKey: string) => Promise<void> | void
const toDeviceHandlers = new Map<string, ToDeviceHandler>()

export function onToDeviceKind(kind: string, handler: ToDeviceHandler): void {
  toDeviceHandlers.set(kind, handler)
}

async function doProcessToDevice(user: Pick<User, 'id'>): Promise<void> {
  const startedAt = Date.now()
  let receivedKeys = false
  let completed = false
  const pendingHandled: Array<() => Promise<void> | void> = []
  try {
    const ctx = await context(user.id)
    if (!ctx) return
    for (let page = 0; page < 25; page += 1) {
      const fetched = await withLock(async () => {
        const { messages } = await e2eeV3Api.fetchToDevice(ctx.deviceId)
        if (messages.length === 0) return 0
        const device = await loadDevice(ctx)
        try {
          for (const incoming of messages) {
            try {
              const sender = await deviceKeysOf(incoming.sender_user_id, incoming.sender_device_id)
              if (!sender) continue
              const message = await olmDecrypt(ctx, device, sender, {
                message_type: incoming.message_type,
                body: incoming.body,
              })
              if (!message) continue
              if (message.kind !== 'room_key') {
                const handler = toDeviceHandlers.get(message.kind)
                if (handler) pendingHandled.push(() => handler(incoming.sender_user_id, incoming.sender_device_id, message.content, sender.ed25519))
                continue
              }
              const inbound = ctx.core.Inbound.fromRoomKey(JSON.stringify(message), JSON.stringify(sender))
              try {
                // A direct key never replaces a direct copy we hold (that one
                // reaches further back), but it does take over from a
                // forwarded one, which is kept for older messages.
                if (await storeInbound(scopeOf(ctx.userId, ctx.deviceId), inbound.sessionId, inbound.pickle(ctx.pickleKey), false)) {
                  receivedKeys = true
                }
              } finally {
                inbound.free()
              }
            } catch (error) {
              console.warn('Dropped an undecryptable v3 to-device message', error)
            }
          }
          // Accepting channels consumed one-time keys: persist the account.
          await saveDevice(ctx, device)
        } finally {
          device.free()
        }
        await e2eeV3Api.ackToDevice(ctx.deviceId, messages[messages.length - 1].id)
        return messages.length
      })
      if (fetched < TO_DEVICE_PAGE) break
    }
    completed = true
    lastDrainStartedAt = Math.max(lastDrainStartedAt, startedAt)
    // Accepting channels used up one-time keys: top up.
    await ensureV3Ready(user).catch(() => undefined)
  } catch (error) {
    console.warn('E2EE v3 to-device sync failed', error)
  } finally {
    for (const handle of pendingHandled) {
      try {
        await handle()
      } catch (error) {
        console.warn('A to-device payload handler failed', error)
      }
    }
    // Messages waiting for a key now resolve (to text or to undecryptable).
    if (receivedKeys || awaitingKeys.size > 0) emitKeysEvent(receivedKeys)
    if (!completed && awaitingKeys.size > 0 && !drainRetry) {
      drainRetry = setTimeout(() => {
        drainRetry = null
        void processToDevice(user)
      }, DRAIN_RETRY_MS)
    }
  }
}

/* ───────────────────────── encrypt ───────────────────────── */

/// Encrypt a message body for a conversation in v3. Call only after
/// `canWriteV3` returned true. Returns the value for `messages.ciphertext`.
export async function encryptV3(options: {
  user: Pick<User, 'id'>
  channelId: string
  memberUserIds: string[]
  body: string
  nonce: string
}): Promise<string> {
  const { user, channelId, body, nonce } = options
  const ctx = await context(user.id)
  if (!ctx) throw new Error('This device is not registered for encryption yet.')
  return withLock(async () => {
    const plan = await planConversation(ctx, [...options.memberUserIds, user.id])
    if (!plan.write_v3) throw new Error(`This conversation cannot be written in v3 (${plan.blocker}).`)
    const { members, recipients } = plan
    for (const keys of recipients) await checkPin(ctx, keys)

    const scope = scopeOf(ctx.userId, ctx.deviceId)
    const device = await loadDevice(ctx)
    const outboundKey = `outbound:${scope}:${channelId}`
    const stored = await kvGet<string>(outboundKey)
    let outbound = stored ? ctx.core.Outbound.fromPickle(stored, ctx.pickleKey) : null
    try {
      const now = Date.now()
      if (!outbound || outbound.needsRotation(now, JSON.stringify(members))) {
        outbound?.free()
        outbound = new ctx.core.Outbound(channelId, now)
        const own = outbound.ownInbound(device)
        try {
          await kvSet(`inbound:${scope}:${own.sessionId}`, own.pickle(ctx.pickleKey))
        } finally {
          own.free()
        }
      }

      const unshared = recipients.filter(keys => !outbound!.isSharedWith(keys.user_id, keys.device_id))
      if (unshared.length > 0) {
        // The key goes out before the message: receivers rely on that order.
        const encrypted = await olmEncrypt(ctx, device, unshared, 'room_key', outbound.roomKey())
        if (encrypted.size > 0) {
          await e2eeV3Api.sendToDevice(
            ctx.deviceId,
            unshared
              .filter(keys => encrypted.has(deviceSlot(keys.user_id, keys.device_id)))
              .map(keys => ({
                user_id: keys.user_id,
                device_id: keys.device_id,
                ...encrypted.get(deviceSlot(keys.user_id, keys.device_id))!,
              })),
          )
          for (const keys of unshared) {
            if (encrypted.has(deviceSlot(keys.user_id, keys.device_id))) {
              outbound.markSharedWith(keys.user_id, keys.device_id)
            }
          }
        }
      }

      const wire = outbound.encrypt(device, body, nonce, now)
      await kvSet(outboundKey, outbound.pickle(ctx.pickleKey))
      await saveDevice(ctx, device)
      return wire
    } finally {
      outbound?.free()
      device.free()
    }
  })
}

/* ───────────────────────── decrypt ───────────────────────── */

export type V3DecryptResult =
  | { status: 'ok'; text: string; forwarded: boolean; sessionId: string; messageIndex: number }
  /// The session key has not arrived yet (it travels separately, over Olm).
  | { status: 'pending' }
  | { status: 'failed' }

export interface V3DecryptOptions {
  userId: string
  channelId: string
  authorId: string
  /// The server row id. Attachments pass `attachment:<id>`.
  messageId: string
  ciphertext: string
}

export async function decryptV3(options: V3DecryptOptions): Promise<V3DecryptResult> {
  const ctx = await context(options.userId)
  if (!ctx) return { status: 'failed' }
  const scope = scopeOf(ctx.userId, ctx.deviceId)
  let sessionId: string
  try {
    sessionId = (JSON.parse(ctx.core.inspectMessage(options.ciphertext)) as { session_id: string }).session_id
  } catch {
    return { status: 'failed' }
  }
  const copies = await loadInbound(scope, sessionId)
  if (copies.length === 0) {
    if (failedAtGeneration.get(options.messageId) === keysGeneration) return { status: 'failed' }
    const firstSeen = awaitingKeys.get(options.messageId) ?? Date.now()
    if (lastDrainStartedAt > firstSeen) {
      awaitingKeys.delete(options.messageId)
      failedAtGeneration.set(options.messageId, keysGeneration)
      track('e2ee_v3_key_never_arrived')
      return { status: 'failed' }
    }
    awaitingKeys.set(options.messageId, firstSeen)
    void processToDevice({ id: options.userId })
    return { status: 'pending' }
  }
  awaitingKeys.delete(options.messageId)
  failedAtGeneration.delete(options.messageId)

  // Reading never mutates stored state, so no lock: only the replay record
  // below must be atomic, and kvClaim is. Direct copy first.
  type Decrypted = { body: string; authenticity: 'direct' | 'forwarded'; message_index: number }
  let result = null as Decrypted | null
  let used: string | null = null
  for (const pickled of copies) {
    const inbound = ctx.core.Inbound.fromPickle(pickled, ctx.pickleKey)
    const guard = new ctx.core.Guard()
    try {
      result = JSON.parse(
        inbound.decrypt(options.ciphertext, options.channelId, options.authorId, options.messageId, guard),
      ) as Decrypted
      used = pickled
      break
    } catch {
      // Index not reachable with this copy (or invalid): try the next one.
    } finally {
      inbound.free()
      guard.free()
    }
  }
  if (!result) {
    track('e2ee_decrypt_failed_v3')
    return { status: 'failed' }
  }
  // A key sent by its device itself: that device must be one its user
  // approved (a device the server added cannot author messages). A
  // forwarded copy is shown as such ("unverified history"): the device that
  // forwarded it was checked when the share or backup was opened.
  if (result.authenticity === 'direct') {
    const sender = used ? sessionSender(used) : null
    const verdict = sender ? await senderVerdictV3(ctx, sender) : 'reject'
    if (verdict === 'wait') return { status: 'pending' }
    // A removed device only ever trusted on first use: a message this device
    // accepted before (its replay record below) stays readable, nothing new.
    const recorded = verdict === 'history'
      && (await kvGet<string>(`replay:${scope}:${sessionId}:${result.message_index}`)) === options.messageId
    if (verdict === 'reject' || (verdict === 'history' && !recorded)) {
      track('e2ee_v3_sender_refused')
      return { status: 'failed' }
    }
  }
  // Replay protection (same rule as the core's ReplayGuard): a (session,
  // index) pair belongs to one message id forever, so the server cannot show
  // an old ciphertext again as a different message. One record per message
  // instead of a growing per-chat map: constant cost however long the chat.
  const owner = await kvClaim(`replay:${scope}:${sessionId}:${result.message_index}`, options.messageId)
  if (owner !== options.messageId) return { status: 'failed' }
  return {
    status: 'ok',
    text: result.body,
    forwarded: result.authenticity === 'forwarded',
    sessionId,
    messageIndex: result.message_index,
  }
}

/// One-shot variant for callers that cannot re-render on E2EE_V3_KEYS_EVENT
/// (previews, attachments, gallery): waits for one to-device drain when the
/// key is missing, then settles on ok or failed.
export async function decryptV3Settled(options: V3DecryptOptions): Promise<V3DecryptResult> {
  const first = await decryptV3(options)
  if (first.status !== 'pending') return first
  await processToDevice({ id: options.userId })
  const second = await decryptV3(options)
  return second.status === 'pending' ? { status: 'failed' } : second
}

/* ───────────────────────── direct device messages ───────────────────────── */

/// Encrypt a small payload for specific devices over Olm (e.g. a voice room
/// key). Returns one ciphertext per `user:device`; devices without a v3
/// bundle or without a reachable one-time key are absent — callers fall back
/// to v2 for them.
export async function encryptForDevicesV3(
  user: Pick<User, 'id'>,
  targets: Array<{ userId: string; deviceId: string }>,
  kind: string,
  content: unknown,
): Promise<Map<string, V3OlmCiphertext>> {
  if (!V3_WRITE_ENABLED || targets.length === 0) return new Map()
  const ctx = await context(user.id)
  if (!ctx) return new Map()
  if (readyFor !== scopeOf(ctx.userId, ctx.deviceId) && !(await ensureV3Ready(user))) return new Map()
  // The plan's recipients are every individually usable device (valid
  // bundle; verified, in strict mode); the rest get the v2 path.
  const plan = await planConversation(ctx, targets.map(target => target.userId))
  const wanted = new Set(targets.map(target => deviceSlot(target.userId, target.deviceId)))
  const recipients = plan.recipients.filter(keys => wanted.has(deviceSlot(keys.user_id, keys.device_id)))
  if (recipients.length === 0) return new Map()
  return withLock(async () => {
    const device = await loadDevice(ctx)
    try {
      for (const keys of recipients) await checkPin(ctx, keys)
      const out = await olmEncrypt(ctx, device, recipients, kind, JSON.stringify(content))
      await saveDevice(ctx, device)
      return out
    } finally {
      device.free()
    }
  })
}

/// Send a payload over Olm to one of this account's own devices, through
/// the server's to-device queue — only to the v3 bundle signed by
/// `identityKey` (the v2 identity the user just compared), so the server
/// cannot redirect it to a bundle of its own. Returns whether it was queued.
export async function sendToOwnDeviceV3(
  user: Pick<User, 'id'>,
  deviceId: string,
  identityKey: string,
  kind: string,
  content: unknown,
): Promise<boolean> {
  const ctx = await context(user.id)
  if (!ctx || deviceId === ctx.deviceId) return false
  if (readyFor !== scopeOf(ctx.userId, ctx.deviceId) && !(await ensureV3Ready(user))) return false
  const entry = (await queryDevices([ctx.userId], true)).get(ctx.userId)?.find(device => device.deviceId === deviceId)
  if (!entry?.keys || entry.vouchedBy !== identityKey) return false
  const keys = entry.keys
  return withLock(async () => {
    const device = await loadDevice(ctx)
    try {
      const encrypted = await olmEncrypt(ctx, device, [keys], kind, JSON.stringify(content))
      await saveDevice(ctx, device)
      const ciphertext = encrypted.get(deviceSlot(keys.user_id, keys.device_id))
      if (!ciphertext) return false
      await e2eeV3Api.sendToDevice(ctx.deviceId, [{ user_id: keys.user_id, device_id: keys.device_id, ...ciphertext }])
      return true
    } finally {
      device.free()
    }
  })
}

/// Send a payload over Olm to the devices of another user that may receive
/// this account's encrypted content: the recipient rule of a conversation
/// with them (`planConversation`, strict mode included). Devices without a
/// v3 bundle get nothing. Returns how many devices it was queued for.
export async function sendToUserDevicesV3(
  user: Pick<User, 'id'>,
  userId: string,
  kind: string,
  content: unknown,
): Promise<number> {
  if (!V3_WRITE_ENABLED) return 0
  const ctx = await context(user.id)
  if (!ctx || userId === ctx.userId) return 0
  if (readyFor !== scopeOf(ctx.userId, ctx.deviceId) && !(await ensureV3Ready(user))) return 0
  const plan = await planConversation(ctx, [userId])
  const recipients = plan.recipients.filter(keys => keys.user_id === userId)
  if (recipients.length === 0) return 0
  return withLock(async () => {
    const device = await loadDevice(ctx)
    try {
      for (const keys of recipients) await checkPin(ctx, keys)
      const encrypted = await olmEncrypt(ctx, device, recipients, kind, JSON.stringify(content))
      await saveDevice(ctx, device)
      const messages = recipients
        .filter(keys => encrypted.has(deviceSlot(keys.user_id, keys.device_id)))
        .map(keys => ({
          user_id: keys.user_id,
          device_id: keys.device_id,
          ...encrypted.get(deviceSlot(keys.user_id, keys.device_id))!,
        }))
      if (messages.length > 0) await e2eeV3Api.sendToDevice(ctx.deviceId, messages)
      return messages.length
    } finally {
      device.free()
    }
  })
}

/// Whether a to-device payload Olm authenticated against `senderKey` (the
/// sending device's v3 signing key) is accepted as `senderUserId`'s: the
/// sender rule (`senderVerdictV3`). A removed device sends nothing new, so
/// `history` counts as `reject`; `wait` means its records are still syncing.
export async function deviceSenderVerdictV3(
  user: Pick<User, 'id'>,
  senderUserId: string,
  senderDeviceId: string,
  senderKey: string,
): Promise<'accept' | 'wait' | 'reject'> {
  const ctx = await context(user.id)
  if (!ctx) return 'wait'
  const verdict = await senderVerdictV3(ctx, { userId: senderUserId, deviceId: senderDeviceId, ed25519: senderKey })
  return verdict === 'accept' || verdict === 'wait' ? verdict : 'reject'
}

/// The identity key that signed `userId`'s v3 bundle for `deviceId` (the
/// bundle Olm authenticates that device's messages against), or null.
export async function vouchingIdentityV3(userId: string, deviceId: string): Promise<string | null> {
  const entry = (await queryDevices([userId])).get(userId)?.find(device => device.deviceId === deviceId)
  return entry?.vouchedBy ?? null
}

/// The v3 signing key of `userId`'s current bundle for `deviceId`, with the
/// identity key that vouches for it; null when there is none.
export async function currentBundleKeyV3(userId: string, deviceId: string): Promise<{ ed25519: string; vouchedBy: string | null } | null> {
  const entry = (await queryDevices([userId], true)).get(userId)?.find(device => device.deviceId === deviceId)
  return entry?.keys ? { ed25519: entry.keys.ed25519, vouchedBy: entry.vouchedBy } : null
}

/// Decrypt a payload sent with `encryptForDevicesV3`. Olm authenticates the
/// sending device; the returned kind/content are what it encrypted.
export async function decryptFromDeviceV3(
  user: Pick<User, 'id'>,
  senderUserId: string,
  senderDeviceId: string,
  ciphertext: V3OlmCiphertext,
): Promise<{ kind: string; content: unknown }> {
  const ctx = await context(user.id)
  if (!ctx) throw new Error('This device is not registered for encryption yet.')
  const sender = await deviceKeysOf(senderUserId, senderDeviceId)
  if (!sender) throw new Error('Unknown sender device')
  // Only a device its user approved may send this (e.g. a call room key).
  const verdict = await senderVerdictV3(ctx, { userId: senderUserId, deviceId: senderDeviceId, ed25519: sender.ed25519 })
  if (verdict === 'wait') throw new SenderPendingError()
  // `history` too: a removed device sends nothing new.
  if (verdict === 'reject' || verdict === 'history') throw new Error('Sender device is not approved by its owner')
  return withLock(async () => {
    const device = await loadDevice(ctx)
    try {
      const message = await olmDecrypt(ctx, device, sender, ciphertext)
      await saveDevice(ctx, device)
      if (!message) throw new Error('Undecryptable device message')
      return { kind: message.kind, content: message.content }
    } finally {
      device.free()
    }
  })
}

/* ───────────────────────── history sharing ───────────────────────── */

export interface V3ExportedRoomKey {
  v: number
  channel_id: string
  session_id: string
  session_key: string
  first_index: number
  sender_user_id: string
  sender_device_id: string
  sender_ed25519: string
}

/// Max sessions accepted from one history share.
export const MAX_SHARED_SESSIONS = 64

/// Export the Megolm sessions behind `messages` (v3 ones this device can
/// read), each from the oldest shared message on — never earlier — so the
/// recipient reads the shared window and nothing before it.
export async function exportSessionsForHistory(
  user: Pick<User, 'id'>,
  channelId: string,
  messages: Array<{ id: string; author_id: string; ciphertext?: string | null }>,
): Promise<{ sessions: V3ExportedRoomKey[]; messageCount: number }> {
  const firstIndex = new Map<string, number>()
  const sessionOf = new Map<string, string>()
  for (const message of messages) {
    if (!isV3Ciphertext(message.ciphertext)) continue
    const result = await decryptV3({
      userId: user.id,
      channelId,
      authorId: message.author_id,
      messageId: message.id,
      ciphertext: message.ciphertext!,
    })
    if (result.status !== 'ok') continue
    sessionOf.set(message.id, result.sessionId)
    firstIndex.set(result.sessionId, Math.min(firstIndex.get(result.sessionId) ?? Infinity, result.messageIndex))
  }
  if (firstIndex.size === 0) return { sessions: [], messageCount: 0 }
  const ctx = await context(user.id)
  if (!ctx) return { sessions: [], messageCount: 0 }
  const scope = scopeOf(ctx.userId, ctx.deviceId)
  const exports: V3ExportedRoomKey[] = []
  for (const [sessionId, index] of Array.from(firstIndex).slice(0, MAX_SHARED_SESSIONS)) {
    for (const pickled of await loadInbound(scope, sessionId)) {
      const inbound = ctx.core.Inbound.fromPickle(pickled, ctx.pickleKey)
      try {
        const exported = inbound.exportFrom(index)
        if (exported) {
          exports.push(JSON.parse(exported) as V3ExportedRoomKey)
          break
        }
      } finally {
        inbound.free()
      }
    }
  }
  const exportedIds = new Set(exports.map(exported => exported.session_id))
  const messageCount = Array.from(sessionOf.values()).filter(sessionId => exportedIds.has(sessionId)).length
  return { sessions: exports, messageCount }
}

/// Import sessions from a (verified) history share for `channelId`. A session
/// shared by its own sender device (`sharedBy`, from the share's verified
/// signature) counts as direct; any other is forwarded ("unverified
/// history"). Copies already held are kept. When the original sender device
/// is still listed, its Ed25519 key must match the one the sharer claims.
export async function importSharedSessions(
  user: Pick<User, 'id'>,
  channelId: string,
  exports: unknown[],
  sharedBy?: { userId: string; deviceId: string },
): Promise<number> {
  return importExports(user, exports.slice(0, MAX_SHARED_SESSIONS), { channelId, sharedBy })
}

/// Import the sessions another device of this account sent with a history
/// transfer (the caller checked it is approved and Olm authenticated it).
/// Sessions that device created itself count as direct; the rest are
/// forwarded ("unverified history"). Copies already held are kept.
export async function importSessionsFromOwnDevice(
  user: Pick<User, 'id'>,
  senderDeviceId: string,
  exports: unknown[],
): Promise<number> {
  return importExports(user, exports.slice(0, MAX_BACKUP_SESSIONS), {
    sharedBy: { userId: user.id, deviceId: senderDeviceId },
  })
}

async function importExports(
  user: Pick<User, 'id'>,
  exports: unknown[],
  options: { channelId?: string; sharedBy?: { userId: string; deviceId: string } },
): Promise<number> {
  const { channelId, sharedBy } = options
  const ctx = await context(user.id)
  if (!ctx) return 0
  const scope = scopeOf(ctx.userId, ctx.deviceId)
  // One directory query for every sender, rather than one per session.
  const senders = new Set(exports.map(raw => (raw as V3ExportedRoomKey | null)?.sender_user_id)
    .filter((id): id is string => typeof id === 'string'))
  if (senders.size > 0) await queryDevices(Array.from(senders)).catch(() => undefined)
  let imported = 0
  for (const raw of exports) {
    try {
      const exported = raw as V3ExportedRoomKey
      if (typeof exported?.session_id !== 'string' || typeof exported.channel_id !== 'string') continue
      if (channelId !== undefined && exported.channel_id !== channelId) continue
      const listed = (await queryDevices([exported.sender_user_id]))
        .get(exported.sender_user_id)
        ?.find(entry => entry.deviceId === exported.sender_device_id)?.keys
      if (listed && listed.ed25519 !== exported.sender_ed25519) continue
      const inbound = sharedBy
        ? ctx.core.Inbound.fromSharedExport(JSON.stringify(exported), sharedBy.userId, sharedBy.deviceId)
        : ctx.core.Inbound.fromExport(JSON.stringify(exported))
      try {
        if (inbound.channelId !== exported.channel_id) continue
        if (await storeInbound(scope, exported.session_id, inbound.pickle(ctx.pickleKey), inbound.forwarded)) {
          imported += 1
        }
        // Shared by its own author device, whose signed share was accepted
        // (v2 sender rule): judge that key now, while the device is listed,
        // so its messages stay readable once it is removed if its owner's
        // identity vouches for it (the verdict pins it).
        if (!inbound.forwarded) {
          const sender = { userId: exported.sender_user_id, deviceId: exported.sender_device_id, ed25519: exported.sender_ed25519 }
          await senderVerdictV3(ctx, sender).catch(() => undefined)
          const slot = pinKey(ctx.userId, sender.userId, sender.deviceId)
          if (!(await kvGet<string>(slot))) await kvSet(slot, sender.ed25519)
        }
      } finally {
        inbound.free()
      }
    } catch {
      // Malformed entry: skip it.
    }
  }
  if (imported > 0) emitKeysEvent(true)
  return imported
}

/* ───────────────────────── key backup ───────────────────────── */

/// Max sessions in a passphrase backup (keeps the blob under the server's
/// 2 MB limit).
const MAX_BACKUP_SESSIONS = 2500

/// Every session this device can read, exported from its first known index,
/// for the passphrase-encrypted key backup (Settings → Privacy).
export async function exportSessionsForBackup(user: Pick<User, 'id'>): Promise<V3ExportedRoomKey[]> {
  const ctx = await context(user.id)
  if (!ctx) return []
  const scope = scopeOf(ctx.userId, ctx.deviceId)
  const exports: V3ExportedRoomKey[] = []
  // Direct copies first; a forwarded copy only for sessions held no other way.
  const direct = await kvKeys(directSlot(scope, ''))
  const directIds = new Set(direct.map(key => key.slice(directSlot(scope, '').length)))
  const forwarded = (await kvKeys(forwardedSlot(scope, '')))
    .filter(key => !directIds.has(key.slice(forwardedSlot(scope, '').length)))
  for (const key of [...direct, ...forwarded].slice(-MAX_BACKUP_SESSIONS)) {
    const pickled = await kvGet<string>(key)
    if (!pickled) continue
    try {
      const inbound = ctx.core.Inbound.fromPickle(pickled, ctx.pickleKey)
      try {
        exports.push(JSON.parse(inbound.export()) as V3ExportedRoomKey)
      } finally {
        inbound.free()
      }
    } catch {
      // Unreadable pickle: skip it.
    }
  }
  return exports
}

/// Restore sessions from a passphrase backup (marked forwarded; sessions
/// already held are kept). Each stays bound to its own conversation.
export async function importSessionsFromBackup(user: Pick<User, 'id'>, exports: unknown[]): Promise<number> {
  const ctx = await context(user.id)
  if (!ctx) return 0
  const scope = scopeOf(ctx.userId, ctx.deviceId)
  let imported = 0
  for (const raw of exports.slice(0, MAX_BACKUP_SESSIONS)) {
    try {
      const exported = raw as V3ExportedRoomKey
      if (typeof exported?.session_id !== 'string') continue
      const inbound = ctx.core.Inbound.fromExport(JSON.stringify(exported))
      try {
        if (await storeInbound(scope, exported.session_id, inbound.pickle(ctx.pickleKey), true)) imported += 1
      } finally {
        inbound.free()
      }
    } catch {
      // Malformed entry: skip it.
    }
  }
  if (imported > 0) emitKeysEvent(true)
  return imported
}
