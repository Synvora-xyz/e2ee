/// Cross-signing for the web/desktop client (ADR 0003, option B): one
/// identity per account instead of one per device.
///
/// * Master key: the account's identity. Contacts verify it once (the v3
///   safety code is computed over master keys).
/// * Self-signing key: signs each of the account's devices, so a verified
///   contact's new devices are trusted without comparing codes again.
/// * User-signing key: signs the master keys of contacts the user verified.
///
/// Trust starts from the master key this device *anchored*: one it created,
/// restored from the passphrase backup, or confirmed by comparing a
/// device-approval code with an already approved device. What the server
/// lists is checked against that anchor by the shared core
/// (crates/synvora-e2ee `cross_signing`); this file only does
/// storage, networking and orchestration.
///
/// The private keys are stored encrypted under a non-extractable AES-GCM key
/// (same protection as the Olm account), and travel only to the passphrase
/// backup or, over Olm, to a device the user just approved.

import {
  ApiError,
  crossSigningApi,
  type CrossSigningDeviceList,
  type CrossSigningDeviceListEntry,
  type CrossSigningListedDevice,
  type CrossSigningManifest,
  type CrossSigningPublic,
  type CrossSigningUserEntry,
  type User,
} from '../api'
import { level1PeersAdmitted } from '../clientLevel'
import { withTrustCommitLock } from './trustGeneration'
import { getOrCreateDeviceIdentity, getStoredDeviceId } from '../deviceIdentity'
import { getStoredMessageIdentity } from '../messageE2ee'
import {
  bumpTrustGeneration,
  clearContactVerification,
  contactVerificationState,
  emitContactVerificationChange,
  getPinnedDevice,
  registerCrossSignedTrust,
  registerIdentityView,
  registerIdentityViewExpiry,
  type ContactVerificationState,
  type CrossSignedDevice,
  type RecipientDeviceSnapshot,
  type V3DeviceVoucher,
} from '../messageDevicePins'
import { loadE2eeCore } from './core'
import { kvDelete, kvGet, kvSet } from './store'
import { currentBundleKeyV3, onToDeviceKind, processToDevice, sendToOwnDeviceV3, vouchingIdentityV3 } from './v3'
import {
  applyBackupIdentity,
  backupExportPlan,
  backupIdentityVerdict,
  exportIdentityVerdict,
  CheckpointGossip,
  checkpointComparable,
  checkpointTag,
  decisionKept,
  nextRecordRev,
  planChain,
  realignTarget,
  RecordsFreshness,
  restoredRecordTrusted,
  restoreUnlocked,
  vouchedPeer,
  type Checkpoint,
  type DecisionPrint,
} from './identitySync'
import type { IdentityStatus } from '../recipientPolicy'

/// To-device payload kind carrying the private keys to an approved device.
export const CROSS_SIGNING_SECRETS_KIND = 'cross_signing_secrets'
/// To-device kind: a device waiting for the account's keys asks the
/// approved devices for them (empty payload).
export const CROSS_SIGNING_SECRETS_REQUEST_KIND = 'cross_signing_secrets_request'
/** To-device kind: an approved device's view of the identity records (version + hash). */
export const IDENTITY_CHECKPOINT_KIND = 'identity_records_checkpoint'
/// Window event fired whenever this account's cross-signing state changes.
export const CROSS_SIGNING_EVENT = 'synvora:cross-signing'
/// This device just approved another one and handed it the account's keys
/// (detail: `OwnDeviceApprovedDetail`): history goes to it next.
export const OWN_DEVICE_APPROVED_EVENT = 'synvora:own-device-approved'
/// The user confirmed this device's approval code (detail: `{ userId }`).
export const THIS_DEVICE_CONFIRMED_EVENT = 'synvora:this-device-confirmed'

export interface OwnDeviceApprovedDetail {
  userId: string
  deviceId: string
  identityKey: string
}

function emitOwnDeviceApproved(userId: string, device: CrossSigningListedDevice) {
  window.dispatchEvent(new CustomEvent<OwnDeviceApprovedDetail>(OWN_DEVICE_APPROVED_EVENT, {
    detail: { userId, deviceId: device.device_id, identityKey: device.identity_key },
  }))
}
const QUERY_TTL_MS = 30_000

/* ───────────────────────── types ───────────────────────── */

export interface ComparisonCode {
  digits: string[]
  qr_payload: string
}

export interface TrustReport {
  master_key: string | null
  verified: boolean
  previously_verified: boolean
  viewer_ready: boolean
  devices: Array<{ device_id: string; cross_signed: boolean; endorses_master: boolean }>
}

export type CrossSigningStatus =
  /// This device holds the account's keys and trusts them.
  | { state: 'ready'; master: string }
  /// Approved by code comparison; waiting for the keys from the other device.
  | { state: 'waiting_for_keys'; master: string }
  /// The account has an identity this device does not trust yet: approve it
  /// from another device, restore the backup, or reset. `changed`: this
  /// device trusted a different identity before (reset elsewhere, or the
  /// server swapped it).
  | { state: 'needs_approval'; master: string; changed: boolean }
  /// Not registered for encryption yet, or the server is unreachable.
  | { state: 'unavailable' }

/// Contact verification, including the cross-signing state "verified, but
/// one of their devices is not approved by them".
export type ContactState = ContactVerificationState | 'untrusted_device' | 'identity_changed'

/* ───────────────────────── storage ───────────────────────── */

const anchorKey = (userId: string) => `xsign-anchor:${userId}`
const secretsKey = (userId: string) => `xsign-secrets:${userId}`
const pendingKey = (userId: string) => `xsign-pending:${userId}`

interface WrappedSecret {
  wrappingKey: CryptoKey
  iv: Uint8Array<ArrayBuffer>
  ciphertext: ArrayBuffer
}

async function storeSecret(key: string, text: string): Promise<void> {
  const wrappingKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, wrappingKey, new TextEncoder().encode(text))
  await kvSet(key, { wrappingKey, iv, ciphertext } satisfies WrappedSecret)
}

async function loadSecret(key: string): Promise<string | null> {
  const stored = await kvGet<WrappedSecret>(key)
  if (!stored) return null
  try {
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: stored.iv }, stored.wrappingKey, stored.ciphertext)
    return new TextDecoder().decode(plain)
  } catch {
    return null
  }
}

/* ───────────────────────── directory ───────────────────────── */

const cache = new Map<string, { at: number; entry: CrossSigningUserEntry }>()
const emptyEntry: CrossSigningUserEntry = { keys: null, devices: [], signature: null }

/// Drop cached listings (all, or of some users) so the next read refetches.
export function invalidateCrossSigning(userIds?: string[]): void {
  bumpTrustGeneration()
  if (!userIds) {
    cache.clear()
    return
  }
  for (const key of [...cache.keys()]) {
    if (userIds.some(id => key.endsWith(`:${id}`))) cache.delete(key)
  }
}

async function query(viewerId: string, userIds: string[], force = false): Promise<Map<string, CrossSigningUserEntry>> {
  const now = Date.now()
  const slot = (id: string) => `${viewerId}:${id}`
  const stale = [...new Set(userIds)].filter(id => force || (cache.get(slot(id))?.at ?? 0) + QUERY_TTL_MS < now)
  if (stale.length > 0) {
    const { users } = await crossSigningApi.query(stale)
    for (const id of stale) cache.set(slot(id), { at: now, entry: users[id] ?? emptyEntry })
  }
  return new Map(userIds.map(id => [id, cache.get(slot(id))?.entry ?? emptyEntry]))
}

/* ───────────────────────── this device ───────────────────────── */

interface LocalDevice {
  deviceId: string
  identityKey: string
  messageKey: string
  /// Sign with this device's v2 identity (never exported by the browser).
  sign: (text: string) => Promise<string>
}

const toBase64 = (bytes: ArrayBuffer) => btoa(String.fromCharCode(...new Uint8Array(bytes)))

async function localDevice(userId: string): Promise<LocalDevice | null> {
  const deviceId = getStoredDeviceId(userId)
  if (!deviceId) return null
  const identity = await getOrCreateDeviceIdentity()
  const message = await getStoredMessageIdentity(userId, deviceId)
  return {
    deviceId,
    identityKey: identity.publicKeyBase64,
    messageKey: message?.publicKeyBase64 ?? '',
    sign: async text => toBase64(await crypto.subtle.sign('Ed25519', identity.privateKey, new TextEncoder().encode(text))),
  }
}

const signedDevice = (device: { device_id: string; identity_key: string; message_key: string }) =>
  JSON.stringify({ device_id: device.device_id, identity_key: device.identity_key, message_key: device.message_key })

/* ───────────────────────── status ───────────────────────── */

let activeUserId: string | null = null
let status: CrossSigningStatus = { state: 'unavailable' }

export function crossSigningStatus(): CrossSigningStatus {
  return status
}

/// Something sender and contact decisions depend on changed: decisions
/// remembered so far are taken again (messageDevicePins trust generation),
/// and the UI re-reads.
function notifyIdentityChange() {
  bumpTrustGeneration()
  window.dispatchEvent(new CustomEvent(CROSS_SIGNING_EVENT))
}

function setStatus(next: CrossSigningStatus) {
  // Only a real change moves the trust generation: the same status set
  // again (every ensure run) must not keep sender decisions unsettled.
  const changed = JSON.stringify(next) !== JSON.stringify(status)
  status = next
  if (changed) bumpTrustGeneration()
  window.dispatchEvent(new CustomEvent(CROSS_SIGNING_EVENT))
}

function withLock<T>(body: () => Promise<T>): Promise<T> {
  if (typeof navigator !== 'undefined' && 'locks' in navigator) {
    return navigator.locks.request('synvora-cross-signing', body) as Promise<T>
  }
  return body()
}

let ensuring: Promise<CrossSigningStatus> | null = null
let queued: Promise<CrossSigningStatus> | null = null

/// Bring this device's cross-signing up to date: create the account's
/// identity if it has none, keep this device's signature and endorsement
/// current, adopt keys sent by another device. Call after the device's
/// message key is published. A call made while a run is in progress gets
/// one more run after it, so nothing that changed meanwhile is missed.
/// Never throws.
export function ensureCrossSigning(user: Pick<User, 'id'>): Promise<CrossSigningStatus> {
  if (ensuring) {
    queued ??= ensuring.then(() => {
      queued = null
      return ensureCrossSigning(user)
    })
    return queued
  }
  ensuring = withLock(() => doEnsure(user))
    .catch(error => {
      console.warn('Cross-signing setup failed', error)
      return status
    })
    .finally(() => {
      ensuring = null
    })
  return ensuring
}

async function doEnsure(user: Pick<User, 'id'>): Promise<CrossSigningStatus> {
  activeUserId = user.id
  const local = await localDevice(user.id)
  if (!local) {
    setStatus({ state: 'unavailable' })
    return status
  }
  const core = await loadE2eeCore()
  let entry = (await query(user.id, [user.id], true)).get(user.id)!
  const anchor = await kvGet<string>(anchorKey(user.id))
  let secrets = await loadSecret(secretsKey(user.id))

  if (!entry.keys) {
    // No identity on the server: publish ours if this device has one (the
    // server lost it), otherwise create the account's identity.
    const published = anchor && secrets
      ? await publishKeys(user.id, local, secrets)
      : await bootstrap(user.id, local)
    if (!published) {
      entry = (await query(user.id, [user.id], true)).get(user.id)!
      secrets = await loadSecret(secretsKey(user.id))
    } else {
      setStatus({ state: 'ready', master: published })
      return status
    }
  }
  const keys = entry.keys
  if (!keys) {
    setStatus({ state: 'unavailable' })
    return status
  }
  const anchored = await kvGet<string>(anchorKey(user.id))
  if (anchored !== keys.master_key) {
    setStatus({ state: 'needs_approval', master: keys.master_key, changed: Boolean(anchored) })
    return status
  }
  if (!secrets || !core.xsignSecretsMatch(secrets, JSON.stringify(keys))) {
    if (!(await adoptPending(user.id, keys))) {
      setStatus({ state: 'waiting_for_keys', master: keys.master_key })
      keepRequestingSecrets(user.id)
      return status
    }
    secrets = await loadSecret(secretsKey(user.id))
  }
  await keepOwnDeviceSigned(user.id, local, keys, entry, secrets!)
  // Signed fresh: a device approved or removed a moment ago is reflected.
  await keepDeviceListCurrent(user.id, local, keys, (await query(user.id, [user.id], true)).get(user.id)!, secrets!)
    .catch(error => console.warn('Device list update failed', error))
  setStatus({ state: 'ready', master: keys.master_key })
  void syncManifest(user.id)
  return status
}

/// Create and publish the account's identity from this device. Returns the
/// master key, or null when another device won the race.
async function bootstrap(userId: string, local: LocalDevice): Promise<string | null> {
  const core = await loadE2eeCore()
  const generated = JSON.parse(core.xsignGenerate(userId)) as { secrets: string; public: CrossSigningPublic }
  // Persist first: keys that reach the server must never be lost here.
  await storeSecret(secretsKey(userId), generated.secrets)
  await kvSet(anchorKey(userId), generated.public.master_key)
  const published = await publishKeys(userId, local, generated.secrets)
  if (!published) {
    await kvDelete(anchorKey(userId))
    await kvDelete(secretsKey(userId))
  }
  return published
}

/// Upload the keys of `secrets` with this device signed and endorsing them.
async function publishKeys(
  userId: string,
  local: LocalDevice,
  secrets: string,
  replace?: { current_password?: string; totp_code?: string },
): Promise<string | null> {
  const core = await loadE2eeCore()
  const keys = JSON.parse(core.xsignPublic(userId, secrets)) as CrossSigningPublic
  const device = { device_id: local.deviceId, identity_key: local.identityKey, message_key: local.messageKey }
  const deviceSignature = core.xsignSignDevice(userId, secrets, signedDevice(device))
  const endorsement = await local.sign(core.xsignEndorsementInput(userId, local.deviceId, keys.master_key))
  try {
    await crossSigningApi.uploadKeys({
      keys,
      device_id: local.deviceId,
      device_signature: deviceSignature,
      endorsement,
      replace,
    })
  } catch (error) {
    if (error instanceof ApiError && error.status === 409 && !replace) return null
    throw error
  }
  invalidateCrossSigning([userId])
  return keys.master_key
}

/// Keep this device's self-signing signature and master endorsement in
/// step with its current keys (they change when a key is rotated).
async function keepOwnDeviceSigned(
  userId: string,
  local: LocalDevice,
  keys: CrossSigningPublic,
  entry: CrossSigningUserEntry,
  secrets: string,
): Promise<void> {
  const core = await loadE2eeCore()
  const listed = entry.devices.find(device => device.device_id === local.deviceId)
  // Sign only the keys this device really has, and only once the server
  // lists them (the message key upload may still be in flight).
  if (!listed || listed.identity_key !== local.identityKey || listed.message_key !== local.messageKey) return
  const report = evaluate(core, {
    viewer_user_id: userId,
    viewer_anchor: keys.master_key,
    viewer_keys: keys,
    target_user_id: userId,
    target_keys: keys,
    devices: [listed],
    viewer_signature: null,
  })
  const own = report.devices[0]
  let changed = false
  if (!own?.cross_signed) {
    await crossSigningApi.signDevice(local.deviceId, core.xsignSignDevice(userId, secrets, signedDevice(listed)))
    changed = true
  }
  if (!own?.endorses_master) {
    const endorsement = await local.sign(core.xsignEndorsementInput(userId, local.deviceId, keys.master_key))
    await crossSigningApi.endorse(local.deviceId, keys.master_key, endorsement)
    changed = true
  }
  if (changed) invalidateCrossSigning([userId])
}

/// Adopt keys another device sent, once this device anchored the identity
/// they belong to. Returns whether they were adopted.
async function adoptPending(userId: string, keys: CrossSigningPublic): Promise<boolean> {
  const stored = await loadSecret(pendingKey(userId))
  if (!stored) return false
  let pending: PendingSecrets
  try {
    pending = JSON.parse(stored) as PendingSecrets
  } catch {
    await kvDelete(pendingKey(userId))
    return false
  }
  const core = await loadE2eeCore()
  if (!core.xsignSecretsMatch(pending.secrets, JSON.stringify(keys))) {
    // Not the private half of the identity this device trusts: drop them.
    await kvDelete(pendingKey(userId))
    return false
  }
  // Sent by a device that is (still) current in the account's device list,
  // with the key Olm authenticated: a removed device holding old keys hands
  // over nothing. Kept until the list can be checked (it may be unreachable
  // for a moment, or not name the sender yet).
  if (typeof pending.senderDeviceId !== 'string' || typeof pending.senderKey !== 'string') {
    await kvDelete(pendingKey(userId))
    return false
  }
  const sender = await approvedOwnSender(userId, pending.senderDeviceId, pending.senderKey)
  if (!sender) return false
  // From the device the user compared the code with, with the key compared.
  const expected = await expectedApprover(userId)
  if (expected && !sameEntry(expected, sender)) {
    await kvDelete(pendingKey(userId))
    return false
  }
  // And this device current in that list, through the version the sender
  // wrote when approving it: the history checked from the version its
  // approval code covered and through the sender's, so neither an older one
  // (from before a device was removed) nor another branch counts here.
  if (!(await listedThrough(userId, pending.deviceList ?? null))) return false
  await storeSecret(secretsKey(userId), pending.secrets)
  await kvDelete(expectedApproverKey(userId))
  // The approving device's checkpoint: this device must reach that version,
  // with that content, before judging contacts.
  await noteCheckpoint(userId, { version: pending.manifestVersion, hash: pending.manifestHash ?? null }, pending.senderRestored === true)
  await kvDelete(pendingKey(userId))
  return true
}

/// The device the user compared this device's approval code with (its id
/// and identity key): the account keys, and the first checkpoints, are taken
/// only from it — another device current in the same list version could
/// otherwise hand over keys (and its view of the list) instead.
const expectedApproverKey = (userId: string) => `xsign-expected-approver:${userId}`

async function expectedApprover(userId: string): Promise<CrossSigningDeviceListEntry | null> {
  return (await kvGet<CrossSigningDeviceListEntry>(expectedApproverKey(userId))) ?? null
}

/// Whether a payload from `deviceId` may come before the keys: from the
/// expected approver when there is one.
async function fromExpectedApprover(userId: string, deviceId: string): Promise<boolean> {
  const expected = await expectedApprover(userId)
  return !expected || expected.device_id === deviceId
}

/// Keys another device sent, waiting for this device to anchor the identity
/// they belong to; with the sender, checked again when they are adopted.
interface PendingSecrets {
  secrets: string
  manifestVersion: number
  manifestHash?: string | null
  senderRestored?: boolean
  senderDeviceId?: string
  senderKey?: string
  /// The sender's device list version when it sent them (the one naming
  /// this device).
  deviceList?: { version: number; hash: string } | null
}

/// Whether this device is current, with its key, in the account's verified
/// device list — a history that passes through `through` when given (the
/// version the sender wrote when approving it, recorded as a required point
/// first: a higher version alone proves nothing, it may be another branch).
async function listedThrough(userId: string, through: ListPoint | null): Promise<boolean> {
  const local = await localDevice(userId)
  const entry = (await query(userId, [userId], true)).get(userId)!
  if (!local || !entry.keys) return false
  if (through) await requireOwnListPoint(userId, entry.keys.master_key, through)
  const check = await verifiedDeviceList(userId, userId, entry)
  if (check.status === 'absent') return through === null && level1PeersAdmitted()
  if (check.status !== 'current') return false
  return check.list.devices.some(device => sameEntry(device, { device_id: local.deviceId, identity_key: local.identityKey }))
}

function validListPoint(value: unknown): value is { version: number; hash: string } {
  const point = value as { version?: unknown; hash?: unknown } | null
  return Boolean(point) && validVersion(point!.version) && point!.version > 0 && validHash(point!.hash)
}

onToDeviceKind(CROSS_SIGNING_SECRETS_KIND, async (senderUserId, senderDeviceId, content, senderKey) => {
  const userId = activeUserId
  // Only this account's own devices may hand over its keys; whether they are
  // the right ones is checked against the anchor before they are used, and
  // the sender against the device list (here when this device is anchored,
  // otherwise when it adopts them).
  if (!userId || senderUserId !== userId || senderDeviceId === getStoredDeviceId(userId)) return
  // Only from the device the user compared the approval code with.
  if (!(await fromExpectedApprover(userId, senderDeviceId))) return
  const payload = content as {
    secrets?: unknown
    manifest_version?: unknown
    manifest_hash?: unknown
    restored?: unknown
    device_list?: unknown
  } | null
  const secrets = payload?.secrets
  if (typeof secrets !== 'string' || secrets.length > 4096) return
  const manifestVersion = validVersion(payload?.manifest_version) ? payload.manifest_version : 0
  const manifestHash = validHash(payload?.manifest_hash) ? payload.manifest_hash : null
  // A version needs its hash (senders always send both).
  if (manifestVersion > 0 && !manifestHash) return
  // A sender itself restored from a backup vouches for nothing.
  const senderRestored = payload?.restored === true
  const deviceList = validListPoint(payload?.device_list) ? { version: payload.device_list.version, hash: payload.device_list.hash } : null
  const anchored = Boolean(await kvGet<string>(anchorKey(userId)))
  if (anchored) {
    const sender = await approvedOwnSender(userId, senderDeviceId, senderKey)
    const expected = await expectedApprover(userId)
    if (!sender || (expected && !sameEntry(expected, sender))) return
  }
  if ((await loadSecret(secretsKey(userId))) === secrets) {
    // Keys this device already holds (restored from a backup): the sender's
    // records checkpoint and device list version are what is new, from a
    // device current in the list. This device's list must pass through it.
    await confirmOwnListPoint(userId, deviceList)
    await noteCheckpoint(userId, { version: manifestVersion, hash: manifestHash }, senderRestored)
    await kvDelete(expectedApproverKey(userId))
    void syncManifest(userId)
    return
  }
  const pending: PendingSecrets = { secrets, manifestVersion, manifestHash, senderRestored, senderDeviceId, senderKey, deviceList }
  await storeSecret(pendingKey(userId), JSON.stringify(pending))
  await ensureCrossSigning({ id: userId })
})

onToDeviceKind(IDENTITY_CHECKPOINT_KIND, async (senderUserId, senderDeviceId, content, senderKey) => {
  const userId = activeUserId
  if (!userId || senderUserId !== userId || senderDeviceId === getStoredDeviceId(userId)) return
  // Until the keys arrive, only the device the user compared the code with.
  if (!(await fromExpectedApprover(userId, senderDeviceId))) return
  const payload = content as {
    version?: unknown
    hash?: unknown
    reply?: unknown
    needs_ack?: unknown
    ack?: unknown
    restored?: unknown
    device_list?: unknown
  } | null
  const theirs = { version: payload?.version, hash: payload?.hash }
  if (!validCheckpoint(theirs)) return
  // Only a device current in the account's device list speaks for its records.
  const sender = await approvedOwnSender(userId, senderDeviceId, senderKey)
  if (!sender) return
  // Its device list version: this device's list must pass through it (and a
  // restored device takes it as the confirmation it waits for).
  if (validListPoint(payload?.device_list)) {
    await confirmOwnListPoint(userId, { version: payload.device_list.version, hash: payload.device_list.hash })
  }
  if (validCheckpoint(payload?.ack)) gossip.noteAck(senderDeviceId, checkpointTag(payload.ack))
  await noteCheckpoint(userId, theirs, payload?.restored === true)
  const synced = await syncManifest(userId)
  const ours = await currentCheckpoint(userId)
  if (!ours) return
  // Acknowledge what was asked to be (with our checkpoint, so on a fork the
  // sender finds out too), and answer a device that is behind or differs;
  // answers ask for nothing, so the exchange ends.
  const differs = ours.version !== theirs.version || ours.hash !== theirs.hash
  if (payload?.needs_ack === true || payload?.reply === true || (synced && differs)) {
    await sendCheckpointTo(userId, sender, ours, {
      reply: false,
      needsAck: false,
      ack: theirs,
      restored: (await restoredState(userId)) !== null,
    })
  }
})

/* ───────────────────────── approving devices ───────────────────────── */

/// The newest version of the account's device list as this device verified
/// it, for an approval code: the whole check, null when the account has
/// none. Throws when the list cannot be trusted (no code can be compared).
async function approvalList(userId: string, entry: CrossSigningUserEntry): Promise<{ list: CrossSigningDeviceList; hash: string } | null> {
  const check = await verifiedDeviceList(userId, userId, entry)
  if (check.status === 'current') return { list: check.list, hash: check.hash }
  if (check.status === 'absent') return null
  throw new Error('Your device list could not be verified. Check your connection and try again.')
}

/// What this (not yet approved, or restored) device shows: the code over
/// the master key the server lists, this device's own keys, the newest
/// device list version it verified (from its checkpoint, or from version 1)
/// and the device the user approves it from. The approving device computes
/// it over its own view and itself, so the codes match only if the server
/// showed both the same identity and the same list, and the user compares
/// with that device. `approvers`: the devices the list names, to pick from.
export interface ThisDeviceApproval {
  code: ComparisonCode
  master: string
  deviceList: { version: number; hash: string } | null
  approver: CrossSigningDeviceListEntry | null
  approvers: CrossSigningDeviceListEntry[]
}

export async function thisDeviceApprovalCode(user: Pick<User, 'id'>, approverId?: string): Promise<ThisDeviceApproval | null> {
  const local = await localDevice(user.id)
  if (!local) return null
  const entry = (await query(user.id, [user.id], true)).get(user.id)!
  if (!entry.keys) return null
  const list = await approvalList(user.id, entry)
  const approvers = list ? list.list.devices.filter(device => device.device_id !== local.deviceId) : []
  // By default the device that wrote the newest list version: it runs an app
  // that computes this code (an app from before device lists shows another).
  const author = approvers.find(device => sameEntry(device, list!.list.author)) ?? null
  const approver = list
    ? approvers.find(device => device.device_id === approverId) ?? author ?? approvers[0] ?? null
    : null
  // A list naming no other device: nobody can approve this one.
  if (list && !approver) return null
  const core = await loadE2eeCore()
  const device = { device_id: local.deviceId, identity_key: local.identityKey, message_key: local.messageKey }
  const code = JSON.parse(core.xsignDeviceCode(
    user.id,
    entry.keys.master_key,
    signedDevice(device),
    list?.hash ?? '',
    approver ? JSON.stringify(approver) : '',
  )) as ComparisonCode
  return {
    code,
    master: entry.keys.master_key,
    deviceList: list ? { version: list.list.version, hash: list.hash } : null,
    approver,
    approvers,
  }
}

/// The user confirmed on this device that its code matches the one on the
/// approving device: trust the master key from now on, and take the keys
/// only from that device. The device list checkpoint already holds the
/// version the code covered (verifying it stored it); it must still be that
/// version or one that follows it. A restored device's quarantine ends: the
/// code covered the list as the approving device sees it.
export async function confirmThisDeviceApproval(user: Pick<User, 'id'>, approval: ThisDeviceApproval): Promise<CrossSigningStatus> {
  const { master } = approval
  const entry = (await query(user.id, [user.id], true)).get(user.id)!
  if (entry.keys?.master_key !== master) throw new Error('The account identity changed. Start again.')
  const check = await verifiedDeviceList(user.id, user.id, entry)
  const listKept = approval.deviceList
    ? check.status === 'current' && (check.list.version > approval.deviceList.version
      || (check.list.version === approval.deviceList.version && check.hash === approval.deviceList.hash))
    : check.status === 'absent'
  if (!listKept) throw new Error('Your device list changed. Start again.')
  if (approval.deviceList) {
    // The approving device's version must stay on this history.
    await requireOwnListPoint(user.id, master, approval.deviceList)
  }
  const core = await loadE2eeCore()
  await withLock(async () => {
    if (approval.approver) await kvSet(expectedApproverKey(user.id), approval.approver)
    else await kvDelete(expectedApproverKey(user.id))
    await kvSet(anchorKey(user.id), master)
    // Keys of a previous identity are useless now.
    const stale = await loadSecret(secretsKey(user.id))
    if (stale && !core.xsignSecretsMatch(stale, JSON.stringify(entry.keys))) await kvDelete(secretsKey(user.id))
  })
  await endListQuarantine(user.id)
  emitAllContacts()
  window.dispatchEvent(new CustomEvent(THIS_DEVICE_CONFIRMED_EVENT, { detail: { userId: user.id } }))
  // The approving device may have sent the keys already: fetch them now
  // rather than waiting for the next gateway nudge.
  await processToDevice(user)
  return ensureCrossSigning(user)
}

/// This account's devices that its identity has not signed (excluding this
/// device), for the "approve your devices" list.
export async function unapprovedOwnDevices(user: Pick<User, 'id'>): Promise<CrossSigningListedDevice[]> {
  const local = await localDevice(user.id)
  const anchor = await kvGet<string>(anchorKey(user.id))
  const entry = (await query(user.id, [user.id], true)).get(user.id)!
  if (!anchor || entry.keys?.master_key !== anchor) return []
  const core = await loadE2eeCore()
  const report = evaluate(core, {
    viewer_user_id: user.id,
    viewer_anchor: anchor,
    viewer_keys: entry.keys,
    target_user_id: user.id,
    target_keys: entry.keys,
    devices: entry.devices,
    viewer_signature: null,
  })
  const signed = new Set(report.devices.filter(device => device.cross_signed).map(device => device.device_id))
  // With a device list, approved means current in it (with that key).
  const list = await ownDeviceList(user.id)
  const approved = (device: CrossSigningListedDevice) => signed.has(device.device_id)
    && (!list || list.devices.some(current => sameEntry(current, device)))
  return entry.devices.filter(device => device.device_id !== local?.deviceId && !approved(device))
}

/// The code an approved device shows for one of the account's other
/// devices: over the identity it anchored, that device's keys, the newest
/// device list version it verified and itself as the approver.
export async function approvalCodeFor(user: Pick<User, 'id'>, device: CrossSigningListedDevice): Promise<ComparisonCode> {
  const anchor = await kvGet<string>(anchorKey(user.id))
  if (!anchor) throw new Error('This device is not approved yet.')
  const local = await localDevice(user.id)
  if (!local) throw new Error('This device is not approved yet.')
  const entry = (await query(user.id, [user.id], true)).get(user.id)!
  if (entry.keys?.master_key !== anchor) throw new Error('The account identity changed. Start again.')
  const list = await approvalList(user.id, entry)
  const self = { device_id: local.deviceId, identity_key: local.identityKey }
  if (list && !list.list.devices.some(current => sameEntry(current, self))) {
    throw new Error('This device cannot approve others yet.')
  }
  const core = await loadE2eeCore()
  return JSON.parse(core.xsignDeviceCode(
    user.id,
    anchor,
    signedDevice(device),
    list?.hash ?? '',
    list ? JSON.stringify(self) : '',
  )) as ComparisonCode
}

/// Approve one of the account's devices after the codes matched: sign it and
/// send it the account's keys over Olm. `keysSent` is false when that device
/// has no reachable v3 bundle signed by the compared identity; it is still
/// approved, but must get the keys another way (backup) to verify contacts.
export async function approveOwnDevice(user: Pick<User, 'id'>, device: CrossSigningListedDevice): Promise<{ keysSent: boolean }> {
  if (status.state !== 'ready') throw new Error('This device cannot approve others yet.')
  const secrets = await loadSecret(secretsKey(user.id))
  if (!secrets) throw new Error('This device cannot approve others yet.')
  const core = await loadE2eeCore()
  // The new device must not accept identity records older than ours: no
  // approval without records synced (and uploaded) right now.
  invalidateIdentityRecords()
  if (!(await syncManifest(user.id))) {
    throw new Error('Your identity records could not be synced. Check your connection and try again.')
  }
  await crossSigningApi.signDevice(device.device_id, core.xsignSignDevice(user.id, secrets, signedDevice(device)))
  invalidateCrossSigning([user.id])
  // Approved means current in the device list: written by this device, which
  // is current in it (a signature alone makes no device current). The keys
  // go out only once the verified list names the device with that key.
  await addToOwnDeviceList(user.id, secrets, { device_id: device.device_id, identity_key: device.identity_key })
  const keysSent = await sendSecretsTo(user.id, device)
  // A device approved right after it signed in may not have published its
  // v3 bundle yet: keep trying for a while (it also asks for them itself).
  if (keysSent) emitOwnDeviceApproved(user.id, device)
  else retrySecretsTo(user.id, device)
  notifyIdentityChange()
  return { keysSent }
}

/// Attempts at writing the device list version that adds an approved device
/// (another device may publish first: each conflict is retried on the new head).
const DEVICE_LIST_ADD_ATTEMPTS = 3

/// Make `device` current in the account's device list, written by this
/// device, and confirm it in the list as verified afterwards. Throws when it
/// is not there: nothing may be sent to a device the list does not name.
async function addToOwnDeviceList(userId: string, secrets: string, device: CrossSigningDeviceListEntry): Promise<void> {
  const local = await localDevice(userId)
  if (!local) throw new Error('This device cannot approve others yet.')
  for (let attempt = 0; ; attempt += 1) {
    const entry = (await query(userId, [userId], true)).get(userId)!
    const keys = entry.keys
    if (!keys) break
    const check = await verifiedDeviceList(userId, userId, entry)
    if (check.status === 'current' && check.list.devices.some(current => sameEntry(current, device))) return
    if (attempt === DEVICE_LIST_ADD_ATTEMPTS) break
    if (check.status === 'current') {
      await publishDeviceList(userId, local, keys, secrets, check.list, { add: [device], remove: [] })
    } else if (check.status === 'absent') {
      // No list yet: starting it lists every signed device, this one too.
      await keepDeviceListCurrent(userId, local, keys, entry, secrets)
    } else {
      break
    }
  }
  throw new Error('The device list could not be updated. Check your connection and try again.')
}

/* ───────────────────────── delivering the keys ───────────────────────── */

/// Waits between attempts to deliver the keys to a device that cannot
/// receive them yet, or to ask for them.
const SECRETS_RETRY_DELAYS_MS = [2_000, 10_000, 30_000, 60_000, 120_000, 300_000]

/// Send the account's keys over Olm to `device`, which must be bound to the
/// identity key the user compared (the send checks its v3 bundle is vouched
/// by it). False when it cannot be reached yet.
async function sendSecretsTo(userId: string, device: CrossSigningListedDevice): Promise<boolean> {
  const secrets = await loadSecret(secretsKey(userId))
  if (!secrets) return false
  const checkpoint = await currentCheckpoint(userId)
  // The device list as this device verified it, naming the receiver: the
  // receiver adopts the keys only once its own verified list is that recent.
  const entry = (await query(userId, [userId], true)).get(userId)!
  const list = await verifiedDeviceList(userId, userId, entry)
  if (list.status !== 'absent' && (list.status !== 'current' || !list.list.devices.some(current => sameEntry(current, device)))) return false
  return sendToOwnDeviceV3({ id: userId }, device.device_id, device.identity_key, CROSS_SIGNING_SECRETS_KIND, {
    secrets,
    manifest_version: checkpoint?.version ?? 0,
    manifest_hash: checkpoint?.hash ?? null,
    device_list: list.status === 'current' ? { version: list.list.version, hash: list.hash } : null,
    // Still restored from a backup: the new device must not count this
    // checkpoint as current.
    restored: (await restoredState(userId)) !== null,
  }).catch(() => false)
}

/// Retry sending the keys to a device just approved, until it is reachable
/// (its v3 bundle published and vouched by the compared identity key) or
/// the attempts run out. In memory only: the device asks for them too.
function retrySecretsTo(userId: string, device: CrossSigningListedDevice, attempt = 0): void {
  if (attempt >= SECRETS_RETRY_DELAYS_MS.length) return
  setTimeout(() => {
    void (async () => {
      if (activeUserId !== userId || status.state !== 'ready') return
      const approved = (await approvedOwnDevices(userId, true))
        .find(candidate => candidate.device_id === device.device_id && candidate.identity_key === device.identity_key)
      if (!approved || !(await sendSecretsTo(userId, approved))) retrySecretsTo(userId, device, attempt + 1)
      else emitOwnDeviceApproved(userId, approved)
    })().catch(() => retrySecretsTo(userId, device, attempt + 1))
  }, SECRETS_RETRY_DELAYS_MS[attempt])
}

let secretsRequestTimer: ReturnType<typeof setTimeout> | null = null
let secretsRequestAttempt = 0

/// While this device is approved but has not received the account's keys,
/// ask the approved devices for them, with backoff, until they arrive.
function keepRequestingSecrets(userId: string): void {
  if (secretsRequestTimer) return
  const delay = SECRETS_RETRY_DELAYS_MS[Math.min(secretsRequestAttempt, SECRETS_RETRY_DELAYS_MS.length - 1)]
  secretsRequestTimer = setTimeout(() => {
    secretsRequestTimer = null
    void (async () => {
      if (activeUserId !== userId || status.state !== 'waiting_for_keys') {
        secretsRequestAttempt = 0
        return
      }
      secretsRequestAttempt += 1
      // Keys may be queued already.
      await processToDevice({ id: userId }).catch(() => undefined)
      if (activeUserId !== userId || status.state !== 'waiting_for_keys') {
        secretsRequestAttempt = 0
        return
      }
      for (const device of await approvedOwnDevices(userId, true)) {
        await sendToOwnDeviceV3({ id: userId }, device.device_id, device.identity_key, CROSS_SIGNING_SECRETS_REQUEST_KIND, {})
          .catch(() => false)
      }
    })()
      .catch(() => undefined)
      .finally(() => {
        if (activeUserId === userId && status.state === 'waiting_for_keys') keepRequestingSecrets(userId)
      })
  }, delay)
}

const secretsAnsweredAt = new Map<string, number>()

onToDeviceKind(CROSS_SIGNING_SECRETS_REQUEST_KIND, async (senderUserId, senderDeviceId, _content, senderKey) => {
  const userId = activeUserId
  if (!userId || senderUserId !== userId || senderDeviceId === getStoredDeviceId(userId)) return
  if (status.state !== 'ready') return
  const last = secretsAnsweredAt.get(senderDeviceId)
  if (last !== undefined && Date.now() - last < 20_000) return
  // Only to a device this account's identity approved after a code
  // comparison, whose v3 bundle that device identity vouches for.
  const device = await approvedOwnSender(userId, senderDeviceId, senderKey)
  if (!device) return
  secretsAnsweredAt.set(senderDeviceId, Date.now())
  // Like an approval: the device must not adopt records older than ours.
  if (!(await syncManifest(userId))) {
    secretsAnsweredAt.delete(senderDeviceId)
    return
  }
  await sendSecretsTo(userId, device)
})

/* ───────────────────────── backup and reset ───────────────────────── */

/// What goes into the passphrase backup, when this device holds the
/// account's keys: the keys, and the identity records exactly as the server
/// holds them at the version this device verified (the sealed text itself,
/// with that checkpoint) — read together under the records lock, so the
/// records and their checkpoint cannot come from different versions.
///
/// Null only when the account has no identity at all (nothing to back up):
/// neither the server nor this device knows of one. Throws when it has one
/// this device cannot export (not approved, keys not received, records not
/// synced) or the server withholds it from a device that knows it exists:
/// a backup without it would replace a good one.
///
/// `master` goes with the upload as its precondition: the server replaces
/// the stored backup only while that is still the account's identity
/// (checked atomically against resets from any device).
export async function exportCrossSigningForBackup(user: Pick<User, 'id'>): Promise<{ data: string; master: string } | null> {
  if (activeUserId !== user.id || status.state === 'unavailable') await ensureCrossSigning(user)
  const entry = (await query(user.id, [user.id], true)).get(user.id)!
  const plan = backupExportPlan({
    serverHasKeys: Boolean(entry.keys),
    anchored: Boolean(await kvGet<string>(anchorKey(user.id))),
    holdsSecrets: Boolean(await loadSecret(secretsKey(user.id))),
  })
  if (plan === 'nothing') return null
  if (plan === 'withheld') {
    throw new Error('The server did not return your account identity. Check your connection and try again.')
  }
  const secrets = status.state === 'ready' && activeUserId === user.id ? await loadSecret(secretsKey(user.id)) : null
  if (!secrets) {
    throw new Error('This device does not hold your account identity. Make the backup on a device that does, or approve this one first.')
  }
  // The keys exported must be exactly the identity this device trusts and
  // the one the server returns now: a device still on an identity another
  // device reset (status not refreshed yet) must not back the old one up.
  const core = await loadE2eeCore()
  const identityCurrent = async (keys: CrossSigningPublic | null): Promise<boolean> => {
    let localMaster: string | null = null
    let secretsMatchServer = false
    try {
      localMaster = (JSON.parse(core.xsignPublic(user.id, secrets)) as CrossSigningPublic).master_key
      secretsMatchServer = keys !== null && core.xsignSecretsMatch(secrets, JSON.stringify(keys))
    } catch {
      return false
    }
    return exportIdentityVerdict({
      localMaster,
      anchor: (await kvGet<string>(anchorKey(user.id))) ?? null,
      serverMaster: keys?.master_key ?? null,
      secretsMatchServer,
    }) === 'ok'
  }
  const identityChanged = 'Your account identity does not match the one on this device. Reload the page and try again.'
  if (!(await withLock(() => identityCurrent(entry.keys)))) throw new Error(identityChanged)
  // A backup must not carry records this device does not know to be current.
  invalidateIdentityRecords()
  const snapshot = await withManifestLock(async () => {
    if (!(await doSyncManifest(user.id).catch(() => false))) return null
    const checkpoint = await currentCheckpoint(user.id)
    if (!checkpoint) return { checkpoint: null, sealed: null }
    const sealed = await kvGet<string>(manifestSealedKey(user.id))
    if (typeof sealed !== 'string' || (await sealedHash(sealed)) !== checkpoint.hash) return null
    return { checkpoint, sealed }
  })
  if (!snapshot) {
    throw new Error('Your identity records could not be synced. Check your connection and try again.')
  }
  // Nothing changed while the records synced (a reset or approval here or
  // in another tab): same keys stored, same anchor, same server identity.
  const after = (await query(user.id, [user.id], true)).get(user.id)!
  if ((await loadSecret(secretsKey(user.id))) !== secrets || !(await withLock(() => identityCurrent(after.keys)))) {
    throw new Error(identityChanged)
  }
  // The device list as this device verified it, whole: a device restored
  // from this backup checks the list from there, so the server cannot show
  // it a version from before a removal made before the backup.
  const list = await verifiedDeviceList(user.id, user.id, after)
  if (list.status !== 'current' && list.status !== 'absent') {
    throw new Error('Your device list could not be verified. Check your connection and try again.')
  }
  const data = JSON.stringify({
    v: 3,
    secrets,
    sealed: snapshot.sealed,
    manifest_version: snapshot.checkpoint?.version ?? 0,
    manifest_hash: snapshot.checkpoint?.hash ?? null,
    device_list: list.status === 'current' ? { list: list.list, hash: list.hash } : null,
  })
  return { data, master: after.keys!.master_key }
}

/// A backup's identity part, checked by [checkCrossSigningBackup] and
/// restored as is by [restoreCrossSigningFromBackup] (one validated result:
/// nothing is fetched again between the check and the restore).
export interface CheckedBackup {
  readonly userId: string
  readonly secrets: string
  /// Derived from the backup's own private keys, never taken from the server.
  readonly keys: CrossSigningPublic
  readonly records: { sealed: string; checkpoint: Checkpoint; manifest: Manifest } | null
  /// The device list checkpoint the backup carries, verified under the
  /// backup's own keys (null in backups made before it was included).
  readonly deviceList: DeviceListCheckpoint | null
}

/// Read and check a stored backup without changing anything. 'mismatch':
/// its identity is not the one this device already trusts, or not the one
/// the server presents (reset since) — see [backupIdentityVerdict].
/// 'damaged': unreadable, or records that are not exactly the sealed text
/// of their checkpoint (hash and version).
export async function checkCrossSigningBackup(user: Pick<User, 'id'>, stored: string): Promise<CheckedBackup | 'mismatch' | 'damaged'> {
  const core = await loadE2eeCore()
  let secrets = stored
  let pending: { sealed: string; checkpoint: Checkpoint } | null = null
  type StoredBackup = {
    v?: number
    secrets?: unknown
    sealed?: unknown
    manifest_version?: unknown
    manifest_hash?: unknown
    device_list?: unknown
  }
  const parsed = ((): StoredBackup | null => {
    try {
      const value = JSON.parse(stored) as unknown
      return value && typeof value === 'object' ? (value as StoredBackup) : null
    } catch {
      return null // An older backup: the keys alone.
    }
  })()
  // Wrapped backups carry `secrets`; an older backup is the keys' own JSON.
  if (parsed && 'secrets' in parsed) {
    if (typeof parsed.secrets !== 'string') return 'damaged'
    secrets = parsed.secrets
    if (parsed.v === 3 && parsed.sealed !== null && parsed.sealed !== undefined) {
      const checkpoint = { version: parsed.manifest_version, hash: parsed.manifest_hash }
      if (typeof parsed.sealed !== 'string' || !validCheckpoint(checkpoint)) return 'damaged'
      pending = { sealed: parsed.sealed, checkpoint }
    }
    // v2 (never released): its records were re-sealed, so they cannot be
    // tied to a checkpoint; only the keys are used.
  }
  let keys: CrossSigningPublic
  try {
    keys = JSON.parse(core.xsignPublic(user.id, secrets)) as CrossSigningPublic
  } catch {
    return 'damaged'
  }
  const anchor = (await kvGet<string>(anchorKey(user.id))) ?? null
  // Compared with this device's own anchor first: no server answer can
  // change the outcome when it already trusts a different identity.
  if (backupIdentityVerdict({ backupMaster: keys.master_key, anchor, serverMaster: null, secretsMatchServer: true }) === 'mismatch') {
    return 'mismatch'
  }
  const entry = (await query(user.id, [user.id], true)).get(user.id)!
  let secretsMatchServer = false
  try {
    secretsMatchServer = entry.keys ? core.xsignSecretsMatch(secrets, JSON.stringify(entry.keys)) : true
  } catch {
    secretsMatchServer = false
  }
  const verdict = backupIdentityVerdict({
    backupMaster: keys.master_key,
    anchor,
    serverMaster: entry.keys?.master_key ?? null,
    secretsMatchServer,
  })
  if (verdict === 'mismatch') return 'mismatch'
  // The device list checkpoint: a list of this identity, signed under the
  // backup's keys, with the hash it was stored with.
  let deviceList: DeviceListCheckpoint | null = null
  const storedList = parsed && 'secrets' in parsed ? parsed.device_list : undefined
  if (storedList !== undefined && storedList !== null) {
    const candidate = storedList as { list?: CrossSigningDeviceList; hash?: unknown }
    if (!candidate.list || !validHash(candidate.hash)) return 'damaged'
    let own: DeviceChainCheck
    try {
      own = checkDeviceChain(core, keys, candidate.list, candidate.list, [])
    } catch {
      return 'damaged'
    }
    if (own.status !== 'current' || own.hash !== candidate.hash) return 'damaged'
    deviceList = { list: own.list, hash: own.hash }
  }
  if (!pending) return { userId: user.id, secrets, keys, records: null, deviceList }
  try {
    const manifest = JSON.parse(core.manifestOpenCheckpoint(
      secrets,
      user.id,
      pending.sealed,
      JSON.stringify(pending.checkpoint),
    )) as Manifest
    return { userId: user.id, secrets, keys, records: { ...pending, manifest }, deviceList }
  } catch {
    return 'damaged'
  }
}

/// Restore the account's keys (and identity records) from a backup checked
/// by [checkCrossSigningBackup]. `mismatch`: this device trusts a different
/// identity (checked again here, locally, under the lock every anchor
/// change takes: an anchor is never overwritten by another one); nothing
/// is changed. Run it before importing the backup's other keys, and call
/// [ensureCrossSigning] once they are in. A restored device has nobody to
/// tell it which records are current (the server could serve the backup's
/// own, with a verification removed since): until an established device
/// vouches for a checkpoint at least as recent as the backup's, no
/// backed-up decision counts and none is trusted on first sight.
export async function restoreCrossSigningFromBackup(user: Pick<User, 'id'>, checked: CheckedBackup): Promise<'restored' | 'mismatch'> {
  if (checked.userId !== user.id) throw new Error('This backup belongs to another account.')
  const core = await loadE2eeCore()
  const { secrets, keys } = checked
  const records = checked.records
  const backupManifest = records?.manifest ?? null
  const applied = await applyBackupIdentity({
    backupMaster: keys.master_key,
    withLock,
    readAnchor: async () => (await kvGet<string>(anchorKey(user.id))) ?? null,
    write: async setAnchor => {
      await storeSecret(secretsKey(user.id), secrets)
      if (setAnchor) await kvSet(anchorKey(user.id), keys.master_key)
    },
  })
  if (applied === 'mismatch') return 'mismatch'
  // The device list: checked from the backup's checkpoint onward (or, when
  // this device already holds a later one, required to pass through it).
  // Until another device of the account confirms the list, or approves this
  // one, it stays in quarantine: the server could still show a version from
  // before a removal made after the backup.
  await kvSet(listQuarantineKey(user.id), true)
  if (checked.deviceList) {
    const slot = checkpointKey(user.id, user.id, keys.master_key)
    const backupList = checked.deviceList
    const adopted = await withTrustCommitLock(async () => {
      if (((await kvGet<DeviceListCheckpoint>(slot)) ?? null) !== null) return false
      await kvSet(slot, backupList)
      return true
    })
    if (!adopted) {
      await requireOwnListPoint(user.id, keys.master_key, { version: backupList.list.version, hash: backupList.hash })
    }
  }
  bumpTrustGeneration()
  invalidateCrossSigning([user.id])
  await withManifestLock(async () => {
    let floor = (await kvGet<number>(manifestFloorKey(user.id))) ?? 0
    const verified = await currentCheckpoint(user.id)
    if (records && backupManifest && records.checkpoint.version > (verified?.version ?? 0)
      && (await rememberHead(user.id, records.checkpoint.version, records.checkpoint.hash))) {
      // The backup's records and checkpoint: the chain is verified onward
      // from it. (When this device already verified a later point, the
      // backup adds nothing and its records are not merged.)
      const local = await loadManifest(user.id)
      const merged = JSON.parse(core.manifestMerge(JSON.stringify(local), JSON.stringify(backupManifest))) as Manifest
      await kvSet(manifestKey(user.id), merged)
      await kvSet(manifestVerifiedKey(user.id), records.checkpoint)
      await kvSet(manifestSealedKey(user.id), records.sealed)
      floor = Math.max(floor, records.checkpoint.version)
    }
    await kvSet(manifestFloorKey(user.id), floor)
    const restored: RestoredState = { at: Date.now(), floor, local: {} }
    await kvSet(restoredKey(user.id), restored)
    await kvDelete(peerCheckpointKey(user.id))
  })
  invalidateIdentityRecords()
  emitAllContacts()
  return 'restored'
}

/// Replace the account's identity (every device lost, or a suspected
/// compromise). Contacts see it as changed and have to verify again.
export async function resetCrossSigning(
  user: Pick<User, 'id'>,
  auth: { current_password?: string; totp_code?: string },
): Promise<CrossSigningStatus> {
  const local = await localDevice(user.id)
  if (!local) throw new Error('This device is not registered for encryption yet.')
  const core = await loadE2eeCore()
  const generated = JSON.parse(core.xsignGenerate(user.id)) as { secrets: string; public: CrossSigningPublic }
  await withLock(async () => {
    await publishKeys(user.id, local, generated.secrets, auth)
    await storeSecret(secretsKey(user.id), generated.secrets)
    await kvSet(anchorKey(user.id), generated.public.master_key)
    await kvDelete(pendingKey(user.id))
  })
  // The server dropped the manifest sealed with the old keys: re-seal this
  // device's records under the new ones.
  await kvSet(manifestFloorKey(user.id), 0)
  await kvSet(manifestDirtyKey(user.id), true)
  // A new identity starts a new history (and clears a detected fork).
  await kvDelete(manifestHeadsKey(user.id))
  await kvDelete(manifestVerifiedKey(user.id))
  await kvDelete(manifestSealedKey(user.id))
  await kvDelete(manifestForkKey(user.id))
  await kvDelete(manifestStaleKey(user.id))
  await kvDelete(peerCheckpointKey(user.id))
  // A new identity, made here: nothing of the old list to confirm.
  await kvDelete(listQuarantineKey(user.id))
  gossip.reset()
  invalidateIdentityRecords()
  invalidateCrossSigning()
  emitAllContacts()
  return ensureCrossSigning(user)
}

/* ───────────────────────── contacts ───────────────────────── */

function evaluate(core: Awaited<ReturnType<typeof loadE2eeCore>>, input: {
  viewer_user_id: string
  viewer_anchor: string | null | undefined
  viewer_keys: CrossSigningPublic | null
  target_user_id: string
  target_keys: CrossSigningPublic | null
  devices: CrossSigningListedDevice[]
  viewer_signature: CrossSigningUserEntry['signature']
}): TrustReport {
  return JSON.parse(core.xsignEvaluate(JSON.stringify({ ...input, viewer_anchor: input.viewer_anchor ?? null }))) as TrustReport
}

interface Evaluation {
  report: TrustReport
  entry: CrossSigningUserEntry
  anchor: string | null
  /// False when the user's device list cannot be trusted (stale, invalid,
  /// or missing after one was seen): nothing about them is decided then.
  listOk: boolean
}

/* ───────────────────────── device lists ───────────────────────── */

// The newest version of each user's device list this device verified, kept
// whole (with its hash), per (viewer, user, master key): later versions are
// checked from it (synvora-e2ee `check_device_chain`), so a fork or a
// rollback is noticed. Never moved back.
const checkpointKey = (viewerId: string, userId: string, master: string) =>
  `xsign-device-list-checkpoint:${viewerId}:${userId}:${master}`

interface DeviceListCheckpoint { list: CrossSigningDeviceList; hash: string }

type DeviceChainCheck =
  | { status: 'current'; list: CrossSigningDeviceList; hash: string }
  | { status: 'absent' | 'fork' | 'stale' | 'invalid' }

/// Bound on the versions fetched for one device list check (the server
/// pages by count and size; the client follows the pages to the head).
const MAX_DEVICE_LIST_FETCH = 20_000
/// Times a check is redone when another tab moved the checkpoint meanwhile.
const DEVICE_LIST_CHECK_ATTEMPTS = 3

type E2eeCore = Awaited<ReturnType<typeof loadE2eeCore>>

const checkDeviceChain = (
  core: E2eeCore,
  keys: CrossSigningPublic,
  checkpoint: CrossSigningDeviceList | null,
  head: CrossSigningDeviceList | null,
  chain: CrossSigningDeviceList[],
) => JSON.parse(core.xsignCheckDeviceChain(JSON.stringify({ keys, checkpoint, head, chain }))) as DeviceChainCheck

/// `head` checked from `checkpoint`, fetching the versions in between page
/// by page: each page is verified from the last one (so a history of any
/// length is checked within bounded memory), and the last page against the
/// served head.
async function checkFromCheckpoint(
  core: E2eeCore,
  userId: string,
  keys: CrossSigningPublic,
  checkpoint: CrossSigningDeviceList | null,
  head: CrossSigningDeviceList | null,
): Promise<DeviceChainCheck> {
  if (!head || (checkpoint && head.version <= checkpoint.version)) {
    return checkDeviceChain(core, keys, checkpoint, head, [])
  }
  let base = checkpoint
  let fetched = 0
  for (;;) {
    const after = base?.version ?? 0
    const page = (await crossSigningApi.deviceListChain(userId, after)).lists
      .filter(list => list.version > after && list.version <= head.version)
    const last = page[page.length - 1]
    if (!last || last.version === head.version) {
      // The whole rest of the history (or the server has no more of it).
      return checkDeviceChain(core, keys, base, head, page)
    }
    // Pages are bounded in count and in bytes: keep going until the head.
    fetched += page.length
    if (fetched >= MAX_DEVICE_LIST_FETCH) return { status: 'invalid' }
    const step = checkDeviceChain(core, keys, base, last, page)
    if (step.status !== 'current') return step
    base = step.list
  }
}

/// The user's device list as this device can trust it: the served head
/// verified from the checkpoint (fetching the versions in between), and the
/// checkpoint moved forward. Anything else is reported, never trusted.
///
/// The result always holds against the checkpoint stored when it is
/// returned: the check runs outside the trust commit lock (it fetches), and
/// is redone when, inside it, the checkpoint is no longer the one it started
/// from (another tab moved it).
async function verifiedDeviceList(
  viewerId: string,
  userId: string,
  entry: CrossSigningUserEntry,
): Promise<DeviceChainCheck> {
  const keys = entry.keys
  if (!keys) return { status: 'absent' }
  const core = await loadE2eeCore()
  const slot = checkpointKey(viewerId, userId, keys.master_key)
  const head = entry.device_list ?? null
  let checkpoint = (await kvGet<DeviceListCheckpoint>(slot)) ?? null
  for (let attempt = 0; attempt < DEVICE_LIST_CHECK_ATTEMPTS; attempt += 1) {
    const check = await checkFromCheckpoint(core, userId, keys, checkpoint?.list ?? null, head)
    const outcome = await withTrustCommitLock(async () => {
      const stored = (await kvGet<DeviceListCheckpoint>(slot)) ?? null
      if ((stored?.hash ?? null) !== (checkpoint?.hash ?? null)) return { retry: stored }
      // Forward only.
      if (check.status === 'current' && check.hash !== stored?.hash
        && (!stored || stored.list.version < check.list.version)) {
        await kvSet(slot, { list: check.list, hash: check.hash } satisfies DeviceListCheckpoint)
        bumpTrustGeneration()
      }
      return null
    })
    if (!outcome) {
      return viewerId === userId && check.status === 'current' ? enforceRequiredPoints(core, viewerId, keys, check) : check
    }
    checkpoint = outcome.retry
  }
  return { status: 'invalid' }
}

/* Own device list: points it must pass through, and quarantine. */

/// A version of the account's device list, by its hash.
type ListPoint = { version: number; hash: string }

/// Versions of this account's device list that another of its devices
/// (authenticated over Olm, current in the list) or the passphrase backup
/// vouched for: the verified history must pass through each — a higher
/// version alone proves nothing, it may be another branch (one a removed
/// device forked before its removal). Checked, and forgotten once proven.
const requiredPointsKey = (viewerId: string, master: string) => `xsign-device-list-required:${viewerId}:${master}`
const MAX_REQUIRED_POINTS = 32

/// Set when this device restored the account keys from a backup: until this
/// device is approved by a code comparison with one named device of the
/// account (which covers the device list as both see it), the list is not
/// trusted — a server could show it a version from before a device was
/// removed after the backup was made, and that device could vouch for it.
const listQuarantineKey = (viewerId: string) => `xsign-device-list-quarantine:${viewerId}`

async function requireOwnListPoint(viewerId: string, master: string, point: ListPoint): Promise<void> {
  await withTrustCommitLock(async () => {
    const slot = requiredPointsKey(viewerId, master)
    const points = (await kvGet<ListPoint[]>(slot)) ?? []
    if (points.some(known => known.version === point.version && known.hash === point.hash)) return
    // Keep the newest ones (a flood of points cannot grow storage).
    const next = [...points, point].sort((a, b) => b.version - a.version).slice(0, MAX_REQUIRED_POINTS)
    await kvSet(slot, next)
    bumpTrustGeneration()
  })
}

/// `check` (the verified head of this account's own list), unless it does
/// not pass through a required point: `stale` when the point is newer than
/// what the server shows, `fork` when the history does not contain it.
async function enforceRequiredPoints(
  core: E2eeCore,
  viewerId: string,
  keys: CrossSigningPublic,
  check: Extract<DeviceChainCheck, { status: 'current' }>,
): Promise<DeviceChainCheck> {
  const slot = requiredPointsKey(viewerId, keys.master_key)
  const points = (await kvGet<ListPoint[]>(slot)) ?? []
  if (points.length === 0) return check
  const head = check.list
  for (const point of points) {
    if (point.version > head.version) return { status: 'stale' }
    if (point.version === head.version) {
      if (point.hash !== check.hash) return { status: 'fork' }
      continue
    }
    // An older point: that version must be the one this history holds.
    const at = (await crossSigningApi.deviceListChain(viewerId, point.version - 1)).lists
      .find(list => list.version === point.version)
    if (!at) return { status: 'invalid' }
    const own = checkDeviceChain(core, keys, at, at, [])
    if (own.status !== 'current' || own.hash !== point.hash) return { status: 'fork' }
    const onward = await checkFromCheckpoint(core, viewerId, keys, at, head)
    if (onward.status !== 'current' || onward.hash !== check.hash) return { status: 'fork' }
  }
  // All proven: they lie on the history the checkpoint now holds (which
  // only moves forward from here).
  await withTrustCommitLock(async () => {
    const now = (await kvGet<ListPoint[]>(slot)) ?? []
    const rest = now.filter(point => !points.some(done => done.version === point.version && done.hash === point.hash))
    if (rest.length > 0) await kvSet(slot, rest)
    else await kvDelete(slot)
  })
  return check
}

/// This account's own device list version, as this device verified it.
async function ownListPoint(viewerId: string): Promise<ListPoint | null> {
  const entry = (await query(viewerId, [viewerId], false)).get(viewerId)!
  if (!entry.keys) return null
  const check = await verifiedDeviceList(viewerId, viewerId, entry)
  return check.status === 'current' ? { version: check.list.version, hash: check.hash } : null
}

/// Another device of the account (authenticated, current in the list)
/// vouched for `point`: this device's list must pass through it. (It never
/// ends a restored device's quarantine: that device's authority comes from
/// the list in question.)
async function confirmOwnListPoint(viewerId: string, point: ListPoint | null): Promise<void> {
  if (!point) return
  const entry = (await query(viewerId, [viewerId], true)).get(viewerId)!
  if (!entry.keys) return
  await requireOwnListPoint(viewerId, entry.keys.master_key, point)
  await verifiedDeviceList(viewerId, viewerId, entry)
  invalidateCrossSigning([viewerId])
}

/// Whether this device restored the account keys from a backup and has not
/// been approved by a code comparison since (it then shows its approval
/// code like a new device).
export async function ownDeviceListQuarantined(user: Pick<User, 'id'>): Promise<boolean> {
  return listQuarantined(user.id)
}

async function listQuarantined(viewerId: string): Promise<boolean> {
  return (await kvGet<boolean>(listQuarantineKey(viewerId))) === true
}

async function endListQuarantine(viewerId: string): Promise<void> {
  if (!(await listQuarantined(viewerId))) return
  await kvDelete(listQuarantineKey(viewerId))
  bumpTrustGeneration()
  invalidateCrossSigning([viewerId])
}

const sameEntry = (a: { device_id: string; identity_key: string }, b: { device_id: string; identity_key: string }) =>
  a.device_id === b.device_id && a.identity_key === b.identity_key

/// The devices of `entry` its device list states as current, and whether
/// the list could be trusted. A signed device the newest verified version
/// does not name (with that exact key) is left out: neither sent keys nor
/// accepted as a sender.
async function applyDeviceList(
  viewerId: string,
  userId: string,
  entry: CrossSigningUserEntry,
): Promise<{ devices: CrossSigningListedDevice[]; listOk: boolean }> {
  if (!entry.keys) return { devices: entry.devices, listOk: true }
  // Restored from a backup and not approved yet: this account's own list
  // decides nothing (no device it names is sent to or heard). Only a code
  // comparison with one named device ends it — never a device whose
  // authority comes from this very list.
  if (viewerId === userId && (await listQuarantined(viewerId))) {
    return { devices: [], listOk: false }
  }
  const check = await verifiedDeviceList(viewerId, userId, entry)
  if (check.status === 'current') {
    return {
      devices: entry.devices.filter(device => check.list.devices.some(current => sameEntry(current, device))),
      listOk: true,
    }
  }
  // No list: an account whose apps do not publish one yet, accepted only
  // while such apps are admitted and none was ever seen for this identity.
  if (check.status === 'absent' && level1PeersAdmitted()) {
    return { devices: entry.devices, listOk: true }
  }
  return { devices: [], listOk: false }
}

/// Publish the next version of the account's device list, written and
/// signed by this device (which must be current in the verified list, or be
/// starting it): `add` approved devices, `remove` revoked ones (ids). The
/// account keys add their signature. A conflict (another device published
/// first) is left to the next run.
async function publishDeviceList(
  userId: string,
  local: LocalDevice,
  keys: CrossSigningPublic,
  secrets: string,
  parent: CrossSigningDeviceList | null,
  change: { add: CrossSigningDeviceListEntry[]; remove: string[] },
  signer: { identityKey: string; sign: (text: string) => Promise<string> } = local,
): Promise<boolean> {
  const core = await loadE2eeCore()
  const author = { device_id: local.deviceId, identity_key: signer.identityKey }
  const body = JSON.parse(core.xsignNextDeviceList(JSON.stringify({ keys, parent, author, ...change }))) as unknown
  if (!body) return false
  const input = core.xsignDeviceListInput(JSON.stringify({ keys, body }))
  const authorSignature = await signer.sign(input)
  const list = JSON.parse(core.xsignSignDeviceList(userId, secrets, JSON.stringify({ body, author_signature: authorSignature }))) as CrossSigningDeviceList
  try {
    await crossSigningApi.putDeviceList(list)
  } catch (error) {
    if (error instanceof ApiError && error.status === 409) return false
    throw error
  }
  invalidateCrossSigning([userId])
  return true
}

/// Keep the account's device list current, from a device holding its keys:
/// start it (with the devices its identity signed) when there is none, and
/// revoke the devices the server no longer lists. Devices are added only by
/// an explicit approval (`approveOwnDevice`), never from what the server
/// lists: a device holding the account keys can sign any device, so a
/// signature alone does not make one current.
async function keepDeviceListCurrent(
  userId: string,
  local: LocalDevice,
  keys: CrossSigningPublic,
  entry: CrossSigningUserEntry,
  secrets: string,
): Promise<void> {
  const check = await verifiedDeviceList(userId, userId, entry)
  if (check.status === 'absent') {
    const core = await loadE2eeCore()
    const report = evaluate(core, {
      viewer_user_id: userId,
      viewer_anchor: keys.master_key,
      viewer_keys: keys,
      target_user_id: userId,
      target_keys: keys,
      devices: entry.devices,
      viewer_signature: null,
    })
    const signed = entry.devices
      .filter(device => report.devices.some(row => row.device_id === device.device_id && row.cross_signed))
      .map(device => ({ device_id: device.device_id, identity_key: device.identity_key }))
    if (!signed.some(device => device.device_id === local.deviceId && device.identity_key === local.identityKey)) return
    await publishDeviceList(userId, local, keys, secrets, null, { add: signed, remove: [] })
    return
  }
  if (check.status !== 'current') return
  const own = { device_id: local.deviceId, identity_key: local.identityKey }
  if (!check.list.devices.some(device => sameEntry(device, own))) return
  const listedIds = new Set(entry.devices.map(device => device.device_id))
  const remove = check.list.devices.filter(device => !listedIds.has(device.device_id)).map(device => device.device_id)
  if (remove.length === 0) return
  await publishDeviceList(userId, local, keys, secrets, check.list, { add: [], remove })
}

/// The account's verified device list, for this device's own decisions
/// (approvals); null when there is none to trust.
async function ownDeviceList(userId: string): Promise<CrossSigningDeviceList | null> {
  const entry = (await query(userId, [userId], true)).get(userId)!
  const check = await verifiedDeviceList(userId, userId, entry)
  return check.status === 'current' ? check.list : null
}

/// This device's own key is changing (`newIdentityKey`): while it still
/// holds the old one (`old`), write the list version that replaces it,
/// signed with the old key — afterwards nothing current in the list could
/// vouch for the new one. Best effort: false when this device cannot write
/// the list (not holding the account keys, or not current in it).
export async function replaceOwnDeviceKey(
  user: Pick<User, 'id'>,
  old: { publicKeyBase64: string; privateKey: CryptoKey },
  newIdentityKey: string,
): Promise<boolean> {
  const local = await localDevice(user.id)
  const secrets = await loadSecret(secretsKey(user.id))
  const entry = (await query(user.id, [user.id], true)).get(user.id)!
  if (!local || !secrets || !entry.keys) return false
  const parent = await ownDeviceList(user.id)
  if (!parent || !parent.devices.some(device => sameEntry(device, { device_id: local.deviceId, identity_key: old.publicKeyBase64 }))) {
    return false
  }
  return publishDeviceList(user.id, local, entry.keys, secrets, parent, {
    add: [{ device_id: local.deviceId, identity_key: newIdentityKey }],
    remove: [],
  }, {
    identityKey: old.publicKeyBase64,
    sign: async text => toBase64(await crypto.subtle.sign('Ed25519', old.privateKey, new TextEncoder().encode(text))),
  })
}

async function evaluateUser(viewerId: string, targetId: string, force = false): Promise<Evaluation> {
  const entries = await query(viewerId, [viewerId, targetId], force)
  const self = entries.get(viewerId)!
  const entry = entries.get(targetId)!
  const anchor = (await kvGet<string>(anchorKey(viewerId))) ?? null
  const core = await loadE2eeCore()
  const { devices, listOk } = await applyDeviceList(viewerId, targetId, entry)
  const report = evaluate(core, {
    viewer_user_id: viewerId,
    viewer_anchor: anchor,
    viewer_keys: self.keys,
    target_user_id: targetId,
    target_keys: entry.keys,
    devices,
    viewer_signature: entry.signature,
  })
  return { report, entry, anchor, listOk }
}

/* ───────────────────────── identity records ───────────────────────── */

// Per contact: the master key the user verified, or the one first seen
// (trust on first use), or a removed verification — with when. Kept in a
// manifest shared by the account's approved devices (synvora-e2ee
// `identity_records`): sealed with a key only they hold, versioned so the
// server cannot replay an older one, merged entry by entry. The server
// therefore can neither erase a verification (by withholding signatures)
// nor present a new identity as "first seen" to a newly approved device.

type RecordState = 'removed' | 'seen' | 'verified'
interface IdentityRecord { master: string; state: RecordState; rev?: number; at: number }
interface Manifest { v: number; user_id: string; version: number; parent?: string | null; entries: Record<string, IdentityRecord> }

const manifestKey = (viewerId: string) => `xsign-manifest:${viewerId}`
const manifestFloorKey = (viewerId: string) => `xsign-manifest-floor:${viewerId}`
const manifestDirtyKey = (viewerId: string) => `xsign-manifest-dirty:${viewerId}`
/// Set after a restore from backup (when, and the backup's version): until
/// another approved device vouches for a version at least that recent, the
/// restored records read as unverified and no first sight is trusted (the
/// server could serve the backup's own records, with a verification
/// removed since).
const restoredKey = (viewerId: string) => `xsign-restored:${viewerId}`

/// `local`: decisions made on this device since the restore, exactly
/// (master key, state, revision per contact) — trusted only while the
/// current record is still that decision. Clocks are never compared.
interface RestoredState { at: number; floor: number; local?: Record<string, DecisionPrint> }

function restoredPrints(restored: RestoredState): Record<string, DecisionPrint> {
  // An earlier layout kept a list of contact ids: it proves nothing.
  return restored.local && !Array.isArray(restored.local) ? restored.local : {}
}

async function restoredState(viewerId: string): Promise<RestoredState | null> {
  const value = await kvGet<RestoredState | number | boolean>(restoredKey(viewerId))
  if (value === null || value === undefined || value === false) return null
  if (typeof value === 'object') return value
  const floor = (await kvGet<number>(manifestFloorKey(viewerId))) ?? 0
  return { at: 0, floor, local: {} }
}

/// A decision made on this restored device, and kept after the merge,
/// counts while it stays the current record. Caller holds the records lock.
async function noteRestoredDecision(viewerId: string, userId: string, print: DecisionPrint): Promise<void> {
  const restored = await restoredState(viewerId)
  if (!restored) return
  await kvSet(restoredKey(viewerId), { ...restored, local: { ...restoredPrints(restored), [userId]: print } })
}

/// The last manifest version this device verified (through the chain, or
/// its own upload), with the hash of its sealed text: where the next chain
/// check starts, and the checkpoint it tells its other devices.
const manifestVerifiedKey = (viewerId: string) => `xsign-manifest-verified:${viewerId}`
/// The sealed text of that version, exactly as the server holds it (what a
/// backup carries).
const manifestSealedKey = (viewerId: string) => `xsign-manifest-sealed:${viewerId}`
/// Every manifest version this device knows of (verified, or vouched for by
/// another approved device), with the SHA-256 of its sealed text. Two
/// different texts under one version mean the server showed devices
/// different histories (a fork).
const manifestHeadsKey = (viewerId: string) => `xsign-manifest-heads:${viewerId}`
/// Set once a fork was seen: every contact stays restricted until the
/// identity is reset.
const manifestForkKey = (viewerId: string) => `xsign-manifest-fork:${viewerId}`
/// The most recent checkpoint another approved device vouched for (and this
/// device could hold against its history).
const peerCheckpointKey = (viewerId: string) => `xsign-manifest-peer:${viewerId}`
/// Set when the server no longer keeps the link from this device's last
/// verified version: contacts stay restricted until the user realigns.
const manifestStaleKey = (viewerId: string) => `xsign-manifest-stale:${viewerId}`
const MAX_HEADS = 1024

function validVersion(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
}

function validHash(value: unknown): value is string {
  return typeof value === 'string' && /^[0-9a-f]{64}$/.test(value)
}

function validCheckpoint(value: unknown): value is Checkpoint {
  const candidate = value as Checkpoint | null
  return Boolean(candidate) && validVersion(candidate!.version) && candidate!.version > 0 && validHash(candidate!.hash)
}

async function sealedHash(sealed: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(sealed))
  return Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0')).join('')
}

async function loadHeads(viewerId: string): Promise<Record<string, string>> {
  return (await kvGet<Record<string, string>>(manifestHeadsKey(viewerId))) ?? {}
}

/// Remember `hash` as the content of `version`. False (and the account is
/// marked forked) when another content was already known for it.
async function rememberHead(viewerId: string, version: number, hash: string): Promise<boolean> {
  const heads = await loadHeads(viewerId)
  const known = heads[String(version)]
  if (known === hash) return true
  if (known) {
    await markForked(viewerId)
    return false
  }
  heads[String(version)] = hash
  const versions = Object.keys(heads).map(Number).sort((a, b) => b - a)
  for (const old of versions.slice(MAX_HEADS)) delete heads[String(old)]
  await kvSet(manifestHeadsKey(viewerId), heads)
  return true
}

async function markForked(viewerId: string): Promise<void> {
  console.error('Identity records: the server showed this account two different histories')
  await kvSet(manifestForkKey(viewerId), true)
  invalidateIdentityRecords()
  notifyIdentityChange()
}

/// Whether the server was caught showing this account's devices different
/// identity records. Contacts stay restricted until the identity is reset.
export async function identityRecordsForked(viewerId: string): Promise<boolean> {
  return (await kvGet<boolean>(manifestForkKey(viewerId))) ?? false
}

/// Whether this device was offline so long that the server no longer keeps
/// the link from its records: contacts stay restricted until the user
/// realigns with another device ([realignIdentityRecords]).
export async function identityRecordsStale(viewerId: string): Promise<boolean> {
  return (await kvGet<boolean>(manifestStaleKey(viewerId))) ?? false
}

/// The user chose to realign this (stale) device with their other devices:
/// it continues from the latest checkpoint an established device vouched
/// for. Decisions known only to this device may be lost, and divergence
/// before that point is not checked — hence an explicit action, never
/// automatic.
export async function realignIdentityRecords(viewerId: string): Promise<void> {
  const target = await withManifestLock(async () => {
    const remote = await crossSigningApi.getManifest()
    const verified = await currentCheckpoint(viewerId)
    const first = await crossSigningApi.getManifestChain(verified?.version ?? 0)
    const storedPeer = await kvGet<Checkpoint>(peerCheckpointKey(viewerId))
    const chosen = realignTarget({
      verified,
      remoteVersion: validVersion(remote.version) ? remote.version : 0,
      oldest: validVersion(first.oldest) ? first.oldest : null,
      peer: validCheckpoint(storedPeer) ? storedPeer : null,
    })
    if (!chosen) return null
    await kvSet(manifestVerifiedKey(viewerId), chosen)
    await kvDelete(manifestSealedKey(viewerId))
    await kvDelete(manifestStaleKey(viewerId))
    return chosen
  })
  if (!target) {
    throw new Error('None of your other devices has reported its records yet. Open Synvora on one of them and try again.')
  }
  invalidateIdentityRecords()
  if (!(await syncManifest(viewerId))) {
    throw new Error('Your identity records could not be synced. Check your connection and try again.')
  }
}

/// The records version this device verified, with its content hash.
async function currentCheckpoint(viewerId: string): Promise<Checkpoint | null> {
  const verified = await kvGet<Checkpoint>(manifestVerifiedKey(viewerId))
  return validCheckpoint(verified) ? verified : null
}

/// A checkpoint another approved device vouched for (or handed over with an
/// approval): never accept an older manifest, nor a history that does not
/// pass through it. One this device cannot compare (older than what it
/// verified, hash forgotten) vouches for nothing.
async function noteCheckpoint(
  viewerId: string,
  checkpoint: { version: number; hash: string | null },
  senderRestored = false,
): Promise<void> {
  // Without a hash a version vouches for nothing: it could only raise the
  // floor past every real version and lock this device out of its records.
  if (!validVersion(checkpoint.version) || checkpoint.version === 0 || !validHash(checkpoint.hash)) return
  const hash = checkpoint.hash
  await withManifestLock(async () => {
    const floor = (await kvGet<number>(manifestFloorKey(viewerId))) ?? 0
    const verified = await currentCheckpoint(viewerId)
    const known = (await loadHeads(viewerId))[String(checkpoint.version)]
    if (!checkpointComparable(checkpoint.version, verified?.version ?? 0, known)) return
    if (!(await rememberHead(viewerId, checkpoint.version, hash))) return
    await kvSet(manifestFloorKey(viewerId), Math.max(floor, checkpoint.version))
    const peer = await kvGet<Checkpoint>(peerCheckpointKey(viewerId))
    const next = vouchedPeer(validCheckpoint(peer) ? peer : null, { version: checkpoint.version, hash: hash }, senderRestored)
    if (next) await kvSet(peerCheckpointKey(viewerId), next)
  })
  invalidateIdentityRecords()
}

/// This account's devices (other than this one) its identity — the one this
/// device anchored — approved, each with a v3 bundle signed by the approved
/// device identity (the bundle Olm authenticates its messages against).
export async function approvedOwnDevices(viewerId: string, force = false): Promise<CrossSigningListedDevice[]> {
  const anchor = await kvGet<string>(anchorKey(viewerId))
  const entry = (await query(viewerId, [viewerId], force)).get(viewerId)
  if (!anchor || !entry?.keys || entry.keys.master_key !== anchor) return []
  const core = await loadE2eeCore()
  const report = evaluate(core, {
    viewer_user_id: viewerId,
    viewer_anchor: anchor,
    viewer_keys: entry.keys,
    target_user_id: viewerId,
    target_keys: entry.keys,
    devices: entry.devices,
    viewer_signature: null,
  })
  const self = getStoredDeviceId(viewerId)
  const signed = new Set(report.devices.filter(device => device.cross_signed).map(device => device.device_id))
  // Current in the verified device list, with that key: a removed device
  // keeps its signature, but is never sent keys nor heard as this account.
  const { devices: current, listOk } = await applyDeviceList(viewerId, viewerId, entry)
  if (!listOk) return []
  const approved: CrossSigningListedDevice[] = []
  for (const device of current) {
    if (device.device_id === self || !signed.has(device.device_id)) continue
    if ((await vouchingIdentityV3(viewerId, device.device_id)) === device.identity_key) approved.push(device)
  }
  return approved
}

/// The approved own device (see `approvedOwnDevices`) that sent a to-device
/// payload Olm authenticated against `senderKey`: its current v3 bundle must
/// be that key, vouched for by the identity key the device list names.
/// Null for anything else, a removed device included.
export async function approvedOwnSender(
  viewerId: string,
  deviceId: string,
  senderKey: string,
): Promise<CrossSigningListedDevice | null> {
  const device = (await approvedOwnDevices(viewerId, true)).find(candidate => candidate.device_id === deviceId)
  if (!device) return null
  const bundle = await currentBundleKeyV3(viewerId, deviceId)
  return bundle?.ed25519 === senderKey && bundle.vouchedBy === device.identity_key ? device : null
}

async function sendCheckpointTo(
  viewerId: string,
  device: CrossSigningListedDevice,
  checkpoint: Checkpoint,
  extra: { reply: boolean; needsAck: boolean; ack?: Checkpoint; restored: boolean },
): Promise<boolean> {
  const list = await ownListPoint(viewerId).catch(() => null)
  return sendToOwnDeviceV3({ id: viewerId }, device.device_id, device.identity_key, IDENTITY_CHECKPOINT_KIND, {
    version: checkpoint.version,
    hash: checkpoint.hash,
    ...(list ? { device_list: list } : {}),
    reply: extra.reply,
    needs_ack: extra.needsAck,
    // Restored from a backup and not yet confirmed: vouches for nothing.
    restored: extra.restored,
    ...(extra.ack ? { ack: extra.ack } : {}),
  }).catch(() => false)
}

const gossip = new CheckpointGossip()
let gossipTimer: ReturnType<typeof setTimeout> | null = null

/// Tell the account's other approved devices which records version this
/// device verified (Olm: the server can neither read nor forge it), until
/// each acknowledges it — retried with backoff, so dropping the first copies
/// does not stop two devices from comparing histories. A restored device
/// asks for their checkpoint in return.
async function broadcastCheckpoint(viewerId: string): Promise<void> {
  const checkpoint = await currentCheckpoint(viewerId)
  if (!checkpoint || activeUserId !== viewerId) return
  gossip.setCheckpoint(checkpointTag(checkpoint))
  const reply = (await restoredState(viewerId)) !== null
  const devices = await approvedOwnDevices(viewerId)
  const ids = devices.map(device => device.device_id)
  for (const id of gossip.due(ids)) {
    gossip.noteSent(id)
    await sendCheckpointTo(viewerId, devices.find(device => device.device_id === id)!, checkpoint, {
      reply,
      needsAck: true,
      restored: reply,
    })
  }
  if (gossipTimer) clearTimeout(gossipTimer)
  gossipTimer = null
  const wait = gossip.nextRetryIn(ids)
  if (wait !== null) {
    gossipTimer = setTimeout(() => {
      gossipTimer = null
      void broadcastCheckpoint(viewerId).catch(() => undefined)
    }, Math.max(wait, 1000))
  }
}

/// Whether the records were synced since the last event that may have
/// changed them (account events, reconnects, checkpoints). Never kept across
/// launches: a device that was offline must not judge contacts with records
/// it no longer knows to be current.
const freshness = new RecordsFreshness()

/// Forget that the records are fresh (another device changed them, or the
/// connection was lost): the next judgement waits for a new sync, and a
/// sync already running cannot count as that one.
export function invalidateIdentityRecords(): void {
  bumpTrustGeneration()
  freshness.invalidate()
}

async function loadManifest(viewerId: string): Promise<Manifest> {
  return (await kvGet<Manifest>(manifestKey(viewerId))) ?? { v: 1, user_id: viewerId, version: 0, parent: null, entries: {} }
}

/// Every read-modify-write of the records runs under one lock (across
/// tabs too), so a change made while a sync is running is never lost.
function withManifestLock<T>(body: () => Promise<T>): Promise<T> {
  if (typeof navigator !== 'undefined' && 'locks' in navigator) {
    return navigator.locks.request('synvora-identity-records', body) as Promise<T>
  }
  const next = manifestQueue.then(body, body)
  manifestQueue = next.catch(() => undefined)
  return next
}
let manifestQueue: Promise<unknown> = Promise.resolve()

/// Record a decision of the user (verified, removed, accepted) and upload
/// it. Throws when it could not be uploaded: it stays on this device and is
/// retried, but the user must know their other devices do not have it yet.
async function recordDecision(viewerId: string, userId: string, master: string, state: RecordState): Promise<void> {
  const outcome = await withManifestLock(async () => {
    // Decide on top of the latest synced record: the decision carries the
    // next revision of this contact's record, whatever the clocks say.
    await doSyncManifest(viewerId).catch(() => false)
    const manifest = await loadManifest(viewerId)
    const written: IdentityRecord = { master, state, rev: nextRecordRev(manifest.entries[userId]), at: Date.now() }
    manifest.entries[userId] = written
    await kvSet(manifestKey(viewerId), manifest)
    await kvSet(manifestDirtyKey(viewerId), true)
    if (!(await doSyncManifest(viewerId).catch(() => false))) return 'not_uploaded'
    if (!decisionKept(written, (await loadManifest(viewerId)).entries[userId])) return 'overridden'
    await noteRestoredDecision(viewerId, userId, { master, state, rev: written.rev ?? 0 })
    return 'kept'
  })
  if (outcome === 'not_uploaded') {
    throw new Error('Saved on this device, but your other devices could not be updated. Try again when online.')
  }
  if (outcome === 'overridden') {
    throw new Error('Another of your devices changed this contact at the same time. Check it and try again.')
  }
}

/// The record for `userId`, creating a first-sight one for `master` when
/// there is none — decided under the lock, against records synced just now,
/// and only once that record is uploaded (so two devices cannot each take a
/// different identity as "first seen"). Null when that cannot be done.
async function recordOrFirstSight(viewerId: string, userId: string, master: string): Promise<IdentityRecord | null> {
  return withManifestLock(async () => {
    if (!(await doSyncManifest(viewerId).catch(() => false))) return null
    const existing = (await loadManifest(viewerId)).entries[userId]
    if (existing) return existing
    if ((await restoredState(viewerId)) !== null) return null
    const manifest = await loadManifest(viewerId)
    const record: IdentityRecord = { master, state: 'seen', rev: nextRecordRev(undefined), at: Date.now() }
    manifest.entries[userId] = record
    await kvSet(manifestKey(viewerId), manifest)
    await kvSet(manifestDirtyKey(viewerId), true)
    if (!(await doSyncManifest(viewerId).catch(() => false))) {
      // Not uploaded: do not rely on it (it is retried with the next sync).
      return null
    }
    const synced = (await loadManifest(viewerId)).entries[userId]
    return synced ?? null
  })
}

let queuedSync: Promise<boolean> | null = null

/// Bring this device's identity records and the account's manifest in
/// step. Resolves true once synced; false when this device cannot (not
/// approved, server unreachable, or a manifest it must refuse).
export function syncManifest(viewerId: string): Promise<boolean> {
  queuedSync ??= withManifestLock(() => {
    queuedSync = null
    return doSyncManifest(viewerId)
  }).catch(error => {
    console.warn('Identity records sync failed', error)
    return false
  })
  return queuedSync
}

/// Verify the chain from the last version this device verified (or, when
/// that is out of reach, from a checkpoint an established device vouched
/// for) to `remote`, a page at a time: at most `MAX_CHAIN_DISTANCE`
/// versions, nothing held beyond the current page. Null on any gap, graft,
/// or a chain the server cannot or will not provide.
async function followChain(
  viewerId: string,
  secrets: string,
  verified: Checkpoint | null,
  remote: { version: number; sealed: string },
): Promise<{ checkpoint: Checkpoint; manifest: Manifest } | null> {
  const core = await loadE2eeCore()
  const first = await crossSigningApi.getManifestChain(verified?.version ?? 0)
  const storedPeer = await kvGet<Checkpoint>(peerCheckpointKey(viewerId))
  const peer = validCheckpoint(storedPeer) ? storedPeer : null
  const plan = planChain({
    verified,
    remoteVersion: remote.version,
    oldest: validVersion(first.oldest) ? first.oldest : null,
    peer,
  })
  if (plan === 'stale') {
    // The link from this device's history is no longer kept: stay
    // restricted until the user explicitly realigns (never silently adopt
    // another device's checkpoint — that could hide a fork).
    if (!(await identityRecordsStale(viewerId))) {
      await kvSet(manifestStaleKey(viewerId), true)
      notifyIdentityChange()
    }
    return null
  }
  if (!plan) return null
  await kvDelete(manifestStaleKey(viewerId))
  let anchor = plan.from === 'verified' ? verified : plan.from === 'peer' ? peer : null
  if (anchor && anchor.version === remote.version) {
    // Re-anchored on a checkpoint at the server's head: same text or a fork.
    if ((await sealedHash(remote.sealed)) !== anchor.hash) {
      await markForked(viewerId)
      return null
    }
    return { checkpoint: anchor, manifest: JSON.parse(core.manifestOpen(secrets, viewerId, remote.sealed)) as Manifest }
  }
  // `first` starts after this device's checkpoint, or at the beginning when
  // it has none (genesis); only a peer's checkpoint needs another page.
  let page = anchor && plan.from === 'peer'
    ? (await crossSigningApi.getManifestChain(anchor.version)).manifests
    : first.manifests
  let manifest: Manifest | null = null
  let lastSealed: string | null = null
  for (;;) {
    const from = anchor?.version ?? 0
    const sealedPage: string[] = []
    for (const item of page) {
      if (item.version > remote.version) break
      if (item.version !== from + sealedPage.length + 1 || typeof item.sealed !== 'string') return null
      sealedPage.push(item.sealed)
    }
    if (sealedPage.length === 0) return null
    let result: { checkpoints: Checkpoint[]; manifest: Manifest }
    try {
      result = JSON.parse(core.manifestVerifyChain(
        secrets,
        viewerId,
        anchor ? JSON.stringify(anchor) : '',
        JSON.stringify(sealedPage),
      )) as { checkpoints: Checkpoint[]; manifest: Manifest }
    } catch (error) {
      console.error('Identity records: the manifest chain does not verify', error)
      return null
    }
    for (const checkpoint of result.checkpoints) {
      if (!(await rememberHead(viewerId, checkpoint.version, checkpoint.hash))) return null
    }
    anchor = result.checkpoints[result.checkpoints.length - 1]
    manifest = result.manifest
    lastSealed = sealedPage[sealedPage.length - 1]
    if (anchor.version >= remote.version) break
    page = (await crossSigningApi.getManifestChain(anchor.version)).manifests
  }
  if (!anchor || !manifest || lastSealed !== remote.sealed) return null
  return { checkpoint: anchor, manifest }
}

/// Whether `remote`, the server's newest manifest, was written by a device
/// current in the account's verified device list (and approved): its upload
/// signature, which the server keeps with it, verified against that
/// device's identity key. The sealing key is shared by all of the account's
/// devices — a removed one too — so it proves nothing about the author.
/// `parent`: the hash the manifest names inside its sealed text.
async function manifestAuthorCurrent(viewerId: string, remote: CrossSigningManifest, parent: string): Promise<boolean> {
  if (typeof remote.device_id !== 'string' || typeof remote.signature !== 'string' || remote.version < 1) return false
  const entry = (await query(viewerId, [viewerId], true)).get(viewerId)!
  if (!entry.keys) return false
  const { devices, listOk } = await applyDeviceList(viewerId, viewerId, entry)
  const author = devices.find(device => device.device_id === remote.device_id)
  if (!listOk || !author) return false
  const core = await loadE2eeCore()
  const report = evaluate(core, {
    viewer_user_id: viewerId,
    viewer_anchor: entry.keys.master_key,
    viewer_keys: entry.keys,
    target_user_id: viewerId,
    target_keys: entry.keys,
    devices: [author],
    viewer_signature: null,
  })
  if (!report.devices[0]?.cross_signed) return false
  return core.manifestUploadValid(
    author.identity_key,
    viewerId,
    author.device_id,
    remote.version,
    remote.version - 1,
    parent,
    remote.sealed,
    remote.signature,
  )
}

/// Caller holds the manifest lock.
async function doSyncManifest(viewerId: string): Promise<boolean> {
  if (status.state !== 'ready' || activeUserId !== viewerId) return false
  if (await identityRecordsForked(viewerId)) return false
  const secrets = await loadSecret(secretsKey(viewerId))
  const local = await localDevice(viewerId)
  if (!secrets || !local) return false
  const core = await loadE2eeCore()
  for (let attempt = 0; attempt < 3; attempt += 1) {
    const token = freshness.begin()
    const floor = (await kvGet<number>(manifestFloorKey(viewerId))) ?? 0
    let verified = await currentCheckpoint(viewerId)
    const localManifest = await loadManifest(viewerId)
    const remote = await crossSigningApi.getManifest().catch(error => {
      if (error instanceof ApiError && error.status === 404) return null
      throw error
    })
    let remoteManifest: Manifest | null = null
    // The newest version is one this device accepted, but its author is not
    // (or no longer) a current device: write the next one, so that devices
    // still behind can accept the account's newest version.
    let rewrite = false
    if (remote) {
      // A version the server cannot back with the chain from the last one
      // this device verified — older, a gap, a graft from another history,
      // other content under a known version — is refused (contacts stay
      // restricted).
      if (!validVersion(remote.version) || remote.version < floor || remote.version < (verified?.version ?? 0)) return false
      if (verified && remote.version === verified.version) {
        if ((await sealedHash(remote.sealed)) !== verified.hash) {
          await markForked(viewerId)
          return false
        }
        remoteManifest = JSON.parse(core.manifestOpen(secrets, viewerId, remote.sealed)) as Manifest
        rewrite = !(await manifestAuthorCurrent(viewerId, remote, remoteManifest.parent ?? ''))
      } else {
        const reached = await followChain(viewerId, secrets, verified, remote)
        if (!reached) return false
        // A new newest version counts only from a current device: its upload
        // signature, or a current device vouching for exactly this version
        // (over Olm, as its checkpoint). A removed device can still seal a
        // manifest — it holds the account keys — but not get it accepted.
        const storedPeer = await kvGet<Checkpoint>(peerCheckpointKey(viewerId))
        const vouched = validCheckpoint(storedPeer)
          && storedPeer.version === reached.checkpoint.version && storedPeer.hash === reached.checkpoint.hash
        const authored = await manifestAuthorCurrent(viewerId, remote, reached.manifest.parent ?? '')
        if (!vouched && !authored) {
          console.error('Identity records: the newest version was not written by a current device of this account')
          return false
        }
        verified = reached.checkpoint
        remoteManifest = reached.manifest
        await kvSet(manifestVerifiedKey(viewerId), verified)
        rewrite = !authored
      }
      await kvSet(manifestSealedKey(viewerId), remote.sealed)
      if (remoteManifest.version !== remote.version || remoteManifest.user_id !== viewerId) return false
    } else if (floor > 0 || verified) {
      // A manifest existed and is gone: the server must not be able to
      // reset the anti-rollback floor by deleting it. Stay closed (an
      // identity reset legitimately starts over).
      return false
    }
    const merged = remoteManifest
      ? (JSON.parse(core.manifestMerge(JSON.stringify(localManifest), JSON.stringify(remoteManifest))) as Manifest)
      : localManifest
    const remoteVersion = remote?.version ?? 0
    const dirty = (await kvGet<boolean>(manifestDirtyKey(viewerId))) ?? false
    const differs = remoteManifest
      ? JSON.stringify(merged.entries) !== JSON.stringify(remoteManifest.entries)
      : Object.keys(merged.entries).length > 0
    let uploaded: { checkpoint: Checkpoint; sealed: string; next: Manifest } | null = null
    if ((dirty && differs) || rewrite) {
      const version = remoteVersion + 1
      // Chained to the version just verified: its hash, inside the sealed
      // text and in the upload signature.
      const parent = remote ? verified!.hash : null
      const next: Manifest = { ...merged, version, parent }
      const sealed = core.manifestSeal(secrets, JSON.stringify(next))
      const signature = await local.sign(core.manifestUploadInput(viewerId, local.deviceId, version, remoteVersion, parent ?? '', sealed))
      try {
        await crossSigningApi.putManifest({
          version,
          sealed,
          expected_version: remoteVersion,
          device_id: local.deviceId,
          signature,
        })
        uploaded = { checkpoint: { version, hash: await sealedHash(sealed) }, sealed, next }
      } catch (error) {
        if (error instanceof ApiError && error.status === 409) continue
        // Only rewriting a version this device already accepted: it stays
        // synced, and the next sync tries again.
        if (dirty && differs) throw error
        console.warn('Identity records: could not rewrite the newest version', error)
      }
    }
    if (uploaded) {
      if (!(await rememberHead(viewerId, uploaded.checkpoint.version, uploaded.checkpoint.hash))) return false
      verified = uploaded.checkpoint
      await kvSet(manifestVerifiedKey(viewerId), uploaded.checkpoint)
      await kvSet(manifestSealedKey(viewerId), uploaded.sealed)
      await kvSet(manifestKey(viewerId), uploaded.next)
      await kvSet(manifestFloorKey(viewerId), Math.max(floor, uploaded.checkpoint.version))
    } else {
      await kvSet(manifestKey(viewerId), { ...merged, version: Math.max(merged.version, remoteVersion) })
      await kvSet(manifestFloorKey(viewerId), Math.max(floor, remoteVersion))
    }
    await kvSet(manifestDirtyKey(viewerId), false)
    const restored = await restoredState(viewerId)
    if (restored) {
      const peer = await kvGet<Checkpoint>(peerCheckpointKey(viewerId))
      if (restoreUnlocked({
        restoredFloor: restored.floor,
        peer: validCheckpoint(peer) ? peer : null,
        verifiedVersion: verified?.version ?? 0,
      })) {
        await kvDelete(restoredKey(viewerId))
      }
    }
    // Invalidated while syncing (an account event, a reconnect): what was
    // read may already be stale, so sync again rather than count this one.
    if (!freshness.complete(viewerId, token)) continue
    notifyIdentityChange()
    void broadcastCheckpoint(viewerId).catch(() => undefined)
    return true
  }
  return false
}

export interface IdentityView {
  status: IdentityStatus
  /** Devices signed by the user's current self-signing key (keys signed). */
  crossSigned: Map<string, CrossSignedDevice>
}

function signedDevices(evaluation: Evaluation): Map<string, CrossSignedDevice> {
  const result = new Map<string, CrossSignedDevice>()
  for (const device of evaluation.report.devices) {
    if (!device.cross_signed) continue
    const listed = evaluation.entry.devices.find(candidate => candidate.device_id === device.device_id)
    if (listed) result.set(device.device_id, { identityKey: listed.identity_key, publicKey: listed.message_key })
  }
  return result
}

/// Whether this device may judge contacts' identities now: approved, and
/// its identity records synced in this session (waits for the sync).
async function viewerReady(viewerId: string): Promise<boolean> {
  if (activeUserId !== viewerId || status.state === 'unavailable') {
    await ensureCrossSigning({ id: viewerId })
  }
  if (status.state !== 'ready' || activeUserId !== viewerId) return false
  if (freshness.isFresh(viewerId)) return true
  return syncManifest(viewerId)
}

/// What this device knows about `userId`'s identity (see recipientPolicy.ts).
/// Never fails open: anything uncertain — the server unreachable, this
/// device not approved or its records not synced in this session, an
/// identity that disappeared — comes back `unknown`. `none` only for a
/// contact the server lists without an identity and the account has no
/// record of.
export async function identityView(viewerId: string, userId: string): Promise<IdentityView> {
  const empty = new Map<string, CrossSignedDevice>()
  const unknown: IdentityView = { status: 'unknown', crossSigned: empty }
  let evaluation: Evaluation
  try {
    evaluation = await evaluateUser(viewerId, userId)
  } catch {
    return unknown
  }
  const master = evaluation.report.master_key
  if (!evaluation.listOk) return unknown
  const crossSigned = master ? signedDevices(evaluation) : empty
  if (viewerId === userId) {
    // Own devices: only those the identity this device anchored signed. A
    // device not approved yet trusts none (it keeps its own copy).
    const anchor = await kvGet<string>(anchorKey(viewerId))
    return anchor && anchor === master ? { status: 'verified', crossSigned } : unknown
  }
  if (!(await viewerReady(viewerId))) return unknown
  if (!master) {
    return (await loadManifest(viewerId)).entries[userId] ? unknown : { status: 'none', crossSigned: empty }
  }
  let record = (await loadManifest(viewerId)).entries[userId]
  if (!record) {
    // A user-signing signature the server serves never becomes a
    // verification: every approved device holds that key, a removed one too.
    // Only the records (written by current devices) say who was verified.
    if (evaluation.report.previously_verified) {
      return { status: 'previously_verified', crossSigned }
    } else {
      const created = await recordOrFirstSight(viewerId, userId, master)
      if (!created) {
        // After a restore, first sight needs an explicit accept.
        return (await restoredState(viewerId)) !== null ? { status: 'tofu_changed', crossSigned } : unknown
      }
      record = created
    }
  }
  if (!record) return unknown
  const restored = await restoredState(viewerId)
  if (restored !== null && !restoredRecordTrusted(restoredPrints(restored), userId, record)) {
    // Restored, and no other device has vouched for these records yet: a
    // verification in them may have been removed since. Read as unverified
    // until a checkpoint arrives (decisions made here since still count).
    return { status: record.master === master ? 'tofu' : 'tofu_changed', crossSigned }
  }
  if (record.state === 'verified') {
    return { status: record.master === master ? 'verified' : 'previously_verified', crossSigned }
  }
  return { status: record.master === master ? 'tofu' : 'tofu_changed', crossSigned }
}

registerIdentityView(identityView)

// As if the listings had reached QUERY_TTL_MS: nothing about trust changed.
registerIdentityViewExpiry(userIds => {
  for (const key of [...cache.keys()]) {
    if (userIds.some(id => key.endsWith(`:${id}`))) cache.delete(key)
  }
})

/// Devices of `userId` cross-signed under an identity this user verified
/// (the "new device" warning is skipped for them).
registerCrossSignedTrust(async userId => {
  const viewer = activeUserId
  if (!viewer) return new Map()
  const view = await identityView(viewer, userId)
  return view.status === 'verified' ? view.crossSigned : new Map()
})

/// Accept `userId`'s current identity without comparing codes (they reset
/// it, and the user trusts the change): trust on first use again. The
/// signature over their old identity goes too, or it would keep reading as
/// "changed".
export async function acceptContactIdentity(viewerId: string, userId: string): Promise<void> {
  const { report } = await evaluateUser(viewerId, userId, true)
  if (!report.master_key) return
  await crossSigningApi.unsignUser(userId).catch(() => undefined)
  await recordDecision(viewerId, userId, report.master_key, 'seen')
  invalidateCrossSigning([userId])
  await clearContactVerification(userId)
  emitContactVerificationChange(userId)
}

function emitAllContacts() {
  invalidateCrossSigning()
  notifyIdentityChange()
}

/// Every key a message to `userId` could be encrypted to is cross-signed:
/// each listed message key, and each usable v3 bundle (signed by the
/// cross-signed identity of the same device).
function everyDeviceCrossSigned(
  evaluation: Evaluation,
  snapshots: RecipientDeviceSnapshot[],
  v3Devices: V3DeviceVoucher[],
): boolean {
  const signed = new Map<string, CrossSigningListedDevice>()
  for (const device of evaluation.report.devices) {
    if (!device.cross_signed) continue
    const listed = evaluation.entry.devices.find(candidate => candidate.device_id === device.device_id)
    if (listed) signed.set(device.device_id, listed)
  }
  if (snapshots.length === 0) return false
  for (const snapshot of snapshots) {
    const listed = snapshot.deviceId ? signed.get(snapshot.deviceId) : undefined
    if (!listed || listed.identity_key !== snapshot.identityKey || listed.message_key !== snapshot.publicKey) return false
  }
  for (const v3 of v3Devices) {
    if (!v3.usable) continue
    const listed = signed.get(v3.deviceId)
    if (!listed || v3.vouchedBy !== listed.identity_key) return false
  }
  return true
}

/// Turn a verification made the old way (every device compared) into a
/// cross-signing one, when a device the user verified endorses the
/// contact's current master key. Returns whether it signed.
async function migrateLegacyVerification(
  viewerId: string,
  userId: string,
  evaluation: Evaluation,
  snapshots: RecipientDeviceSnapshot[],
  v3Devices: V3DeviceVoucher[],
): Promise<boolean> {
  if (status.state !== 'ready' || !evaluation.report.master_key) return false
  if ((await contactVerificationState(userId, snapshots, v3Devices)) !== 'verified') return false
  for (const device of evaluation.report.devices) {
    if (!device.endorses_master) continue
    const listed = evaluation.entry.devices.find(candidate => candidate.device_id === device.device_id)
    const pin = await getPinnedDevice(userId, device.device_id)
    if (listed && pin?.verifiedAt && pin.identityKey === listed.identity_key) {
      await signContact(viewerId, userId, evaluation.report.master_key)
      return true
    }
  }
  return false
}

/// Verification state of a contact: through cross-signing when both sides
/// have it, otherwise the per-device verification (contacts on older apps,
/// or this device not approved yet).
export async function resolveContactVerification(
  userId: string,
  snapshots: RecipientDeviceSnapshot[],
  v3Devices: V3DeviceVoucher[],
): Promise<ContactState> {
  const viewer = activeUserId
  if (viewer && viewer !== userId) {
    let view = await identityView(viewer, userId)
    if (view.status === 'tofu') {
      const evaluation = await evaluateUser(viewer, userId)
      if (await migrateLegacyVerification(viewer, userId, evaluation, snapshots, v3Devices)) {
        invalidateCrossSigning([userId])
        view = await identityView(viewer, userId)
      }
    }
    switch (view.status) {
      case 'verified': {
        const evaluation = await evaluateUser(viewer, userId)
        return everyDeviceCrossSigned(evaluation, snapshots, v3Devices) ? 'verified' : 'untrusted_device'
      }
      case 'previously_verified':
      case 'unknown':
        return 'changed'
      case 'tofu_changed':
        return 'identity_changed'
      case 'tofu':
        return 'unverified'
      case 'none':
        break
    }
  }
  return contactVerificationState(userId, snapshots, v3Devices)
}

/// The v3 safety code (over both master keys) when both accounts have
/// cross-signing and this device trusts its own identity; otherwise null and
/// the per-device (v2) code applies.
export async function contactCodeV3(viewerId: string, userId: string): Promise<{ code: ComparisonCode; master: string } | null> {
  const { report, anchor } = await evaluateUser(viewerId, userId, true)
  if (!report.viewer_ready || !anchor || !report.master_key) return null
  // Both device lists as this device verified them: the codes match only if
  // both sides see the same ones (a server cannot show one side an older
  // list of the other, from before a device was removed).
  const entries = await query(viewerId, [viewerId, userId], true)
  const point = async (id: string): Promise<string> => {
    const check = await verifiedDeviceList(viewerId, id, entries.get(id)!)
    if (check.status === 'current') return check.hash
    if (check.status === 'absent') return ''
    throw new Error('A device list could not be verified. Check your connection and try again.')
  }
  const ownList = await point(viewerId)
  const theirList = await point(userId)
  const core = await loadE2eeCore()
  const code = JSON.parse(core.xsignContactCode(viewerId, anchor, ownList, userId, report.master_key, theirList)) as ComparisonCode
  return { code, master: report.master_key }
}

/// Devices of `userId` their own identity signed (approved), with the keys
/// it signed, whether or not this user verified that identity. Null when
/// they have no cross-signing identity.
export async function contactApprovedDevices(viewerId: string, userId: string): Promise<Map<string, CrossSignedDevice> | null> {
  const { report, entry } = await evaluateUser(viewerId, userId)
  if (!report.master_key) return null
  const approved = new Map<string, CrossSignedDevice>()
  for (const device of report.devices) {
    const listed = entry.devices.find(candidate => candidate.device_id === device.device_id)
    if (device.cross_signed && listed) approved.set(device.device_id, { identityKey: listed.identity_key, publicKey: listed.message_key })
  }
  return approved
}

/// Whether this device can record a verification (it holds the keys).
export function canSignContacts(): boolean {
  return status.state === 'ready'
}

async function signContact(viewerId: string, userId: string, master: string): Promise<void> {
  const secrets = await loadSecret(secretsKey(viewerId))
  if (!secrets) throw new Error('This device cannot verify contacts yet.')
  const core = await loadE2eeCore()
  await crossSigningApi.signUser(userId, master, core.xsignSignUser(viewerId, userId, master, secrets))
  // Recorded in the account's identity records too: the server cannot undo
  // it by dropping the signature, and every approved device learns it.
  await recordDecision(viewerId, userId, master, 'verified')
  invalidateCrossSigning([userId])
}

/// The v3 codes matched: record the contact's identity as verified.
/// `master` is the key the compared code was computed over.
export async function verifyContactIdentity(viewerId: string, userId: string, master: string): Promise<void> {
  const { report } = await evaluateUser(viewerId, userId, true)
  if (report.master_key !== master) throw new Error('Their identity changed while you were comparing. Compare again.')
  await signContact(viewerId, userId, master)
  emitContactVerificationChange(userId)
}

/// Stop trusting a contact: drop the cross-signing signature and the
/// per-device verifications.
export async function unverifyContactIdentity(userId: string): Promise<void> {
  await crossSigningApi.unsignUser(userId).catch(() => undefined)
  const viewer = activeUserId
  try {
    if (viewer) {
      // Back to trust on first use of the current identity. A failure to
      // record it reaches the caller: the user must know their other devices
      // still count the contact as verified.
      const { report } = await evaluateUser(viewer, userId, true)
      if (report.master_key) await recordDecision(viewer, userId, report.master_key, 'removed')
    }
  } finally {
    invalidateCrossSigning([userId])
    await clearContactVerification(userId)
  }
}

/// Whether `userId` has published a cross-signing identity.
export async function hasCrossSigning(viewerId: string, userId: string): Promise<boolean> {
  return Boolean((await query(viewerId, [userId])).get(userId)?.keys)
}

/// Reset in-memory state on sign-out.
export function resetCrossSigningSession(): void {
  activeUserId = null
  invalidateIdentityRecords()
  gossip.reset()
  if (gossipTimer) clearTimeout(gossipTimer)
  gossipTimer = null
  cache.clear()
  status = { state: 'unavailable' }
}
