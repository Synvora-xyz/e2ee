import { track } from './telemetry'
import { ApiError, type MessageRecipientKeyInfo, User, usersApi } from './api'
import {
  getBrowserStoredValue,
  listBrowserStoredKeys,
  removeBrowserStoredValue,
  setBrowserStoredValue,
} from './browserSecretStore'
import {
  allowedRecipientDevices,
  emitRecipientDeviceChange,
  isStrictModeEnabled,
  reconcileRecipientDevices,
  currentTrustGeneration,
  SenderPendingError,
  senderVerdictFor,
  type RecipientDeviceSnapshot,
} from './messageDevicePins'
import { inertBlobType } from './attachmentBlob'
import { decideAtStableTrust } from './e2ee/stableTrust'
import { withTrustCommitLock } from './e2ee/trustGeneration'
import {
  exportStoredPrivateKeyForBackup,
  getStoredPrivateKey,
  migrateLegacyPrivateKeyMaterial,
  removeStoredPrivateKeyMaterial,
  storePrivateKeyMaterial,
} from './browserKeyVault'
import {
  buildBrowserDeviceName,
  clearStoredDeviceId,
  getOrCreateDeviceIdentity,
  getStoredDeviceId,
  isOwnIdentityKey,
  rotateDeviceIdentity,
  setStoredDeviceId,
} from './deviceIdentity'
import { e2eeViewer, readViewerScoped } from './e2ee/viewer'

const MESSAGE_E2EE_PUBLIC_KEY_PREFIX = 'synvora_message_e2ee_public_key:'
const LEGACY_MESSAGE_E2EE_PRIVATE_KEY_PREFIX = 'synvora_message_e2ee_private_key:'
const MESSAGE_E2EE_RUNTIME_PRIVATE_KEY_PREFIX = 'synvora_message_e2ee_private_key_runtime:'
const MESSAGE_E2EE_RECOVERY_PRIVATE_KEY_PREFIX = 'synvora_message_e2ee_private_key_recovery:'
const LEGACY_MESSAGE_SCOPE = 'legacy'

interface StoredMessageIdentity {
  publicKeyBase64: string
  privateKey: CryptoKey
}

interface MessageEnvelopeRecipientKey {
  user_id: string
  device_id?: string
  wrapped_key: string
}

// v1: signature optional (historical, pre-signing messages exist on the wire).
// v2: signature mandatory — every modern client emits this; the decrypt path
// rejects a v2 (or any sender-bound) envelope that lacks a valid signature,
// which blocks a colluding server from stripping the signature to forge author.
type MessageEnvelopeVersion = 1 | 2
const CURRENT_ENVELOPE_VERSION: MessageEnvelopeVersion = 2

interface MessageEnvelope {
  v: MessageEnvelopeVersion
  alg: 'RSA-OAEP-256/AES-GCM-256'
  iv: string
  ciphertext: string
  keys: MessageEnvelopeRecipientKey[]
  sender_user_id?: string
  sender_device_id?: string
  sender_identity_key?: string
  sig_alg?: 'Ed25519'
  signature?: string
}

interface AttachmentEnvelope {
  v: MessageEnvelopeVersion
  alg: 'RSA-OAEP-256/AES-GCM-256'
  meta_iv: string
  meta_ciphertext: string
  keys: MessageEnvelopeRecipientKey[]
  sender_user_id?: string
  sender_device_id?: string
  sender_identity_key?: string
  sig_alg?: 'Ed25519'
  signature?: string
}

export interface EncryptedAttachmentMetadata {
  filename: string
  contentType: string
  size: number
  title?: string
  description?: string
  /** Sender-made JPEG poster for videos (base64, no data: prefix). Lives in
   *  the encrypted metadata, so it is as private as the file. */
  thumbnail?: string
  width?: number
  height?: number
  durationMs?: number
}

/** Largest accepted poster, in base64 characters (mirrors the mobile client). */
export const MAX_ATTACHMENT_THUMBNAIL_BASE64_LENGTH = 200 * 1024

export interface AttachmentPreviewMetadata {
  thumbnail?: string
  width?: number
  height?: number
  durationMs?: number
}

export interface MessageRecipientPublicKey {
  userId: string
  publicKeyBase64: string
  deviceId?: string
}

interface MessageSenderContext {
  userId: string
  deviceId: string
}

export interface EncryptedAttachmentUpload {
  ciphertext: ArrayBuffer
  e2eeKeyCiphertext: string
  e2eeIv: string
}

export interface EnsureMessageE2eeReadyResult {
  identity: StoredMessageIdentity
  user: User
  deviceId?: string
}

export interface ResolveRecipientPublicKeysResult extends EnsureMessageE2eeReadyResult {
  recipients: MessageRecipientPublicKey[]
  missingUserIds: string[]
  /** Verified contacts with no verified device: sending must stop. */
  blockedUserIds: string[]
}

const recipientIdentityKeyCache = new Map<string, Map<string, string>>()

// Scoped to the signed-in account (`viewer:sender:device`), like the
// recipient pins in messageDevicePins.ts.
const SENDER_IDENTITY_PIN_PREFIX = 'synvora_message_sender_identity_pin:v2:'
const UNSCOPED_SENDER_IDENTITY_PIN_PREFIX = 'synvora_message_sender_identity_pin:'

function senderIdentityPinKey(userId: string, deviceId: string): string {
  return `${SENDER_IDENTITY_PIN_PREFIX}${e2eeViewer()}:${userId}:${deviceId}`
}

async function getPinnedSenderIdentityKey(userId: string, deviceId: string): Promise<string | null> {
  const value = await readViewerScoped<unknown>(
    senderIdentityPinKey(userId, deviceId),
    `${UNSCOPED_SENDER_IDENTITY_PIN_PREFIX}${userId}:${deviceId}`,
  )
  return typeof value === 'string' ? value : null
}

// Content accepted from a device (by envelope signature): all that a device
// keeps once it is no longer listed (verdict `history`) — removed or
// revoked, it signs nothing new that this device would accept.
const SENDER_ACCEPTED_CONTENT_PREFIX = 'synvora_message_sender_accepted:v1:'

async function acceptedContentKey(signature: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(signature))
  return `${SENDER_ACCEPTED_CONTENT_PREFIX}${e2eeViewer()}:${arrayBufferToBase64(digest)}`
}

function getStorageScope(deviceId?: string) {
  return deviceId?.trim() || LEGACY_MESSAGE_SCOPE
}

function getPublicKeyStorageKey(userId: string, deviceId?: string) {
  return `${MESSAGE_E2EE_PUBLIC_KEY_PREFIX}${userId}:${getStorageScope(deviceId)}`
}

function getLegacyPrivateKeyStorageKey(userId: string, deviceId?: string) {
  return `${LEGACY_MESSAGE_E2EE_PRIVATE_KEY_PREFIX}${userId}:${getStorageScope(deviceId)}`
}

function getRuntimePrivateKeyStorageKey(userId: string, deviceId?: string) {
  return `${MESSAGE_E2EE_RUNTIME_PRIVATE_KEY_PREFIX}${userId}:${getStorageScope(deviceId)}`
}

function getRecoveryPrivateKeyStorageKey(userId: string, deviceId?: string) {
  return `${MESSAGE_E2EE_RECOVERY_PRIVATE_KEY_PREFIX}${userId}:${getStorageScope(deviceId)}`
}

async function migrateExactLegacyMessageIdentity(userId: string, deviceId?: string) {
  await migrateLegacyPrivateKeyMaterial(
    getLegacyPrivateKeyStorageKey(userId, deviceId),
    getRuntimePrivateKeyStorageKey(userId, deviceId),
    getRecoveryPrivateKeyStorageKey(userId, deviceId),
    'RSA-OAEP-256',
  )
}

export async function migrateLegacyMessageIdentityStorage() {
  const localKeys = typeof window !== 'undefined'
    ? Array.from({ length: window.localStorage.length }, (_, index) => window.localStorage.key(index)).filter((key): key is string => Boolean(key))
    : []
  const indexedKeys = await listBrowserStoredKeys()
  const keys = new Set([...localKeys, ...indexedKeys])

  await Promise.all(
    Array.from(keys)
      .filter(key => key.startsWith(LEGACY_MESSAGE_E2EE_PRIVATE_KEY_PREFIX))
      .map(async key => {
        const suffix = key.slice(LEGACY_MESSAGE_E2EE_PRIVATE_KEY_PREFIX.length)
        const separatorIndex = suffix.indexOf(':')
        if (separatorIndex === -1) return
        const userId = suffix.slice(0, separatorIndex)
        const scope = suffix.slice(separatorIndex + 1)
        const deviceId = scope === LEGACY_MESSAGE_SCOPE ? undefined : scope
        await migrateExactLegacyMessageIdentity(userId, deviceId)
      }),
  )
}

async function getExactStoredMessageIdentity(userId: string, deviceId?: string): Promise<StoredMessageIdentity | null> {
  await migrateExactLegacyMessageIdentity(userId, deviceId)
  const publicKeyBase64 = localStorage.getItem(getPublicKeyStorageKey(userId, deviceId))
  const privateKey = await getStoredPrivateKey(getRuntimePrivateKeyStorageKey(userId, deviceId))
  if (!publicKeyBase64 || !privateKey) return null
  return {
    publicKeyBase64,
    privateKey,
  }
}

export async function getStoredMessageIdentity(userId: string, deviceId?: string): Promise<StoredMessageIdentity | null> {
  const exact = await getExactStoredMessageIdentity(userId, deviceId)
  if (exact) {
    return exact
  }
  return deviceId ? getExactStoredMessageIdentity(userId) : null
}

export async function exportMessageIdentityForBackup(userId: string, deviceId?: string) {
  const scopedDeviceId = deviceId?.trim() || getStoredDeviceId(userId) || undefined
  const scopedIdentity = scopedDeviceId ? await getExactStoredMessageIdentity(userId, scopedDeviceId) : null
  const legacyIdentity = await getExactStoredMessageIdentity(userId)
  return {
    device_id: scopedDeviceId,
    public_key_b64: scopedIdentity?.publicKeyBase64 ?? legacyIdentity?.publicKeyBase64 ?? null,
    private_key_pkcs8_b64: scopedIdentity
      ? await exportStoredPrivateKeyForBackup(getRecoveryPrivateKeyStorageKey(userId, scopedDeviceId))
      : await exportStoredPrivateKeyForBackup(getRecoveryPrivateKeyStorageKey(userId)),
    legacy_public_key_b64: legacyIdentity?.publicKeyBase64 ?? null,
    legacy_private_key_pkcs8_b64: await exportStoredPrivateKeyForBackup(getRecoveryPrivateKeyStorageKey(userId)),
  }
}

export async function importMessageIdentityFromBackup(
  userId: string,
  payload: {
    device_id?: string
    public_key_b64?: string
    private_key_pkcs8_b64?: string
    legacy_public_key_b64?: string
    legacy_private_key_pkcs8_b64?: string
  },
) {
  const deviceId = payload.device_id?.trim()
  if (deviceId && payload.public_key_b64 && payload.private_key_pkcs8_b64) {
    localStorage.setItem(getPublicKeyStorageKey(userId, deviceId), payload.public_key_b64)
    await storePrivateKeyMaterial(
      getRuntimePrivateKeyStorageKey(userId, deviceId),
      getRecoveryPrivateKeyStorageKey(userId, deviceId),
      payload.private_key_pkcs8_b64,
      'RSA-OAEP-256',
    )
  } else {
    if (payload.public_key_b64) {
      localStorage.setItem(getPublicKeyStorageKey(userId), payload.public_key_b64)
    }
    if (payload.private_key_pkcs8_b64) {
      await storePrivateKeyMaterial(
        getRuntimePrivateKeyStorageKey(userId),
        getRecoveryPrivateKeyStorageKey(userId),
        payload.private_key_pkcs8_b64,
        'RSA-OAEP-256',
      )
    }
  }

  if (payload.legacy_public_key_b64) {
    localStorage.setItem(getPublicKeyStorageKey(userId), payload.legacy_public_key_b64)
  }
  if (payload.legacy_private_key_pkcs8_b64) {
    await storePrivateKeyMaterial(
      getRuntimePrivateKeyStorageKey(userId),
      getRecoveryPrivateKeyStorageKey(userId),
      payload.legacy_private_key_pkcs8_b64,
      'RSA-OAEP-256',
    )
  } else if (!payload.private_key_pkcs8_b64 && !payload.device_id) {
    await removeStoredPrivateKeyMaterial(
      getRuntimePrivateKeyStorageKey(userId),
      getRecoveryPrivateKeyStorageKey(userId),
    )
  }

  await removeBrowserStoredValue(getLegacyPrivateKeyStorageKey(userId, deviceId))
  await removeBrowserStoredValue(getLegacyPrivateKeyStorageKey(userId))
}

async function generateMessageIdentity(userId: string, deviceId?: string): Promise<StoredMessageIdentity> {
  ensureWebCrypto()
  await migrateExactLegacyMessageIdentity(userId, deviceId)

  const pair = await crypto.subtle.generateKey(
    {
      name: 'RSA-OAEP',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['encrypt', 'decrypt'],
  ) as CryptoKeyPair

  const publicSpki = await crypto.subtle.exportKey('spki', pair.publicKey)
  const privatePkcs8 = await crypto.subtle.exportKey('pkcs8', pair.privateKey)
  const identity = {
    publicKeyBase64: arrayBufferToBase64(publicSpki),
    privateKey: await storePrivateKeyMaterial(
      getRuntimePrivateKeyStorageKey(userId, deviceId),
      getRecoveryPrivateKeyStorageKey(userId, deviceId),
      arrayBufferToBase64(privatePkcs8),
      'RSA-OAEP-256',
    ),
  }

  localStorage.setItem(getPublicKeyStorageKey(userId, deviceId), identity.publicKeyBase64)

  return identity
}

/// Register this browser as one of the account's devices. A key the
/// account removed is never accepted again (the server answers 409): this
/// browser then makes a new device identity and registers as a new device,
/// to be approved like any other.
export async function registerThisBrowserDevice(
  extra: { push_token?: string; push_platform?: number } = {},
): Promise<Awaited<ReturnType<typeof usersApi.registerDevice>>> {
  const register = async (identityKey: string) => usersApi.registerDevice({
    device_name: buildBrowserDeviceName(),
    device_type: 0,
    identity_key: identityKey,
    ...extra,
  })
  try {
    return await register((await getOrCreateDeviceIdentity()).publicKeyBase64)
  } catch (error) {
    const removed = error instanceof ApiError
      && error.status === 409
      && error.rawMessage.includes('This device key was removed from the account')
    if (!removed) throw error
    return register((await rotateDeviceIdentity()).publicKeyBase64)
  }
}

/// This browser's device, registered and bound to the current session: once
/// per account per page (signing out starts over, `forgetSessionDevice`).
/// The server binds the session to the device in the same transaction as
/// the registration, so removing the device ends this session too. E2EE
/// work waits for it and does not start when it fails (a failure is retried
/// on the next call).
const sessionDevices = new Map<string, Promise<string>>()

export function ensureSessionDevice(user: Pick<User, 'id'>): Promise<string> {
  const known = sessionDevices.get(user.id)
  if (known) return known
  const pending = (async () => {
    const device = await registerThisBrowserDevice()
    if (getStoredDeviceId(user.id) !== device.id) setStoredDeviceId(user.id, device.id)
    return device.id
  })()
  sessionDevices.set(user.id, pending)
  pending.catch(() => {
    if (sessionDevices.get(user.id) === pending) sessionDevices.delete(user.id)
  })
  return pending
}

/// Signed out: the next session registers (and binds) the device again.
export function forgetSessionDevice(): void {
  sessionDevices.clear()
}

async function ensureCurrentDeviceId(user: User): Promise<string> {
  return ensureSessionDevice(user)
}

async function publishCurrentDeviceMessageKey(
  user: User,
  deviceId: string,
  identity: StoredMessageIdentity,
): Promise<{ deviceId: string; identity: StoredMessageIdentity }> {
  try {
    await usersApi.upsertDeviceMessageE2eePublicKey(deviceId, identity.publicKeyBase64)
    return { deviceId, identity }
  } catch (error) {
    if (!(error instanceof ApiError)) {
      throw error
    }

    // rawMessage: `message` is translated for display.
    const deviceGone = error.status === 400
      || (error.status === 404 && error.rawMessage.toLowerCase().includes('device not found'))
    if (!deviceGone) {
      throw error
    }

    clearStoredDeviceId(user.id)
    sessionDevices.delete(user.id)
    const replacementDeviceId = await ensureCurrentDeviceId(user)
    const replacementIdentity = await getExactStoredMessageIdentity(user.id, replacementDeviceId)
      ?? await generateMessageIdentity(user.id, replacementDeviceId)
    await usersApi.upsertDeviceMessageE2eePublicKey(replacementDeviceId, replacementIdentity.publicKeyBase64)
    return {
      deviceId: replacementDeviceId,
      identity: replacementIdentity,
    }
  }
}

async function fetchMessageRecipientKeys(userId: string): Promise<MessageRecipientKeyInfo[]> {
  return usersApi.getMessageRecipientKeys(userId)
}

export async function ensureCurrentDeviceMessageE2eeReady(user: User): Promise<EnsureMessageE2eeReadyResult> {
  const initialDeviceId = await ensureCurrentDeviceId(user)
  let identity = await getExactStoredMessageIdentity(user.id, initialDeviceId)
  if (!identity) {
    identity = await generateMessageIdentity(user.id, initialDeviceId)
  }

  const { deviceId, identity: syncedIdentity } = await publishCurrentDeviceMessageKey(
    user,
    initialDeviceId,
    identity,
  )
  return {
    identity: syncedIdentity,
    user,
    deviceId,
  }
}

export async function rotateCurrentDeviceMessageE2eeKey(user: User): Promise<EnsureMessageE2eeReadyResult> {
  const initialDeviceId = await ensureCurrentDeviceId(user)
  const identity = await generateMessageIdentity(user.id, initialDeviceId)
  const { deviceId, identity: rotatedIdentity } = await publishCurrentDeviceMessageKey(
    user,
    initialDeviceId,
    identity,
  )
  return {
    identity: rotatedIdentity,
    user,
    deviceId,
  }
}

export async function ensurePreferredMessageE2eeReady(user: User): Promise<EnsureMessageE2eeReadyResult> {
  return ensureCurrentDeviceMessageE2eeReady(user)
}

export async function resolveDmRecipientPublicKeys(
  user: User,
  participantIds: string[],
): Promise<ResolveRecipientPublicKeysResult> {
  return resolveRecipientPublicKeys(user, participantIds)
}

export async function resolveRecipientPublicKeys(
  user: User,
  participantIds: string[],
): Promise<ResolveRecipientPublicKeysResult> {
  // Per-device keys only: the account-level key is retired (S-4).
  const ready = await ensureCurrentDeviceMessageE2eeReady(user)

  const uniqueIds = Array.from(new Set(participantIds.filter(Boolean)))
  const keyLists = await Promise.all(
    uniqueIds.map(async participantId => ({
      userId: participantId,
      keys: await fetchMessageRecipientKeys(participantId),
    })),
  )

  const strictMode = isStrictModeEnabled()
  const recipients: MessageRecipientPublicKey[] = []
  const missingUserIds: string[] = []
  const blockedUserIds: string[] = []
  for (const { userId, keys } of keyLists) {
    if (keys.length === 0) {
      missingUserIds.push(userId)
      continue
    }

    // Only per-device keys are listed (the account-level key is filtered
    // out in usersApi.getMessageRecipientKeys, S-4).
    const usableKeys = keys

    // Fix #1: reconcile the server-advertised devices against our TOFU pins and
    // surface new/rotated devices to the UI (Signal-style safety-number change).
    const snapshots: RecipientDeviceSnapshot[] = usableKeys
      .filter(key => key.device_id)
      .map(key => ({
        deviceId: key.device_id,
        identityKey: key.identity_key,
        publicKey: key.public_key,
      }))
    // Pins record what was seen (and warn about new or changed devices);
    // they do not decide who receives.
    if (snapshots.length > 0) {
      emitRecipientDeviceChange(await reconcileRecipientDevices(userId, snapshots, { autoPin: !strictMode }))
    }
    // Who may receive (recipientPolicy.ts): decided before anything is
    // encrypted, so a device added behind the user's back — by an operator
    // or a stolen session — never gets a readable copy, without relying on
    // any server-reported trust flag.
    const allowedDevices = await allowedRecipientDevices(ready.user.id, userId, snapshots)

    for (const key of usableKeys) {
      if (allowedDevices && (!key.device_id || allowedDevices.get(key.device_id) !== key.identity_key)) {
        continue
      }
      recipients.push({
        userId,
        deviceId: key.device_id,
        publicKeyBase64: key.public_key,
      })
    }

    // Every device filtered out: unreachable until the user verifies again.
    if (allowedDevices && !recipients.some(recipient => recipient.userId === userId)) {
      missingUserIds.push(userId)
      if (userId !== ready.user.id) blockedUserIds.push(userId)
    }
  }

  // The sending device must always be able to read what it sends, even when
  // the server does not (yet) list its key — a brand-new account whose device
  // key upload is in flight, or strict mode filtering our own unpinned
  // devices. Without this copy the sender saw its own first message as
  // "cannot be decrypted".
  const selfCovered = recipients.some(recipient =>
    recipient.userId === ready.user.id && recipient.publicKeyBase64 === ready.identity.publicKeyBase64)
  if (!selfCovered) {
    recipients.push({
      userId: ready.user.id,
      deviceId: ready.deviceId,
      publicKeyBase64: ready.identity.publicKeyBase64,
    })
  }

  const dedupedRecipients = Array.from(
    new Map(
      recipients.map(recipient => [
        recipient.deviceId ? `device:${recipient.userId}:${recipient.deviceId}` : `legacy:${recipient.userId}:${recipient.publicKeyBase64}`,
        recipient,
      ]),
    ).values(),
  )

  return {
    ...ready,
    recipients: dedupedRecipients,
    // Our own copy is always added above, so never report ourselves.
    missingUserIds: missingUserIds.filter(id => id !== ready.user.id),
    blockedUserIds,
  }
}

export async function encryptMessageForRecipients(
  content: string,
  recipients: MessageRecipientPublicKey[],
  sender: MessageSenderContext,
): Promise<string> {
  ensureWebCrypto()
  const uniqueRecipients = Array.from(
    new Map(
      recipients.map(recipient => [
        recipient.deviceId ? `device:${recipient.userId}:${recipient.deviceId}` : `legacy:${recipient.userId}:${recipient.publicKeyBase64}`,
        recipient,
      ]),
    ).values(),
  )
  if (uniqueRecipients.length === 0) {
    throw new Error('No recipients available for encrypted message')
  }

  const aesKey = await crypto.subtle.generateKey(
    { name: 'AES-GCM', length: 256 },
    true,
    ['encrypt', 'decrypt'],
  )
  const rawAesKey = new Uint8Array(await crypto.subtle.exportKey('raw', aesKey))
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const plaintext = new TextEncoder().encode(content)
  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    aesKey,
    plaintext,
  )

  const keys = await Promise.all(
    uniqueRecipients.map(async recipient => {
      const publicKey = await crypto.subtle.importKey(
        'spki',
        base64ToArrayBuffer(recipient.publicKeyBase64),
        { name: 'RSA-OAEP', hash: 'SHA-256' },
        false,
        ['encrypt'],
      )
      const wrappedKey = await crypto.subtle.encrypt(
        { name: 'RSA-OAEP' },
        publicKey,
        rawAesKey,
      )
      return {
        user_id: recipient.userId,
        device_id: recipient.deviceId,
        wrapped_key: arrayBufferToBase64(wrappedKey),
      }
    }),
  )

  const deviceIdentity = await getOrCreateDeviceIdentity()

  const envelope: MessageEnvelope = {
    v: CURRENT_ENVELOPE_VERSION,
    alg: 'RSA-OAEP-256/AES-GCM-256',
    iv: uint8ArrayToBase64(iv),
    ciphertext: arrayBufferToBase64(ciphertext),
    keys,
    sender_user_id: sender.userId,
    sender_device_id: sender.deviceId,
    sender_identity_key: deviceIdentity.publicKeyBase64,
    sig_alg: 'Ed25519',
  }
  envelope.signature = await signEncryptedEnvelope(deviceIdentity.privateKey, serializeMessageEnvelopeForSignature(envelope))

  return utf8ToBase64(JSON.stringify(envelope))
}

export async function encryptAttachmentForRecipients(
  file: File,
  recipients: MessageRecipientPublicKey[],
  sender: MessageSenderContext,
  richMetadata?: {
    title?: string | null
    description?: string | null
    preview?: AttachmentPreviewMetadata | null
  },
): Promise<EncryptedAttachmentUpload> {
  ensureWebCrypto()
  const uniqueRecipients = Array.from(
    new Map(
      recipients.map(recipient => [
        recipient.deviceId ? `device:${recipient.userId}:${recipient.deviceId}` : `legacy:${recipient.userId}:${recipient.publicKeyBase64}`,
        recipient,
      ]),
    ).values(),
  )
  if (uniqueRecipients.length === 0) {
    throw new Error('No recipients available for encrypted attachment')
  }

  const aesKey = await crypto.subtle.generateKey(
    { name: 'AES-GCM', length: 256 },
    true,
    ['encrypt', 'decrypt'],
  )
  const rawAesKey = new Uint8Array(await crypto.subtle.exportKey('raw', aesKey))
  const fileIv = crypto.getRandomValues(new Uint8Array(12))
  const fileCiphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: fileIv },
    aesKey,
    await file.arrayBuffer(),
  )

  const metadataIv = crypto.getRandomValues(new Uint8Array(12))
  const metadataPayload = buildAttachmentMetadata(file, richMetadata)
  const metadataCiphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: metadataIv },
    aesKey,
    new TextEncoder().encode(JSON.stringify(metadataPayload)),
  )

  const keys = await Promise.all(
    uniqueRecipients.map(async recipient => {
      const publicKey = await crypto.subtle.importKey(
        'spki',
        base64ToArrayBuffer(recipient.publicKeyBase64),
        { name: 'RSA-OAEP', hash: 'SHA-256' },
        false,
        ['encrypt'],
      )
      const wrappedKey = await crypto.subtle.encrypt(
        { name: 'RSA-OAEP' },
        publicKey,
        rawAesKey,
      )
      return {
        user_id: recipient.userId,
        device_id: recipient.deviceId,
        wrapped_key: arrayBufferToBase64(wrappedKey),
      }
    }),
  )

  const deviceIdentity = await getOrCreateDeviceIdentity()

  const envelope: AttachmentEnvelope = {
    v: CURRENT_ENVELOPE_VERSION,
    alg: 'RSA-OAEP-256/AES-GCM-256',
    meta_iv: uint8ArrayToBase64(metadataIv),
    meta_ciphertext: arrayBufferToBase64(metadataCiphertext),
    keys,
    sender_user_id: sender.userId,
    sender_device_id: sender.deviceId,
    sender_identity_key: deviceIdentity.publicKeyBase64,
    sig_alg: 'Ed25519',
  }
  envelope.signature = await signEncryptedEnvelope(deviceIdentity.privateKey, serializeAttachmentEnvelopeForSignature(envelope))

  return {
    ciphertext: fileCiphertext,
    e2eeKeyCiphertext: utf8ToBase64(JSON.stringify(envelope)),
    e2eeIv: uint8ArrayToBase64(fileIv),
  }
}

/**
 * Unsigned (v1) envelopes carry no proof of who wrote them, so a malicious
 * server could forge one, and the message id that would date it is the
 * server's to choose (K-17). They are never accepted (same rule as
 * mobile/lib/core/crypto/message_e2ee.dart): an unsigned payload is
 * unreadable, like any other message this device cannot authenticate.
 */
function rejectUnsignedEnvelope(signature: string | undefined): asserts signature is string {
  if (signature) return
  track('e2ee_unsigned_envelope_rejected')
  throw new Error('Unsigned encrypted payload rejected')
}

export async function decryptMessageCiphertext(
  userId: string,
  ciphertextBase64: string,
  senderUserId?: string,
  deviceId?: string,
  /** Server id of the message (not used by v2 reads). */
  _messageId?: string,
): Promise<string> {
  ensureWebCrypto()

  const envelope = parseEnvelope(ciphertextBase64)
  await verifySignedMessageEnvelope(envelope, senderUserId)
  const aesKey = await unwrapEnvelopeKey(
    userId,
    resolveDeviceId(userId, deviceId),
    envelope.keys,
    'Encrypted messages are unavailable on this device until you restore your E2EE key',
  )
  const plaintext = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: base64ToUint8Array(envelope.iv) },
    aesKey,
    base64ToArrayBuffer(envelope.ciphertext),
  )

  return new TextDecoder().decode(plaintext)
}

/**
 * Decrypt an envelope that MUST be signed by `senderUserId`'s device. Used
 * where an unsigned (v1) envelope would let a relay substitute its own
 * payload — e.g. server-voice room keys, which a compromised server could
 * otherwise generate and hand out itself.
 */
export async function decryptSignedMessageCiphertext(
  userId: string,
  ciphertextBase64: string,
  senderUserId: string,
  deviceId?: string,
  senderDeviceId?: string,
): Promise<string> {
  const envelope = parseEnvelope(ciphertextBase64)
  if (!envelope.signature) {
    throw new Error('Unsigned envelope rejected')
  }
  // The sender device is covered by the signature checked below.
  if (senderDeviceId !== undefined && envelope.sender_device_id !== senderDeviceId) {
    throw new Error('Envelope signed by another device')
  }
  return decryptMessageCiphertext(userId, ciphertextBase64, senderUserId, deviceId)
}

/**
 * History sharing, sender side: the per-message AES key of a message this
 * device can read (after checking the author's signature), base64. Sharing the
 * key — not the text — lets the recipient verify the original, signed
 * ciphertext from the server instead of trusting the sharer.
 */
export async function exportMessageContentKey(
  userId: string,
  ciphertextBase64: string,
  senderUserId?: string,
  deviceId?: string,
): Promise<string> {
  ensureWebCrypto()
  const envelope = parseEnvelope(ciphertextBase64)
  await verifySignedMessageEnvelope(envelope, senderUserId)
  const rawKey = await unwrapEnvelopeRawKey(
    userId,
    resolveDeviceId(userId, deviceId),
    envelope.keys,
    'Encrypted messages are unavailable on this device until you restore your E2EE key',
  )
  return arrayBufferToBase64(rawKey)
}

/**
 * History sharing, recipient side: decrypt an original message (as stored on
 * the server) with a key someone shared. The author's Ed25519 signature over
 * the envelope is verified first and AES-GCM authenticates the ciphertext, so
 * a forged or altered message fails here.
 */
export async function decryptMessageWithSharedKey(
  ciphertextBase64: string,
  keyBase64: string,
  senderUserId: string,
): Promise<string> {
  ensureWebCrypto()
  const envelope = parseEnvelope(ciphertextBase64)
  if (!envelope.signature) {
    throw new Error('Shared history requires signed messages')
  }
  await verifySignedMessageEnvelope(envelope, senderUserId)
  const rawKey = base64ToArrayBuffer(keyBase64)
  if (rawKey.byteLength !== 32) throw new Error('Invalid shared message key')
  const plaintext = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: base64ToUint8Array(envelope.iv) },
    await importAesKey(rawKey),
    base64ToArrayBuffer(envelope.ciphertext),
  )
  return new TextDecoder().decode(plaintext)
}

export async function decryptAttachmentMetadata(
  userId: string,
  keyCiphertextBase64: string,
  senderUserId?: string,
  deviceId?: string,
  /** Server id of the attachment (not used by v2 reads). */
  _attachmentId?: string,
): Promise<EncryptedAttachmentMetadata> {
  const { aesKey, envelope } = await unwrapAttachmentKey(userId, keyCiphertextBase64, senderUserId, deviceId)
  const metadataPlaintext = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: base64ToUint8Array(envelope.meta_iv) },
    aesKey,
    base64ToArrayBuffer(envelope.meta_ciphertext),
  )
  return normalizeAttachmentMetadata(JSON.parse(new TextDecoder().decode(metadataPlaintext)) as Partial<EncryptedAttachmentMetadata>)
}

export async function decryptAttachmentBlob(
  userId: string,
  keyCiphertextBase64: string,
  ivBase64: string,
  ciphertext: ArrayBuffer,
  senderUserId?: string,
  deviceId?: string,
  /** Server id of the attachment (not used by v2 reads). */
  _attachmentId?: string,
): Promise<{ blob: Blob; metadata: EncryptedAttachmentMetadata }> {
  const { aesKey, envelope } = await unwrapAttachmentKey(userId, keyCiphertextBase64, senderUserId, deviceId)
  const metadataPlaintext = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: base64ToUint8Array(envelope.meta_iv) },
    aesKey,
    base64ToArrayBuffer(envelope.meta_ciphertext),
  )
  const metadata = normalizeAttachmentMetadata(JSON.parse(new TextDecoder().decode(metadataPlaintext)) as Partial<EncryptedAttachmentMetadata>)
  const plaintext = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: base64ToUint8Array(ivBase64) },
    aesKey,
    ciphertext,
  )
  return {
    blob: new Blob([plaintext], { type: inertBlobType(metadata.contentType, metadata.filename) }),
    metadata,
  }
}

function parseEnvelope(ciphertextBase64: string): MessageEnvelope {
  const raw = base64ToUtf8(ciphertextBase64)
  const parsed = JSON.parse(raw) as Partial<MessageEnvelope>
  if (
    (parsed.v !== 1 && parsed.v !== 2)
    || parsed.alg !== 'RSA-OAEP-256/AES-GCM-256'
    || typeof parsed.iv !== 'string'
    || typeof parsed.ciphertext !== 'string'
    || !Array.isArray(parsed.keys)
  ) {
    throw new Error('Unsupported encrypted message format')
  }
  return parsed as MessageEnvelope
}

function parseAttachmentEnvelope(keyCiphertextBase64: string): AttachmentEnvelope {
  const raw = base64ToUtf8(keyCiphertextBase64)
  const parsed = JSON.parse(raw) as Partial<AttachmentEnvelope>
  if (
    (parsed.v !== 1 && parsed.v !== 2)
    || parsed.alg !== 'RSA-OAEP-256/AES-GCM-256'
    || typeof parsed.meta_iv !== 'string'
    || typeof parsed.meta_ciphertext !== 'string'
    || !Array.isArray(parsed.keys)
  ) {
    throw new Error('Unsupported encrypted attachment format')
  }
  return parsed as AttachmentEnvelope
}

function serializeMessageEnvelopeForSignature(envelope: Omit<MessageEnvelope, 'signature'>) {
  return JSON.stringify({
    v: envelope.v,
    alg: envelope.alg,
    iv: envelope.iv,
    ciphertext: envelope.ciphertext,
    keys: envelope.keys,
    sender_user_id: envelope.sender_user_id,
    sender_device_id: envelope.sender_device_id,
    sender_identity_key: envelope.sender_identity_key,
    sig_alg: envelope.sig_alg,
  })
}

function serializeAttachmentEnvelopeForSignature(envelope: Omit<AttachmentEnvelope, 'signature'>) {
  return JSON.stringify({
    v: envelope.v,
    alg: envelope.alg,
    meta_iv: envelope.meta_iv,
    meta_ciphertext: envelope.meta_ciphertext,
    keys: envelope.keys,
    sender_user_id: envelope.sender_user_id,
    sender_device_id: envelope.sender_device_id,
    sender_identity_key: envelope.sender_identity_key,
    sig_alg: envelope.sig_alg,
  })
}

async function signEncryptedEnvelope(privateKey: CryptoKey, payload: string) {
  const signature = await crypto.subtle.sign(
    'Ed25519',
    privateKey,
    new TextEncoder().encode(payload),
  )
  return arrayBufferToBase64(signature)
}

async function verifyEnvelopeSignature(identityKeyBase64: string, payload: string, signatureBase64: string) {
  const publicKey = await crypto.subtle.importKey(
    'raw',
    base64ToArrayBuffer(identityKeyBase64),
    'Ed25519',
    false,
    ['verify'],
  )
  const ok = await crypto.subtle.verify(
    'Ed25519',
    publicKey,
    base64ToArrayBuffer(signatureBase64),
    new TextEncoder().encode(payload),
  )
  if (!ok) {
    throw new Error('Encrypted payload sender verification failed')
  }
}

async function loadSenderIdentityKey(userId: string, deviceId: string) {
  const cachedByUser = recipientIdentityKeyCache.get(userId)
  if (cachedByUser?.has(deviceId)) {
    return cachedByUser.get(deviceId) ?? null
  }

  const rows = await fetchMessageRecipientKeys(userId)
  const nextMap = cachedByUser ?? new Map<string, string>()
  for (const row of rows) {
    if (row.device_id && row.identity_key) {
      nextMap.set(row.device_id, row.identity_key)
    }
  }
  recipientIdentityKeyCache.set(userId, nextMap)
  return nextMap.get(deviceId) ?? null
}

async function verifySenderBinding(
  senderUserId: string | undefined,
  envelopeUserId: string,
  envelopeDeviceId: string,
  envelopeIdentityKey: string,
  /** The envelope's signature: names this exact content. */
  contentSignature: string,
  /** A live statement (call offer): never accepted from an unlisted device. */
  live = false,
) {
  if (senderUserId && senderUserId !== envelopeUserId) {
    throw new Error('Encrypted payload sender does not match the message author')
  }

  // This very device: only with its own key. The server knows both ids and
  // could pair them with a key of its own; that is refused outright, never
  // judged as another device would be.
  const viewer = e2eeViewer()
  if (envelopeUserId === viewer && envelopeDeviceId === getStoredDeviceId(viewer)) {
    if (!isOwnIdentityKey(envelopeIdentityKey)) {
      throw new Error('Encrypted payload claims this device with another key')
    }
    return
  }

  // Whose device it is: the recipient rule applied to the sender
  // (recipientPolicy.ts `senderVerdict`). A device the server added under
  // the user is refused even with a valid signature of its own. Evaluated
  // and committed against one trust generation (e2ee/stableTrust.ts): a
  // change meanwhile (here or in another tab) discards the verdict; the
  // writes are compare-and-set under the trust commit lock, and everything
  // the decision depends on (pin, listed key, identity) is read inside.
  const pinSlot = senderIdentityPinKey(envelopeUserId, envelopeDeviceId)
  const contentSlot = await acceptedContentKey(contentSignature)
  type Outcome = 'accept' | 'history' | 'wait' | 'reject' | 'pin_mismatch' | 'listed_mismatch' | 'unlisted'
  const outcome = await decideAtStableTrust<Outcome>(currentTrustGeneration, async () => {
    // The first identity key accepted for a (user, device) pair is
    // remembered; a later mismatch means the device's signing key changed
    // under us (possible operator-injected impersonation): refused outright.
    const pinned = await getPinnedSenderIdentityKey(envelopeUserId, envelopeDeviceId)
    if (pinned && pinned !== envelopeIdentityKey) return { result: 'pin_mismatch' }
    // The server-advertised identity key must agree too; a device it no
    // longer lists has none (null).
    const knownIdentityKey = await loadSenderIdentityKey(envelopeUserId, envelopeDeviceId).catch(() => undefined)
    if (knownIdentityKey && knownIdentityKey !== envelopeIdentityKey) return { result: 'listed_mismatch' }
    const recorded = Boolean(await getBrowserStoredValue<boolean>(contentSlot))
    const verdict = await senderVerdictFor(viewer, envelopeUserId, envelopeDeviceId, envelopeIdentityKey, {
      listed: knownIdentityKey !== null,
      pin: pinned ? 'same' : 'none',
    })
    if (verdict === 'history') {
      // No longer listed: what was accepted from it before stays readable,
      // nothing new, and no live statement (a call offer) at all.
      return { result: recorded && !live ? 'history' : 'unlisted' }
    }
    if (verdict !== 'accept') return { result: verdict }
    // Pinned only once accepted (a device refused today is not let in later
    // as "accepted before"), and the content recorded for when it is gone.
    const writes: Array<[string, string | boolean]> = []
    if (!pinned) writes.push([pinSlot, envelopeIdentityKey])
    if (!recorded && !live) writes.push([contentSlot, true])
    return {
      result: 'accept',
      commit: async () => {
        // Compare-and-set: still what this attempt read.
        if ((await getPinnedSenderIdentityKey(envelopeUserId, envelopeDeviceId)) !== pinned) return false
        for (const [slot, value] of writes) await setBrowserStoredValue(slot, value)
        return true
      },
      rollback: async () => {
        // Only our own writes: a value set since by someone else stays.
        if (!pinned && (await getBrowserStoredValue<string>(pinSlot)) === envelopeIdentityKey) {
          await removeBrowserStoredValue(pinSlot)
        }
        if (!recorded && !live) await removeBrowserStoredValue(contentSlot)
      },
    }
  }, 'wait', { lock: withTrustCommitLock })
  switch (outcome) {
    case 'accept':
    case 'history':
      return
    case 'wait':
      throw new SenderPendingError()
    case 'pin_mismatch':
      throw new Error('Encrypted payload sender identity does not match the pinned device key')
    case 'listed_mismatch':
      throw new Error('Encrypted payload sender identity does not match the registered device')
    case 'unlisted':
      throw new Error('Encrypted payload sender is no longer listed by its owner')
    case 'reject':
      throw new Error('Encrypted payload sender is not a device approved by its owner')
  }
}

/**
 * Sign `statement` (e.g. a call offer, e2ee/voiceKeyRules.ts
 * `callSdpStatement`) as this device, with its v2 identity key. Null when
 * this browser has no device registered for `userId`.
 */
export async function deviceStatementSigner(userId: string): Promise<{
  deviceId: string
  identityKey: string
  sign: (statement: string) => Promise<string>
} | null> {
  const deviceId = getStoredDeviceId(userId)
  if (!deviceId) return null
  const identity = await getOrCreateDeviceIdentity()
  return {
    deviceId,
    identityKey: identity.publicKeyBase64,
    sign: statement => signEncryptedEnvelope(identity.privateKey, statement),
  }
}

/**
 * Check that `statement` was signed with `identityKey` by `senderUserId`'s
 * device `senderDeviceId`, and that this device is one its user approved:
 * the same sender rule as for messages (listed key, pins, cross-signing;
 * an unlisted device signs nothing new). Throws otherwise —
 * `SenderPendingError` while trust cannot be judged yet.
 */
export async function verifyDeviceStatement(
  senderUserId: string,
  senderDeviceId: string,
  identityKey: string,
  statement: string,
  signature: string,
): Promise<void> {
  ensureWebCrypto()
  await verifyEnvelopeSignature(identityKey, statement, signature)
  await verifySenderBinding(senderUserId, senderUserId, senderDeviceId, identityKey, signature, true)
}

async function verifySignedMessageEnvelope(envelope: MessageEnvelope, senderUserId?: string) {
  rejectUnsignedEnvelope(envelope.signature)
  if (
    envelope.sig_alg !== 'Ed25519'
    || !envelope.sender_user_id
    || !envelope.sender_device_id
    || !envelope.sender_identity_key
  ) {
    throw new Error('Encrypted payload signature metadata is invalid')
  }

  await verifyEnvelopeSignature(
    envelope.sender_identity_key,
    serializeMessageEnvelopeForSignature(envelope),
    envelope.signature,
  )
  await verifySenderBinding(
    senderUserId,
    envelope.sender_user_id,
    envelope.sender_device_id,
    envelope.sender_identity_key,
    envelope.signature,
  )
}

async function verifySignedAttachmentEnvelope(envelope: AttachmentEnvelope, senderUserId?: string) {
  rejectUnsignedEnvelope(envelope.signature)
  if (
    envelope.sig_alg !== 'Ed25519'
    || !envelope.sender_user_id
    || !envelope.sender_device_id
    || !envelope.sender_identity_key
  ) {
    throw new Error('Encrypted attachment sender signature metadata is invalid')
  }

  await verifyEnvelopeSignature(
    envelope.sender_identity_key,
    serializeAttachmentEnvelopeForSignature(envelope),
    envelope.signature,
  )
  await verifySenderBinding(
    senderUserId,
    envelope.sender_user_id,
    envelope.sender_device_id,
    envelope.sender_identity_key,
    envelope.signature,
  )
}

async function unwrapAttachmentKey(
  userId: string,
  keyCiphertextBase64: string,
  senderUserId?: string,
  deviceId?: string,
) {
  ensureWebCrypto()
  const envelope = parseAttachmentEnvelope(keyCiphertextBase64)
  await verifySignedAttachmentEnvelope(envelope, senderUserId)
  const aesKey = await unwrapEnvelopeKey(
    userId,
    resolveDeviceId(userId, deviceId),
    envelope.keys,
    'Encrypted attachments are unavailable on this device until you restore your E2EE key',
  )
  return { aesKey, envelope }
}

async function unwrapEnvelopeKey(
  userId: string,
  deviceId: string | undefined,
  keys: MessageEnvelopeRecipientKey[],
  missingIdentityMessage: string,
) {
  return importAesKey(await unwrapEnvelopeRawKey(userId, deviceId, keys, missingIdentityMessage))
}

async function unwrapEnvelopeRawKey(
  userId: string,
  deviceId: string | undefined,
  keys: MessageEnvelopeRecipientKey[],
  missingIdentityMessage: string,
): Promise<ArrayBuffer> {
  const exactDeviceIdentity = deviceId ? await getExactStoredMessageIdentity(userId, deviceId) : null
  const legacyIdentity = await getExactStoredMessageIdentity(userId)

  const deviceWrappedKey = deviceId
    ? keys.find(entry => entry.user_id === userId && entry.device_id === deviceId)?.wrapped_key
    : undefined
  const legacyWrappedKey = keys.find(entry => entry.user_id === userId && !entry.device_id)?.wrapped_key

  if (deviceWrappedKey && exactDeviceIdentity) {
    return unwrapKeyWithIdentity(exactDeviceIdentity, deviceWrappedKey)
  }

  if (legacyWrappedKey && legacyIdentity) {
    return unwrapKeyWithIdentity(legacyIdentity, legacyWrappedKey)
  }

  if ((deviceWrappedKey && !exactDeviceIdentity) || (legacyWrappedKey && !legacyIdentity)) {
    throw new Error(missingIdentityMessage)
  }

  throw new Error('This encrypted payload was not addressed to the current account')
}

async function unwrapKeyWithIdentity(identity: StoredMessageIdentity, wrappedKeyBase64: string) {
  return crypto.subtle.decrypt(
    { name: 'RSA-OAEP' },
    identity.privateKey,
    base64ToArrayBuffer(wrappedKeyBase64),
  )
}

async function importAesKey(rawKey: ArrayBuffer) {
  return crypto.subtle.importKey(
    'raw',
    rawKey,
    { name: 'AES-GCM' },
    false,
    ['decrypt'],
  )
}

/** Metadata of an attachment about to be encrypted. Shared with the v3 path
 *  (lib/e2ee/attachments.ts) so both versions apply the same limits. */
export function buildAttachmentMetadata(
  file: File,
  richMetadata?: {
    title?: string | null
    description?: string | null
    preview?: AttachmentPreviewMetadata | null
  },
): EncryptedAttachmentMetadata {
  return {
    filename: file.name,
    contentType: file.type || 'application/octet-stream',
    size: file.size,
    title: normalizeAttachmentMetadataText(richMetadata?.title, 256),
    description: normalizeAttachmentMetadataText(richMetadata?.description, 1024, true),
    ...normalizeAttachmentPreview(richMetadata?.preview ?? {}),
  }
}

/** Decrypted metadata from either version, sanitised. */
export function parseAttachmentMetadata(raw: unknown): EncryptedAttachmentMetadata {
  return normalizeAttachmentMetadata(raw && typeof raw === 'object' ? raw as Partial<EncryptedAttachmentMetadata> : {})
}

function normalizeAttachmentMetadata(metadata: Partial<EncryptedAttachmentMetadata>): EncryptedAttachmentMetadata {
  return {
    filename: typeof metadata.filename === 'string' && metadata.filename.trim()
      ? metadata.filename
      : 'encrypted-attachment',
    contentType: typeof metadata.contentType === 'string' && metadata.contentType.trim()
      ? metadata.contentType
      : 'application/octet-stream',
    size: typeof metadata.size === 'number' && Number.isFinite(metadata.size) && metadata.size >= 0
      ? metadata.size
      : 0,
    title: normalizeAttachmentMetadataText(metadata.title, 256),
    description: normalizeAttachmentMetadataText(metadata.description, 1024, true),
    ...normalizeAttachmentPreview(metadata),
  }
}

function positiveIntOrUndefined(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isFinite(value) && value > 0 ? Math.round(value) : undefined
}

function normalizeAttachmentPreview(preview: AttachmentPreviewMetadata): AttachmentPreviewMetadata {
  const thumbnail = typeof preview.thumbnail === 'string'
    && preview.thumbnail.length > 0
    && preview.thumbnail.length <= MAX_ATTACHMENT_THUMBNAIL_BASE64_LENGTH
    && /^[A-Za-z0-9+/]+={0,2}$/.test(preview.thumbnail)
    ? preview.thumbnail
    : undefined
  const result: AttachmentPreviewMetadata = {}
  if (thumbnail) result.thumbnail = thumbnail
  const width = positiveIntOrUndefined(preview.width)
  const height = positiveIntOrUndefined(preview.height)
  const durationMs = positiveIntOrUndefined(preview.durationMs)
  if (width) result.width = width
  if (height) result.height = height
  if (durationMs) result.durationMs = durationMs
  return result
}

function normalizeAttachmentMetadataText(value: unknown, maxLength: number, preserveLineBreaks = false) {
  if (typeof value !== 'string') return undefined
  const normalized = preserveLineBreaks
    ? value
      .replace(/\r/g, '')
      .split('\n')
      .map(line => line.trimEnd())
      .join('\n')
      .trim()
    : value
      .trim()
      .split(/\s+/)
      .join(' ')
  if (!normalized) return undefined
  const truncated = normalized.slice(0, maxLength).trim()
  return truncated || undefined
}

function resolveDeviceId(userId: string, explicitDeviceId?: string) {
  return explicitDeviceId?.trim() || getStoredDeviceId(userId) || undefined
}

function ensureWebCrypto() {
  if (!crypto?.subtle) {
    throw new Error('WebCrypto is not available in this browser')
  }
}

function uint8ArrayToBase64(value: Uint8Array) {
  let binary = ''
  for (const item of value) {
    binary += String.fromCharCode(item)
  }
  return btoa(binary)
}

function arrayBufferToBase64(value: ArrayBuffer) {
  return uint8ArrayToBase64(new Uint8Array(value))
}

function base64ToArrayBuffer(value: string): ArrayBuffer {
  const binary = atob(value)
  const bytes = new Uint8Array(binary.length)
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index)
  }
  return bytes.buffer
}

function base64ToUint8Array(value: string) {
  return new Uint8Array(base64ToArrayBuffer(value))
}

function utf8ToBase64(value: string) {
  return uint8ArrayToBase64(new TextEncoder().encode(value))
}

function base64ToUtf8(value: string) {
  return new TextDecoder().decode(base64ToArrayBuffer(value))
}
