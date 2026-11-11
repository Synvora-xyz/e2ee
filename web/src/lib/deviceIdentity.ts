import {
  exportStoredPrivateKeyForBackup,
  getStoredPrivateKey,
  migrateLegacyPrivateKeyMaterial,
  removeStoredPrivateKeyMaterial,
  storePrivateKeyMaterial,
} from './browserKeyVault'
import { isTauriRuntime } from './runtime'

const IDENTITY_PUBLIC_KEY_STORAGE = 'synvora_e2ee_identity_public_key_b64'
const LEGACY_IDENTITY_PRIVATE_KEY_STORAGE = 'synvora_e2ee_identity_private_key_pkcs8_b64'
const IDENTITY_PRIVATE_KEY_STORAGE = 'synvora_e2ee_identity_private_key_runtime_v2'
const IDENTITY_PRIVATE_KEY_RECOVERY_STORAGE = 'synvora_e2ee_identity_private_key_recovery_v2'
const DEVICE_ID_STORAGE_PREFIX = 'synvora_e2ee_device_id:'

export interface DeviceIdentityMaterial {
  publicKeyBase64: string
  privateKey: CryptoKey
}

export async function migrateLegacyDeviceIdentityStorage() {
  await migrateLegacyPrivateKeyMaterial(
    LEGACY_IDENTITY_PRIVATE_KEY_STORAGE,
    IDENTITY_PRIVATE_KEY_STORAGE,
    IDENTITY_PRIVATE_KEY_RECOVERY_STORAGE,
    'Ed25519',
  )
}

export async function getStoredDeviceIdentity(): Promise<DeviceIdentityMaterial | null> {
  await migrateLegacyDeviceIdentityStorage()
  const publicKeyBase64 = localStorage.getItem(IDENTITY_PUBLIC_KEY_STORAGE)
  const privateKey = await getStoredPrivateKey(IDENTITY_PRIVATE_KEY_STORAGE)
  if (!publicKeyBase64 || !privateKey) {
    return null
  }
  return {
    publicKeyBase64,
    privateKey,
  }
}

// Keys this browser's identity had before a rotation or a restore: its own
// older messages are still signed by them.
const PREVIOUS_IDENTITY_PUBLIC_KEYS_STORAGE = 'synvora_e2ee_identity_previous_public_keys'
const MAX_PREVIOUS_IDENTITY_KEYS = 16

function previousIdentityPublicKeys(): string[] {
  try {
    const parsed = JSON.parse(localStorage.getItem(PREVIOUS_IDENTITY_PUBLIC_KEYS_STORAGE) ?? '[]') as unknown
    return Array.isArray(parsed) ? parsed.filter((key): key is string => typeof key === 'string') : []
  } catch {
    return []
  }
}

/** Replace this browser's identity public key, remembering the old one. */
function setIdentityPublicKey(next: string): void {
  const current = localStorage.getItem(IDENTITY_PUBLIC_KEY_STORAGE)
  if (current && current !== next) {
    const previous = [current, ...previousIdentityPublicKeys().filter(key => key !== current && key !== next)]
    localStorage.setItem(PREVIOUS_IDENTITY_PUBLIC_KEYS_STORAGE, JSON.stringify(previous.slice(0, MAX_PREVIOUS_IDENTITY_KEYS)))
  }
  localStorage.setItem(IDENTITY_PUBLIC_KEY_STORAGE, next)
}

/**
 * Whether `identityKey` is (or was) this browser's own device identity key:
 * content claiming this device is accepted only with one of them.
 */
export function isOwnIdentityKey(identityKey: string): boolean {
  return identityKey === localStorage.getItem(IDENTITY_PUBLIC_KEY_STORAGE)
    || previousIdentityPublicKeys().includes(identityKey)
}

export function getStoredDeviceId(userId: string): string | null {
  return localStorage.getItem(`${DEVICE_ID_STORAGE_PREFIX}${userId}`)
}

export function setStoredDeviceId(userId: string, deviceId: string) {
  localStorage.setItem(`${DEVICE_ID_STORAGE_PREFIX}${userId}`, deviceId)
}

export function clearStoredDeviceId(userId: string) {
  localStorage.removeItem(`${DEVICE_ID_STORAGE_PREFIX}${userId}`)
}

/** Accounts that registered a device on this browser. */
export function storedDeviceAccounts(): string[] {
  const accounts: string[] = []
  for (let index = 0; index < localStorage.length; index += 1) {
    const key = localStorage.key(index)
    if (key?.startsWith(DEVICE_ID_STORAGE_PREFIX)) accounts.push(key.slice(DEVICE_ID_STORAGE_PREFIX.length))
  }
  return accounts
}

function describeUserAgent(ua: string): string | null {
  const os = /Windows/.test(ua) ? 'Windows'
    : /iPhone|iPad|iPod/.test(ua) ? 'iOS'
    : /Android/.test(ua) ? 'Android'
    : /Mac OS X|Macintosh/.test(ua) ? 'macOS'
    : /CrOS/.test(ua) ? 'ChromeOS'
    : /Linux/.test(ua) ? 'Linux'
    : null
  // Order matters: Edge and Opera also say "Chrome", and Chrome says "Safari".
  const browser = /Tauri/.test(ua) ? 'Synvora Desktop'
    : /Edg(e|A|iOS)?\//.test(ua) ? 'Edge'
    : /OPR\/|Opera/.test(ua) ? 'Opera'
    : /Firefox\/|FxiOS/.test(ua) ? 'Firefox'
    : /Chrome\/|CriOS/.test(ua) ? 'Chrome'
    : /Safari\//.test(ua) ? 'Safari'
    : null
  if (browser && os) return `${browser} · ${os}`
  return browser ?? os
}

/**
 * Device names are shown to people (device list, "new device" warning), so a
 * browser registers as "Chrome · macOS", never as its raw user-agent string.
 */
export function buildBrowserDeviceName(): string {
  const ua = navigator.userAgent || ''
  const name = isTauriRuntime()
    ? describeUserAgent(`Tauri ${ua}`)
    : describeUserAgent(ua)
  return (name ?? 'Web browser').slice(0, 120)
}

/** Devices registered before readable names carry a raw user agent: tidy it for display. */
export function readableDeviceName(name: string): string {
  if (!/Mozilla\/|AppleWebKit|Gecko\//.test(name)) return name
  return describeUserAgent(name) ?? name
}

let identityInFlight: Promise<DeviceIdentityMaterial> | null = null

/**
 * Single-flight: at sign-up several callers (message keys, web push, v3) ask
 * for the identity at once. Each used to find no key and generate its own, so
 * two devices were registered and the stored device id could end up paired
 * with the other one's key: everything this device then signed failed
 * verification and its messages were hidden as undecryptable, for everyone.
 */
export function getOrCreateDeviceIdentity(): Promise<DeviceIdentityMaterial> {
  if (!identityInFlight) {
    identityInFlight = loadOrCreateDeviceIdentity().finally(() => {
      identityInFlight = null
    })
  }
  return identityInFlight
}

async function loadOrCreateDeviceIdentity(): Promise<DeviceIdentityMaterial> {
  await migrateLegacyDeviceIdentityStorage()
  const existingPublic = localStorage.getItem(IDENTITY_PUBLIC_KEY_STORAGE)
  const existingPrivate = await getStoredPrivateKey(IDENTITY_PRIVATE_KEY_STORAGE)
  if (existingPublic && existingPrivate) {
    return {
      publicKeyBase64: existingPublic,
      privateKey: existingPrivate,
    }
  }

  if (!crypto?.subtle) {
    throw new Error('WebCrypto is not available in this browser')
  }

  const pair = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']) as CryptoKeyPair
  const publicRaw = await crypto.subtle.exportKey('raw', pair.publicKey)
  const privatePkcs8 = await crypto.subtle.exportKey('pkcs8', pair.privateKey)
  const publicKeyBase64 = arrayBufferToBase64(publicRaw)
  const privateKey = await storePrivateKeyMaterial(
    IDENTITY_PRIVATE_KEY_STORAGE,
    IDENTITY_PRIVATE_KEY_RECOVERY_STORAGE,
    arrayBufferToBase64(privatePkcs8),
    'Ed25519',
  )

  localStorage.setItem(IDENTITY_PUBLIC_KEY_STORAGE, publicKeyBase64)

  return {
    publicKeyBase64,
    privateKey,
  }
}

export async function rotateDeviceIdentity(): Promise<DeviceIdentityMaterial> {
  if (!crypto?.subtle) {
    throw new Error('WebCrypto is not available in this browser')
  }
  const pair = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']) as CryptoKeyPair
  const publicRaw = await crypto.subtle.exportKey('raw', pair.publicKey)
  const privatePkcs8 = await crypto.subtle.exportKey('pkcs8', pair.privateKey)
  const publicKeyBase64 = arrayBufferToBase64(publicRaw)
  const privateKey = await storePrivateKeyMaterial(
    IDENTITY_PRIVATE_KEY_STORAGE,
    IDENTITY_PRIVATE_KEY_RECOVERY_STORAGE,
    arrayBufferToBase64(privatePkcs8),
    'Ed25519',
  )
  setIdentityPublicKey(publicKeyBase64)
  return {
    publicKeyBase64,
    privateKey,
  }
}

export async function signDeviceChallenge(challengeBase64: string): Promise<string> {
  await migrateLegacyDeviceIdentityStorage()
  const privateKey = await getStoredPrivateKey(IDENTITY_PRIVATE_KEY_STORAGE)
  if (!privateKey) {
    throw new Error('No local device private key found')
  }

  const signature = await crypto.subtle.sign(
    'Ed25519',
    privateKey,
    base64ToArrayBuffer(challengeBase64),
  )
  return arrayBufferToBase64(signature)
}

export async function exportIdentityStateForBackup(userId: string) {
  await migrateLegacyDeviceIdentityStorage()
  return {
    public_key_b64: localStorage.getItem(IDENTITY_PUBLIC_KEY_STORAGE),
    private_key_pkcs8_b64: await exportStoredPrivateKeyForBackup(IDENTITY_PRIVATE_KEY_RECOVERY_STORAGE),
    device_id: getStoredDeviceId(userId),
  }
}

export async function importIdentityStateFromBackup(userId: string, payload: {
  public_key_b64?: string
  private_key_pkcs8_b64?: string
  device_id?: string
}) {
  if (payload.public_key_b64) {
    setIdentityPublicKey(payload.public_key_b64)
  }
  if (payload.private_key_pkcs8_b64) {
    await storePrivateKeyMaterial(
      IDENTITY_PRIVATE_KEY_STORAGE,
      IDENTITY_PRIVATE_KEY_RECOVERY_STORAGE,
      payload.private_key_pkcs8_b64,
      'Ed25519',
    )
  } else {
    await removeStoredPrivateKeyMaterial(
      IDENTITY_PRIVATE_KEY_STORAGE,
      IDENTITY_PRIVATE_KEY_RECOVERY_STORAGE,
    )
  }
  if (payload.device_id) {
    setStoredDeviceId(userId, payload.device_id)
  }
}

function arrayBufferToBase64(value: ArrayBuffer): string {
  const bytes = new Uint8Array(value)
  let binary = ''
  for (const item of bytes) {
    binary += String.fromCharCode(item)
  }
  return btoa(binary)
}

function base64ToArrayBuffer(value: string): ArrayBuffer {
  const binary = atob(value)
  const bytes = new Uint8Array(binary.length)
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index)
  }
  return bytes.buffer
}
