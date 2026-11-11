import {
  getBrowserStoredValue,
  removeBrowserStoredValue,
  setBrowserStoredValue,
} from './browserSecretStore'

type PrivateKeyAlgorithm = 'Ed25519' | 'RSA-OAEP-256'

interface SealedPrivateKeyPayload {
  v: 1
  alg: 'AES-GCM-256'
  format: 'pkcs8-base64'
  iv: string
  ciphertext: string
}

const LOCAL_WRAP_KEY_STORAGE = 'synvora_local_private_key_wrap_key:v1'

function ensureWebCrypto() {
  if (!crypto?.subtle) {
    throw new Error('WebCrypto is not available in this browser')
  }
}

function isCryptoKey(value: unknown): value is CryptoKey {
  return typeof CryptoKey !== 'undefined' && value instanceof CryptoKey
}

function toArrayBuffer(value: Uint8Array): ArrayBuffer {
  return value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength) as ArrayBuffer
}

function arrayBufferToBase64(value: ArrayBuffer): string {
  const bytes = new Uint8Array(value)
  let binary = ''
  for (const byte of bytes) {
    binary += String.fromCharCode(byte)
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

async function importPrivateKey(
  pkcs8Base64: string,
  algorithm: PrivateKeyAlgorithm,
): Promise<CryptoKey> {
  if (algorithm === 'Ed25519') {
    return crypto.subtle.importKey(
      'pkcs8',
      base64ToArrayBuffer(pkcs8Base64),
      'Ed25519',
      false,
      ['sign'],
    )
  }

  return crypto.subtle.importKey(
    'pkcs8',
    base64ToArrayBuffer(pkcs8Base64),
    { name: 'RSA-OAEP', hash: 'SHA-256' },
    false,
    ['decrypt'],
  )
}

async function getOrCreateLocalWrapKey(): Promise<CryptoKey> {
  const existing = await getBrowserStoredValue<unknown>(LOCAL_WRAP_KEY_STORAGE)
  if (isCryptoKey(existing)) {
    return existing
  }

  const key = await crypto.subtle.generateKey(
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  )
  await setBrowserStoredValue(LOCAL_WRAP_KEY_STORAGE, key)
  return key
}

async function sealPkcs8Base64(pkcs8Base64: string): Promise<SealedPrivateKeyPayload> {
  const wrapKey = await getOrCreateLocalWrapKey()
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    wrapKey,
    new TextEncoder().encode(pkcs8Base64),
  )

  return {
    v: 1,
    alg: 'AES-GCM-256',
    format: 'pkcs8-base64',
    iv: arrayBufferToBase64(toArrayBuffer(iv)),
    ciphertext: arrayBufferToBase64(ciphertext),
  }
}

function isSealedPrivateKeyPayload(value: unknown): value is SealedPrivateKeyPayload {
  if (!value || typeof value !== 'object') return false
  const payload = value as Partial<SealedPrivateKeyPayload>
  return payload.v === 1
    && payload.alg === 'AES-GCM-256'
    && payload.format === 'pkcs8-base64'
    && typeof payload.iv === 'string'
    && typeof payload.ciphertext === 'string'
}

async function unsealPkcs8Base64(payload: SealedPrivateKeyPayload): Promise<string> {
  const wrapKey = await getOrCreateLocalWrapKey()
  const plaintext = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: new Uint8Array(base64ToArrayBuffer(payload.iv)) },
    wrapKey,
    base64ToArrayBuffer(payload.ciphertext),
  )
  return new TextDecoder().decode(plaintext)
}

export async function getStoredPrivateKey(runtimeStorageKey: string): Promise<CryptoKey | null> {
  ensureWebCrypto()
  const value = await getBrowserStoredValue<unknown>(runtimeStorageKey)
  return isCryptoKey(value) ? value : null
}

export async function storePrivateKeyMaterial(
  runtimeStorageKey: string,
  recoveryStorageKey: string,
  pkcs8Base64: string,
  algorithm: PrivateKeyAlgorithm,
): Promise<CryptoKey> {
  ensureWebCrypto()
  const privateKey = await importPrivateKey(pkcs8Base64, algorithm)
  const sealed = await sealPkcs8Base64(pkcs8Base64)
  await setBrowserStoredValue(runtimeStorageKey, privateKey)
  await setBrowserStoredValue(recoveryStorageKey, sealed)
  return privateKey
}

export async function exportStoredPrivateKeyForBackup(recoveryStorageKey: string): Promise<string | null> {
  ensureWebCrypto()
  const payload = await getBrowserStoredValue<unknown>(recoveryStorageKey)
  if (!isSealedPrivateKeyPayload(payload)) {
    return null
  }
  return unsealPkcs8Base64(payload)
}

export async function removeStoredPrivateKeyMaterial(
  runtimeStorageKey: string,
  recoveryStorageKey: string,
): Promise<void> {
  await removeBrowserStoredValue(runtimeStorageKey)
  await removeBrowserStoredValue(recoveryStorageKey)
}

export async function migrateLegacyPrivateKeyMaterial(
  legacyStorageKey: string,
  runtimeStorageKey: string,
  recoveryStorageKey: string,
  algorithm: PrivateKeyAlgorithm,
): Promise<void> {
  ensureWebCrypto()

  const runtimeKey = await getStoredPrivateKey(runtimeStorageKey)
  const recoveryValue = await getBrowserStoredValue<unknown>(recoveryStorageKey)
  if (runtimeKey && isSealedPrivateKeyPayload(recoveryValue)) {
    return
  }

  let legacyValue = typeof window !== 'undefined'
    ? window.localStorage.getItem(legacyStorageKey)
    : null

  if (!legacyValue) {
    const indexedLegacyValue = await getBrowserStoredValue<unknown>(legacyStorageKey)
    if (typeof indexedLegacyValue === 'string') {
      legacyValue = indexedLegacyValue
    }
  }

  if (!legacyValue) {
    return
  }

  await storePrivateKeyMaterial(runtimeStorageKey, recoveryStorageKey, legacyValue, algorithm)
  if (typeof window !== 'undefined') {
    window.localStorage.removeItem(legacyStorageKey)
  }
  await removeBrowserStoredValue(legacyStorageKey)
}
