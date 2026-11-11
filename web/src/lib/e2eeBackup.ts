/**
 * Encryption of the E2EE key backup (the blob the server stores).
 *
 * v2 (current): the backup is encrypted under a random 160-bit recovery key
 * the app generates and shows once ("XXXX-XXXX-…", 32 Crockford base32
 * characters). With that much entropy an offline attack on the stored blob is
 * hopeless, whatever the server does with it; no password-stretching is
 * needed. Key: HKDF-SHA256(recovery key, random salt) → AES-GCM-256, with the
 * format name as additional data.
 *
 * v1 (read only): AES-GCM-256 under PBKDF2-SHA256 (210,000 iterations) of a
 * passphrase the user chose. Kept so existing backups can still be restored;
 * nothing is written in this format any more, because a weak passphrase made
 * the stored blob guessable offline.
 *
 * Pure WebCrypto, no app imports: tested by web/test/e2ee-backup.test.mjs.
 */

export const BACKUP_VERSION = 2
const LEGACY_BACKUP_VERSION = 1

const RECOVERY_KEY_BYTES = 20
const RECOVERY_KEY_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ' // Crockford base32
const RECOVERY_KEY_CHARS = 32 // 160 bits
const V2_INFO = new TextEncoder().encode('synvora-e2ee-backup-v2')
const V2_SALT_BYTES = 16

const PBKDF2_ITERATIONS = 210_000
const SALT_BYTES = 16
const IV_BYTES = 12

export interface EncryptedBackupPayload {
  version: number
  blob: string
  metadata: {
    format: string
    kdf: string
    salt_len: number
    iv_len: number
    iterations?: number
  }
}

/* ───────────────────────── recovery key ───────────────────────── */

/** A fresh recovery key, formatted for display: 8 groups of 4 characters. */
export function generateRecoveryKey(): string {
  return formatRecoveryKey(randomBytes(RECOVERY_KEY_BYTES))
}

function formatRecoveryKey(bytes: Uint8Array): string {
  let bits = 0
  let value = 0
  let out = ''
  for (const byte of bytes) {
    value = (value << 8) | byte
    bits += 8
    while (bits >= 5) {
      out += RECOVERY_KEY_ALPHABET[(value >>> (bits - 5)) & 31]
      bits -= 5
    }
  }
  return out.match(/.{4}/g)!.join('-')
}

/**
 * The key bytes of a typed recovery key, or null when the input is not one.
 * Case, spaces and dashes do not matter, and the letters people confuse
 * with digits (I, L → 1; O → 0) are accepted.
 */
export function parseRecoveryKey(input: string): Uint8Array | null {
  const compact = input
    .toUpperCase()
    .replace(/[\s-]/g, '')
    .replace(/[IL]/g, '1')
    .replace(/O/g, '0')
  if (compact.length !== RECOVERY_KEY_CHARS) return null
  const bytes = new Uint8Array(RECOVERY_KEY_BYTES)
  let bits = 0
  let value = 0
  let index = 0
  for (const char of compact) {
    const digit = RECOVERY_KEY_ALPHABET.indexOf(char)
    if (digit < 0) return null
    value = (value << 5) | digit
    bits += 5
    if (bits >= 8) {
      bytes[index++] = (value >>> (bits - 8)) & 0xff
      bits -= 8
    }
  }
  return bytes
}

/** Whether `input` looks like a recovery key (vs. an old passphrase). */
export function isRecoveryKey(input: string): boolean {
  return parseRecoveryKey(input) !== null
}

/* ───────────────────────── v2: recovery key ───────────────────────── */

export async function encryptBackupWithRecoveryKey(
  recoveryKey: string,
  payload: unknown,
): Promise<EncryptedBackupPayload> {
  const keyBytes = parseRecoveryKey(recoveryKey)
  if (!keyBytes) throw new Error('Invalid recovery key')
  const salt = randomBytes(V2_SALT_BYTES)
  const iv = randomBytes(IV_BYTES)
  const key = await deriveV2Key(keyBytes, salt)
  const plaintext = new TextEncoder().encode(JSON.stringify(payload))
  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: toArrayBuffer(iv), additionalData: toArrayBuffer(V2_INFO) },
    key,
    plaintext,
  )
  return {
    version: BACKUP_VERSION,
    blob: bytesToBase64(concatBytes(salt, iv, new Uint8Array(ciphertext))),
    metadata: {
      format: 'salt|iv|ciphertext',
      kdf: 'HKDF-SHA256 (160-bit recovery key)',
      salt_len: V2_SALT_BYTES,
      iv_len: IV_BYTES,
    },
  }
}

async function deriveV2Key(keyBytes: Uint8Array, salt: Uint8Array): Promise<CryptoKey> {
  const material = await crypto.subtle.importKey('raw', toArrayBuffer(keyBytes), 'HKDF', false, ['deriveKey'])
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: toArrayBuffer(salt), info: toArrayBuffer(V2_INFO) },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  )
}

/* ───────────────────────── restore (both versions) ───────────────────────── */

/**
 * Decrypt a stored backup. `secret` is the recovery key for a v2 backup and
 * the passphrase for a v1 one. Throws on a wrong secret or a damaged blob.
 */
export async function decryptBackup<T>(version: number, secret: string, blobBase64: string): Promise<T> {
  if (version >= BACKUP_VERSION) {
    const keyBytes = parseRecoveryKey(secret)
    if (!keyBytes) throw new Error('This backup needs its recovery key')
    const blob = base64ToBytes(blobBase64)
    if (blob.length <= V2_SALT_BYTES + IV_BYTES) throw new Error('Invalid backup blob')
    const salt = blob.slice(0, V2_SALT_BYTES)
    const iv = blob.slice(V2_SALT_BYTES, V2_SALT_BYTES + IV_BYTES)
    const key = await deriveV2Key(keyBytes, salt)
    const plaintext = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: toArrayBuffer(iv), additionalData: toArrayBuffer(V2_INFO) },
      key,
      toArrayBuffer(blob.slice(V2_SALT_BYTES + IV_BYTES)),
    )
    return JSON.parse(new TextDecoder().decode(plaintext)) as T
  }
  if (version === LEGACY_BACKUP_VERSION) return decryptLegacyBackup<T>(secret, blobBase64)
  throw new Error('Unsupported backup version')
}

async function decryptLegacyBackup<T>(passphrase: string, blobBase64: string): Promise<T> {
  const normalized = passphrase.trim()
  if (!normalized) throw new Error('Passphrase is required')
  const blob = base64ToBytes(blobBase64)
  if (blob.length <= SALT_BYTES + IV_BYTES) throw new Error('Invalid backup blob')
  const salt = blob.slice(0, SALT_BYTES)
  const iv = blob.slice(SALT_BYTES, SALT_BYTES + IV_BYTES)
  const key = await deriveLegacyKey(normalized, salt)
  const plaintext = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: toArrayBuffer(iv) },
    key,
    toArrayBuffer(blob.slice(SALT_BYTES + IV_BYTES)),
  )
  return JSON.parse(new TextDecoder().decode(plaintext)) as T
}

async function deriveLegacyKey(passphrase: string, salt: Uint8Array): Promise<CryptoKey> {
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey'],
  )
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt: toArrayBuffer(salt), iterations: PBKDF2_ITERATIONS },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  )
}

/* ───────────────────────── helpers ───────────────────────── */

function randomBytes(length: number): Uint8Array {
  const bytes = new Uint8Array(length)
  crypto.getRandomValues(bytes)
  return bytes
}

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((acc, curr) => acc + curr.length, 0)
  const output = new Uint8Array(total)
  let offset = 0
  for (const part of parts) {
    output.set(part, offset)
    offset += part.length
  }
  return output
}

function bytesToBase64(value: Uint8Array): string {
  let raw = ''
  for (const byte of value) raw += String.fromCharCode(byte)
  return btoa(raw)
}

function base64ToBytes(value: string): Uint8Array {
  const raw = atob(value)
  const output = new Uint8Array(raw.length)
  for (let index = 0; index < raw.length; index += 1) output[index] = raw.charCodeAt(index)
  return output
}

function toArrayBuffer(value: Uint8Array): ArrayBuffer {
  return value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength) as ArrayBuffer
}
