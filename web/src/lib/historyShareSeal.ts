/**
 * History shares with someone who joined a chat later (./historyShare.ts):
 * the encryption, E2EE v3 style.
 *
 * The sharing device encrypts the share under a fresh random AES-GCM-256 key,
 * with the chat, itself and the recipient as additional data, and stores the
 * blob on the server. The key and the blob's SHA-256 travel over Olm to the
 * recipient's devices that this account's recipient rules allow; a
 * recipient opens only a blob matching that hash, with the key from a device
 * Olm authenticated. The server keeps a blob it cannot read or replace.
 *
 * Shares written before 2026-11 are signed v2 envelopes; they stay readable,
 * and nothing writes them any more (S-60).
 *
 * Pure WebCrypto, no app imports: tested by web/test/history-share.test.mjs
 * and, for the wire format, by the mobile client against the same vector
 * (test-vectors/history-share-vectors.json).
 */

/** Olm payload kind carrying a share's key (see ShareKeyMessage). */
export const HISTORY_SHARE_KEY_KIND = 'history_share_key'

/** Messages in one share (the server's limit). */
export const MAX_SHARE_ITEMS = 100

const BLOB_KIND = 'history_share'
const FORMAT_VERSION = 1
const ALGORITHM = 'AES-GCM-256'
const MAX_ID_CHARS = 64

/** Who and what a share is bound to: part of the AES-GCM additional data. */
export interface ShareContext {
  channelId: string
  senderUserId: string
  senderDeviceId: string
  recipientUserId: string
}

/** What the sharing device sends over Olm to each recipient device. */
export interface ShareKeyMessage {
  channel_id: string
  /** AES-256 key, base64. */
  key: string
  /** SHA-256 of the blob as stored (UTF-8 of its base64 text), base64. */
  sha256: string
  item_count: number
}

export interface SealedShare {
  /** The stored blob: base64 of `{"kind":"history_share","v":1,"alg","iv","ct"}`. */
  blob: string
  key: string
  sha256: string
}

export function shareAdditionalData(context: ShareContext): Uint8Array {
  return new TextEncoder().encode([
    'synvora-history-share-v1',
    context.channelId,
    context.senderUserId,
    context.senderDeviceId,
    context.recipientUserId,
  ].join('\n'))
}

/** Sender side: encrypt `bundleJson` (the share's content) for one recipient. */
export async function sealShare(bundleJson: string, context: ShareContext): Promise<SealedShare> {
  ensureWebCrypto()
  const rawKey = crypto.getRandomValues(new Uint8Array(32))
  const iv = crypto.getRandomValues(new Uint8Array(12))
  return sealShareWith(rawKey, iv, bundleJson, context)
}

/** sealShare with a given key and IV (tests and vectors only). */
export async function sealShareWith(
  rawKey: Uint8Array,
  iv: Uint8Array,
  bundleJson: string,
  context: ShareContext,
): Promise<SealedShare> {
  validateContext(context)
  const key = await crypto.subtle.importKey('raw', toArrayBuffer(rawKey), 'AES-GCM', false, ['encrypt'])
  const ct = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: toArrayBuffer(iv), additionalData: toArrayBuffer(shareAdditionalData(context)) },
    key,
    new TextEncoder().encode(bundleJson),
  ))
  const envelope = { kind: BLOB_KIND, v: FORMAT_VERSION, alg: ALGORITHM, iv: bytesToBase64(iv), ct: bytesToBase64(ct) }
  const blob = bytesToBase64(new TextEncoder().encode(JSON.stringify(envelope)))
  return { blob, key: bytesToBase64(rawKey), sha256: await shareBlobHash(blob) }
}

/** Whether a stored share is in this format (else: a v2 envelope). */
export function isSealedShare(ciphertext: string): boolean {
  try {
    const envelope = JSON.parse(new TextDecoder().decode(base64ToBytes(ciphertext))) as { kind?: unknown }
    return envelope?.kind === BLOB_KIND
  } catch {
    return false
  }
}

/**
 * Receiver side: check the blob against the hash that came over Olm, then
 * decrypt it. Returns the share's content (JSON text). Throws on any
 * mismatch or a wrong context.
 */
export async function openShare(blob: string, message: ShareKeyMessage, context: ShareContext): Promise<string> {
  ensureWebCrypto()
  validateContext(context)
  if (message.channel_id !== context.channelId) throw new Error('History share chat mismatch')
  if ((await shareBlobHash(blob)) !== message.sha256) throw new Error('History share blob does not match its hash')
  const envelope = JSON.parse(new TextDecoder().decode(base64ToBytes(blob))) as {
    kind?: unknown
    v?: unknown
    alg?: unknown
    iv?: unknown
    ct?: unknown
  }
  if (
    envelope.kind !== BLOB_KIND
    || envelope.v !== FORMAT_VERSION
    || envelope.alg !== ALGORITHM
    || typeof envelope.iv !== 'string'
    || typeof envelope.ct !== 'string'
  ) {
    throw new Error('Unsupported history share format')
  }
  const key = await crypto.subtle.importKey('raw', toArrayBuffer(base64ToBytes(message.key)), 'AES-GCM', false, ['decrypt'])
  const plaintext = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: toArrayBuffer(base64ToBytes(envelope.iv)),
      additionalData: toArrayBuffer(shareAdditionalData(context)),
    },
    key,
    toArrayBuffer(base64ToBytes(envelope.ct)),
  )
  return new TextDecoder().decode(plaintext)
}

/** The Olm payload as sent, or null when it is not a well-formed one. */
export function parseShareKeyMessage(content: unknown): ShareKeyMessage | null {
  if (!content || typeof content !== 'object') return null
  const { channel_id: channelId, key, sha256, item_count: itemCount } = content as Record<string, unknown>
  if (!isId(channelId)) return null
  if (typeof key !== 'string' || decodedLength(key) !== 32) return null
  if (typeof sha256 !== 'string' || decodedLength(sha256) !== 32) return null
  if (typeof itemCount !== 'number' || !Number.isInteger(itemCount) || itemCount < 0 || itemCount > MAX_SHARE_ITEMS) return null
  return { channel_id: channelId, key, sha256, item_count: itemCount }
}

/** SHA-256 of a stored blob (UTF-8 of its base64 text), base64. */
export async function shareBlobHash(blob: string): Promise<string> {
  return bytesToBase64(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(blob))))
}

function validateContext(context: ShareContext) {
  if (!isId(context.channelId) || !isId(context.senderUserId) || !isId(context.senderDeviceId) || !isId(context.recipientUserId)) {
    throw new Error('Invalid history share context')
  }
}

function isId(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0 && value.length <= MAX_ID_CHARS
}

function decodedLength(value: string): number {
  try {
    return base64ToBytes(value).length
  } catch {
    return -1
  }
}

function ensureWebCrypto() {
  if (typeof crypto === 'undefined' || !crypto.subtle) {
    throw new Error('WebCrypto is not available in this browser')
  }
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary)
}

function base64ToBytes(value: string): Uint8Array {
  const binary = atob(value)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i)
  return bytes
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer
}
