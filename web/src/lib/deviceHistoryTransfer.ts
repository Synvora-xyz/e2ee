/**
 * History transfer between two devices of the same account (v2): the
 * encryption. The flow is in ./e2ee/historyTransfer.ts.
 *
 * The sending device encrypts the selected history under a fresh random
 * AES-GCM-256 key, with the account, the transfer and both device ids as
 * additional data, and leaves the blob on the server's relay. The key and the
 * blob's SHA-256 travel to the receiving device over Olm (E2EE v3), only to a
 * device the account's cross-signing identity approved; the receiver accepts
 * them only from such a device. The server relays a blob it cannot read and
 * cannot replace, and there is no code for people to compare.
 *
 * Besides plaintext items the bundle may carry the Megolm sessions the
 * sender holds (`sessions`, optional so older receivers keep reading
 * `items`): with them the receiver decrypts the v3 messages and their
 * attachments from the server itself.
 *
 * (v1 derived the key from an ephemeral ECDH key the receiver published
 * through the server, "confirmed" by a 24-bit code: a hostile relay could
 * substitute its own key, or seal a forged history to the receiver's. It is
 * gone; no client reads or writes it any more.)
 *
 * Pure WebCrypto, no app imports: tested by web/test/history-transfer.test.mjs
 * and, for the wire format, by the mobile client against the same vector.
 */

export interface HistoryTransferItem {
  channelId: string
  messageId: string
  authorId: string
  content: string
  createdAt: string
}

/** Olm payload kind carrying the transfer key (see TransferKeyMessage). */
export const HISTORY_TRANSFER_KIND = 'history_transfer'

/** Upper bounds a receiver enforces before importing anything. */
export const MAX_TRANSFER_ITEMS = 20_000
/** Megolm sessions in one transfer (as many as a passphrase backup holds). */
export const MAX_TRANSFER_SESSIONS = 2500
const MAX_SESSION_CHARS = 8_000
const MAX_CONTENT_CHARS = 100_000
const MAX_ID_CHARS = 64

const ALGORITHM = 'AES-GCM-256'
const FORMAT_VERSION = 2

/** Who and what a transfer is bound to: part of the AES-GCM additional data. */
export interface TransferContext {
  userId: string
  transferId: string
  senderDeviceId: string
  receiverDeviceId: string
}

/** What the sending device sends over Olm to the receiving one. */
export interface TransferKeyMessage {
  transfer_id: string
  /** AES-256 key, base64. */
  key: string
  /** SHA-256 of the blob as uploaded (UTF-8 of its base64 text), base64. */
  sha256: string
  item_count: number
}

/**
 * A Megolm session exported by the sending device (E2EE v3), as in a key
 * backup: with it the receiver reads the original messages and attachments
 * from the server itself, photos included. Only the shape is checked here;
 * the v3 engine checks the key when importing it.
 */
export type TransferSession = Record<string, unknown> & { session_id: string; channel_id: string }

/** What a transfer carries: plaintext items and, optionally, sessions. */
export interface HistoryBundle {
  items: HistoryTransferItem[]
  sessions: TransferSession[]
}

export interface SealedHistory {
  /** The relay blob: base64 of `{"v":2,"alg":"AES-GCM-256","iv","ct"}`. */
  blob: string
  key: string
  sha256: string
}

export function transferAdditionalData(context: TransferContext): Uint8Array {
  return new TextEncoder().encode([
    'synvora-history-transfer-v2',
    context.userId,
    context.transferId,
    context.senderDeviceId,
    context.receiverDeviceId,
  ].join('\n'))
}

/** Sender side: encrypt the history for one transfer. */
export async function sealHistory(
  items: HistoryTransferItem[],
  context: TransferContext,
  sessions: TransferSession[] = [],
): Promise<SealedHistory> {
  ensureWebCrypto()
  validateItems(items)
  validateSessions(sessions)
  const rawKey = crypto.getRandomValues(new Uint8Array(32))
  const iv = crypto.getRandomValues(new Uint8Array(12))
  return sealWith(rawKey, iv, items, context, sessions)
}

/** sealHistory with a given key and IV (tests and vectors only). */
export async function sealWith(
  rawKey: Uint8Array,
  iv: Uint8Array,
  items: HistoryTransferItem[],
  context: TransferContext,
  sessions: TransferSession[] = [],
): Promise<SealedHistory> {
  const key = await crypto.subtle.importKey('raw', toArrayBuffer(rawKey), 'AES-GCM', false, ['encrypt'])
  // `sessions` only when there are some: older receivers read `items` and
  // ignore it, and a transfer without sessions stays byte-identical.
  const bundle = sessions.length > 0 ? { v: FORMAT_VERSION, items, sessions } : { v: FORMAT_VERSION, items }
  const plaintext = new TextEncoder().encode(JSON.stringify(bundle))
  const ct = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: toArrayBuffer(iv), additionalData: toArrayBuffer(transferAdditionalData(context)) },
    key,
    plaintext,
  ))
  const envelope = { v: FORMAT_VERSION, alg: ALGORITHM, iv: bytesToBase64(iv), ct: bytesToBase64(ct) }
  const blob = bytesToBase64(new TextEncoder().encode(JSON.stringify(envelope)))
  return { blob, key: bytesToBase64(rawKey), sha256: await sha256Base64(blob) }
}

/**
 * Receiver side: check the blob against the hash that came over Olm, then
 * decrypt it. Throws on any mismatch, a wrong context or invalid items.
 */
export async function openHistory(
  blob: string,
  message: TransferKeyMessage,
  context: TransferContext,
): Promise<HistoryTransferItem[]> {
  return (await openHistoryBundle(blob, message, context)).items
}

/** openHistory, with the Megolm sessions the transfer carries too. */
export async function openHistoryBundle(
  blob: string,
  message: TransferKeyMessage,
  context: TransferContext,
): Promise<HistoryBundle> {
  ensureWebCrypto()
  if (message.transfer_id !== context.transferId) throw new Error('Transfer id mismatch')
  if ((await sha256Base64(blob)) !== message.sha256) throw new Error('History transfer blob does not match its hash')
  const envelope = JSON.parse(new TextDecoder().decode(base64ToBytes(blob))) as {
    v?: unknown
    alg?: unknown
    iv?: unknown
    ct?: unknown
  }
  if (envelope.v !== FORMAT_VERSION || envelope.alg !== ALGORITHM || typeof envelope.iv !== 'string' || typeof envelope.ct !== 'string') {
    throw new Error('Unsupported history transfer format')
  }
  const key = await crypto.subtle.importKey('raw', toArrayBuffer(base64ToBytes(message.key)), 'AES-GCM', false, ['decrypt'])
  const plaintext = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: toArrayBuffer(base64ToBytes(envelope.iv)),
      additionalData: toArrayBuffer(transferAdditionalData(context)),
    },
    key,
    toArrayBuffer(base64ToBytes(envelope.ct)),
  )
  const bundle = JSON.parse(new TextDecoder().decode(plaintext)) as { v?: unknown; items?: unknown; sessions?: unknown }
  if (bundle.v !== FORMAT_VERSION) throw new Error('Unsupported history transfer bundle')
  validateItems(bundle.items)
  const sessions = bundle.sessions ?? []
  validateSessions(sessions)
  return { items: bundle.items, sessions }
}

/** The Olm payload as sent, or null when it is not a well-formed one. */
export function parseTransferKeyMessage(content: unknown): TransferKeyMessage | null {
  if (!content || typeof content !== 'object') return null
  const value = content as Record<string, unknown>
  const { transfer_id: transferId, key, sha256, item_count: itemCount } = value
  if (typeof transferId !== 'string' || !transferId || transferId.length > MAX_ID_CHARS) return null
  if (typeof key !== 'string' || decodedLength(key) !== 32) return null
  if (typeof sha256 !== 'string' || decodedLength(sha256) !== 32) return null
  if (typeof itemCount !== 'number' || !Number.isInteger(itemCount) || itemCount < 0 || itemCount > MAX_TRANSFER_ITEMS) return null
  return { transfer_id: transferId, key, sha256, item_count: itemCount }
}

/** A random label for the relay record (the server requires one). */
export function randomTransferLabel(): string {
  return bytesToBase64(crypto.getRandomValues(new Uint8Array(16)))
}

function validateItems(items: unknown): asserts items is HistoryTransferItem[] {
  if (!Array.isArray(items) || items.length > MAX_TRANSFER_ITEMS) throw new Error('Invalid history transfer items')
  for (const item of items) {
    const value = item as Record<string, unknown> | null
    const ok = Boolean(value)
      && typeof value === 'object'
      && isId(value!.channelId)
      && isId(value!.messageId)
      && isId(value!.authorId)
      && typeof value!.content === 'string'
      && (value!.content as string).length <= MAX_CONTENT_CHARS
      && typeof value!.createdAt === 'string'
      && (value!.createdAt as string).length <= MAX_ID_CHARS
    if (!ok) throw new Error('Invalid history transfer item')
  }
}

function validateSessions(sessions: unknown): asserts sessions is TransferSession[] {
  if (!Array.isArray(sessions) || sessions.length > MAX_TRANSFER_SESSIONS) throw new Error('Invalid history transfer sessions')
  for (const session of sessions) {
    const value = session as Record<string, unknown> | null
    const ok = Boolean(value)
      && typeof value === 'object'
      && !Array.isArray(value)
      && isId(value!.session_id)
      && isId(value!.channel_id)
      && JSON.stringify(value).length <= MAX_SESSION_CHARS
    if (!ok) throw new Error('Invalid history transfer session')
  }
}

function isId(value: unknown): boolean {
  return typeof value === 'string' && value.length > 0 && value.length <= MAX_ID_CHARS
}

function decodedLength(value: string): number {
  try {
    return base64ToBytes(value).length
  } catch {
    return -1
  }
}

async function sha256Base64(text: string): Promise<string> {
  return bytesToBase64(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text))))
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
