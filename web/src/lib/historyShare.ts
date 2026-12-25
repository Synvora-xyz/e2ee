import { ApiError, channelsApi, usersApi, type HistoryShare, type Message, type User } from './api'
import { getStoredDeviceId } from './deviceIdentity'
import { SenderPendingError } from './messageDevicePins'
import { decryptMessageCiphertext, decryptMessageWithSharedKey, exportMessageContentKey } from './messageE2ee'
import { importHistoryItems, refreshImportedHistoryCache } from './importedHistoryStore'
import type { HistoryTransferItem } from './deviceHistoryTransfer'
import {
  HISTORY_SHARE_KEY_KIND,
  isSealedShare,
  openShare,
  parseShareKeyMessage,
  sealShare,
  shareBlobHash,
  type ShareKeyMessage,
} from './historyShareSeal'
import {
  deviceSenderVerdictV3,
  exportSessionsForHistory,
  importSharedSessions,
  isV3Ciphertext,
  onToDeviceKind,
  processToDevice,
  sendToUserDevicesV3,
  type V3ExportedRoomKey,
} from './e2ee/v3'
import { kvDelete, kvGet, kvKeys, kvSet } from './e2ee/store'
import { currentE2eeViewer } from './e2ee/viewer'

/// "Share message history" with someone who joined an encrypted group chat or
/// server channel later (WhatsApp-style: up to 100 messages, last 14 days).
///
/// Security model: the sharer sends *keys*, not text — per-message AES keys
/// for v2 messages, and for E2EE v3 messages (Megolm) the sessions behind
/// them, exported from the oldest shared message on. The new member reads
/// the original ciphertexts from the server: v2 authors' signatures are
/// verified, v3 sessions are imported as *forwarded* keys (Megolm's
/// signature still proves the content untouched). A sharer can reveal
/// history but never forge or alter it. The server posts a notice everyone
/// in the chat sees.
///
/// The share itself is sealed under a fresh key bound to the chat, the
/// sharing device and the recipient (historyShareSeal.ts); the key goes over
/// Olm to the recipient's devices before the share is stored. Shares from
/// before 2026-11 are signed v2 envelopes: still read, never written.

export const HISTORY_SHARE_MAX_MESSAGES = 100
export const HISTORY_SHARE_WINDOW_MS = 14 * 24 * 60 * 60 * 1000
export const IMPORTED_HISTORY_EVENT = 'synvora:imported-history-updated'

/// How long a new share may wait for its key: it is queued before the share
/// is stored, so after that this device was not one of its recipients.
const SHARE_KEY_WAIT_MS = 10 * 60 * 1000
/// Keys of shares never listed (the share expired or was not stored) go
/// after the share's own lifetime.
const SHARE_KEY_TTL_MS = 31 * 24 * 60 * 60 * 1000

interface HistoryShareBundle {
  v: 1
  channel_id: string
  items: Array<{ m: string; k: string }>
  sessions?: V3ExportedRoomKey[]
}

async function recentMessages(channelId: string): Promise<Message[]> {
  const cutoff = Date.now() - HISTORY_SHARE_WINDOW_MS
  const page = await channelsApi.messages(channelId, { limit: HISTORY_SHARE_MAX_MESSAGES })
  return page
    .filter(message => Boolean(message.ciphertext) && Date.parse(message.created_at) >= cutoff)
    .sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at))
    .slice(0, HISTORY_SHARE_MAX_MESSAGES)
}

/// Share the recent history this device can read with `recipientId`.
/// Returns the number of messages shared.
export async function shareRecentHistory(options: {
  channelId: string
  recipientId: string
  user: User
}): Promise<number> {
  const { channelId, recipientId, user } = options
  const deviceId = getStoredDeviceId(user.id)
  if (!deviceId) {
    throw new Error('This device is not registered for encryption yet. Reload and try again.')
  }

  const items: HistoryShareBundle['items'] = []
  const messages = await recentMessages(channelId)
  const v3 = await exportSessionsForHistory(
    user,
    channelId,
    messages.filter(message => isV3Ciphertext(message.ciphertext)),
  )
  for (const message of messages) {
    if (isV3Ciphertext(message.ciphertext)) continue
    try {
      items.push({
        m: message.id,
        k: await exportMessageContentKey(user.id, message.ciphertext!, message.author_id),
      })
    } catch {
      // Not readable on this device (or unsigned): cannot be shared from here.
    }
  }
  if (items.length === 0 && v3.sessions.length === 0) {
    throw new Error('There are no recent messages you can share.')
  }

  const bundle: HistoryShareBundle = { v: 1, channel_id: channelId, items }
  if (v3.sessions.length > 0) bundle.sessions = v3.sessions
  const count = items.length + v3.messageCount
  const sealed = await sealShare(JSON.stringify(bundle), {
    channelId,
    senderUserId: user.id,
    senderDeviceId: deviceId,
    recipientUserId: recipientId,
  })
  // The key goes out before the share is stored (as a room key before its
  // message): a recipient that sees the share already has it, or never will.
  const key: ShareKeyMessage = { channel_id: channelId, key: sealed.key, sha256: sealed.sha256, item_count: count }
  if ((await sendToUserDevicesV3(user, recipientId, HISTORY_SHARE_KEY_KIND, key)) === 0) {
    throw new Error('This person has no encryption keys yet. Ask them to open Synvora first.')
  }
  await channelsApi.createHistoryShare(channelId, {
    recipient_id: recipientId,
    ciphertext: sealed.blob,
    item_count: count,
  })
  return count
}

/* ───────────────────────── share keys (receiving) ───────────────────────── */

/// A share key as received over Olm, kept until its share is imported.
interface HeldShareKey extends ShareKeyMessage {
  sender_user_id: string
  sender_device_id: string
  /// The sending device's v3 signing key Olm authenticated the payload with.
  sender_key: string
  at: number
}

const shareKeySlot = (viewer: string, sha256: string) => `history-share-key:${viewer}:${sha256}`

// Registered when this module loads (the app shell imports it), before any
// to-device drain: a payload with no handler is acknowledged and lost.
onToDeviceKind(HISTORY_SHARE_KEY_KIND, async (senderUserId, senderDeviceId, content, senderKey) => {
  const viewer = currentE2eeViewer()
  if (!viewer || senderUserId === viewer) return
  const message = parseShareKeyMessage(content)
  if (!message) return
  const held: HeldShareKey = {
    ...message,
    sender_user_id: senderUserId,
    sender_device_id: senderDeviceId,
    sender_key: senderKey,
    at: Date.now(),
  }
  await kvSet(shareKeySlot(viewer, message.sha256), held)
})

/// Open a share in the sealed format with the key that came over Olm.
/// `later`: not decidable yet (key or sender records still on the way);
/// null: this device cannot open it (not a recipient, or a sender refused).
async function openSealed(
  user: User,
  share: HistoryShare,
): Promise<{ bundle: string; sharer: { userId: string; deviceId: string } } | 'later' | null> {
  const sha256 = await shareBlobHash(share.ciphertext)
  const held = await kvGet<HeldShareKey>(shareKeySlot(user.id, sha256))
  if (!held) {
    const age = Date.now() - Date.parse(share.created_at)
    return Number.isFinite(age) && age < SHARE_KEY_WAIT_MS ? 'later' : null
  }
  // The server's record must name the device's own user and the chat the
  // key was sent for.
  if (held.sender_user_id !== share.sender_id || held.channel_id !== share.channel_id) return null
  // Only a device its user approved may share (as for its messages).
  const verdict = await deviceSenderVerdictV3(user, held.sender_user_id, held.sender_device_id, held.sender_key)
  if (verdict === 'wait') return 'later'
  if (verdict !== 'accept') return null
  const bundle = await openShare(share.ciphertext, held, {
    channelId: share.channel_id,
    senderUserId: held.sender_user_id,
    senderDeviceId: held.sender_device_id,
    recipientUserId: user.id,
  })
  return { bundle, sharer: { userId: held.sender_user_id, deviceId: held.sender_device_id } }
}

/// Drop held keys older than any share they could open.
async function pruneShareKeys(userId: string) {
  for (const slot of await kvKeys(shareKeySlot(userId, ''))) {
    const held = await kvGet<HeldShareKey>(slot)
    if (!held || !(Date.now() - held.at < SHARE_KEY_TTL_MS)) await kvDelete(slot)
  }
}

// v2 of the processed list: every share is processed once more after the
// fix that stops labelling a session shared by its own author as
// "unverified history" (re-import is idempotent and upgrades those sessions).
function processedKey(userId: string) {
  return `synvora_history_shares_imported:v2:${userId}`
}

/// The device that signed a share envelope (its signature was verified when
/// the envelope was decrypted); null for an unsigned (legacy) envelope.
function signedShareSender(ciphertext: string): { userId: string; deviceId: string } | null {
  try {
    const bytes = Uint8Array.from(atob(ciphertext), char => char.charCodeAt(0))
    const envelope = JSON.parse(new TextDecoder().decode(bytes)) as {
      signature?: string
      sender_user_id?: string
      sender_device_id?: string
    }
    return envelope.signature && envelope.sender_user_id && envelope.sender_device_id
      ? { userId: envelope.sender_user_id, deviceId: envelope.sender_device_id }
      : null
  } catch {
    return null
  }
}

function readProcessed(userId: string): Set<string> {
  try {
    const raw = window.localStorage.getItem(processedKey(userId))
    return new Set(raw ? (JSON.parse(raw) as string[]) : [])
  } catch {
    return new Set()
  }
}

function writeProcessed(userId: string, ids: Set<string>) {
  try {
    window.localStorage.setItem(processedKey(userId), JSON.stringify([...ids].slice(-500)))
  } catch {
    // Worst case a share is re-imported (idempotent).
  }
}

let importing: Promise<number> | null = null

/// Import every history share addressed to this user that this device has not
/// processed yet. Safe to call often (on load, on HISTORY_SHARE_AVAILABLE).
export function importPendingHistoryShares(user: User): Promise<number> {
  importing ??= doImport(user).finally(() => {
    importing = null
  })
  return importing
}

async function doImport(user: User): Promise<number> {
  const processed = readProcessed(user.id)
  const shares = (await usersApi.historyShares()).filter(share => !processed.has(share.id))
  // Keys of sealed shares come over Olm: take what is queued first.
  if (shares.some(share => isSealedShare(share.ciphertext))) await processToDevice(user)
  let imported = 0
  for (const share of shares) {
    const sealed = isSealedShare(share.ciphertext)
    try {
      let content: string
      let sharer: { userId: string; deviceId: string } | null
      if (sealed) {
        const opened = await openSealed(user, share)
        if (opened === 'later') continue
        if (!opened) throw new Error('This device cannot open this history share')
        content = opened.bundle
        sharer = opened.sharer
      } else {
        // A v2 envelope (shares written before 2026-11), signed by the
        // sharing device.
        content = await decryptMessageCiphertext(user.id, share.ciphertext, share.sender_id)
        sharer = signedShareSender(share.ciphertext)
      }
      const bundle = JSON.parse(content) as Partial<HistoryShareBundle>
      // The channel inside must match the one the server recorded, so a
      // bundle cannot be replayed elsewhere.
      if (bundle.v !== 1 || bundle.channel_id !== share.channel_id || !Array.isArray(bundle.items)) {
        throw new Error('Malformed history share')
      }
      const keys = new Map(
        bundle.items
          .slice(0, HISTORY_SHARE_MAX_MESSAGES)
          .filter(item => typeof item?.m === 'string' && typeof item?.k === 'string')
          .map(item => [item.m, item.k] as const),
      )
      // v3: import the forwarded Megolm sessions; the chat then decrypts
      // the original messages itself.
      if (Array.isArray(bundle.sessions) && bundle.sessions.length > 0) {
        // A session shared by its own author's device is not "unverified".
        imported += await importSharedSessions(
          user,
          share.channel_id,
          bundle.sessions,
          sharer && sharer.userId === share.sender_id ? sharer : undefined,
        )
      }
      const originals = await fetchOriginals(share.channel_id, keys)
      const transfer: HistoryTransferItem[] = []
      for (const message of originals) {
        // Imported only under the chat the share names and the message's
        // own author (the server returned it; it must agree).
        if (message.channel_id !== share.channel_id) continue
        try {
          transfer.push({
            channelId: share.channel_id,
            messageId: message.id,
            authorId: message.author_id,
            content: await decryptMessageWithSharedKey(message.ciphertext!, keys.get(message.id)!, message.author_id),
            createdAt: message.created_at,
          })
        } catch {
          // Signature or authentication failed: never import it.
        }
      }
      imported += await importHistoryItems(user.id, transfer)
    } catch (error) {
      // The sharer's device cannot be judged yet (this device was just
      // approved, its records still syncing) or the network failed: try again
      // on the next run instead of dropping the share for good.
      if (error instanceof SenderPendingError || error instanceof TypeError
        || (error instanceof ApiError && (error.status === 429 || error.status >= 500))) {
        continue
      }
      // Not addressed to this device (e.g. it was linked after the share) or
      // malformed: nothing this device can do with it.
    }
    processed.add(share.id)
    if (sealed) await kvDelete(shareKeySlot(user.id, await shareBlobHash(share.ciphertext))).catch(() => {})
  }
  writeProcessed(user.id, processed)
  await pruneShareKeys(user.id).catch(() => {})
  if (imported > 0) {
    await refreshImportedHistoryCache(user.id)
    window.dispatchEvent(new CustomEvent(IMPORTED_HISTORY_EVENT))
  }
  return imported
}

/// The shared messages as stored on the server (the signed ciphertexts).
async function fetchOriginals(channelId: string, keys: Map<string, string>): Promise<Message[]> {
  const found: Message[] = []
  let before: string | undefined
  for (let page = 0; page < 10 && found.length < keys.size; page += 1) {
    const messages = await channelsApi.messages(channelId, { before, limit: 100 })
    for (const message of messages) {
      if (keys.has(message.id) && message.ciphertext) found.push(message)
    }
    if (messages.length < 100) break
    before = messages.reduce((oldest, message) => (BigInt(message.id) < BigInt(oldest) ? message.id : oldest), messages[0].id)
  }
  return found
}
