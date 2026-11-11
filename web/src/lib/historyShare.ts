import { ApiError, channelsApi, usersApi, type Message, type User } from './api'
import { SenderPendingError } from './messageDevicePins'
import {
  decryptMessageCiphertext,
  decryptMessageWithSharedKey,
  encryptMessageForRecipients,
  exportMessageContentKey,
  resolveRecipientPublicKeys,
} from './messageE2ee'
import { importHistoryItems, refreshImportedHistoryCache } from './importedHistoryStore'
import type { HistoryTransferItem } from './deviceHistoryTransfer'
import { V2_WRITE_BUILD_ALLOWED } from './clientLevel'
import { exportSessionsForHistory, importSharedSessions, isV3Ciphertext, type V3ExportedRoomKey } from './e2ee/v3'

/// "Share message history" with someone who joined an encrypted group chat or
/// server channel later (WhatsApp-style: up to 100 messages, last 14 days).
///
/// Security model: the sharer sends the per-message AES *keys*, not the text,
/// inside a standard signed E2EE envelope addressed only to the new member's
/// devices. The new member downloads the original ciphertexts from the server,
/// verifies each author's Ed25519 signature and decrypts them with those keys —
/// so a sharer can reveal history but never forge or alter it. The server
/// stores an envelope it cannot read, and posts a notice everyone sees.
///
/// E2EE v3 messages (Megolm) are shared the Megolm way: the bundle carries
/// the sessions behind them, exported from the oldest shared message on.
/// The recipient imports them as *forwarded* keys and reads the originals
/// from the server; Megolm's signature still proves the content untouched.
/// `sessions` is an optional field so older clients keep importing `items`.

export const HISTORY_SHARE_MAX_MESSAGES = 100
export const HISTORY_SHARE_WINDOW_MS = 14 * 24 * 60 * 60 * 1000
export const IMPORTED_HISTORY_EVENT = 'synvora:imported-history-updated'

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
  const ready = await resolveRecipientPublicKeys(user, [recipientId])
  const recipients = ready.recipients.filter(recipient => recipient.userId === recipientId)
  if (recipients.length === 0) {
    throw new Error('This person has no encryption keys yet. Ask them to open Synvora first.')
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

  if (!ready.deviceId) {
    throw new Error('This device is not registered for encryption yet. Reload and try again.')
  }
  const bundle: HistoryShareBundle = { v: 1, channel_id: channelId, items }
  if (v3.sessions.length > 0) bundle.sessions = v3.sessions
  // The share travels as a v2 envelope (bound to this chat and recipient):
  // not written at all once this build writes no v2 (clientLevel.ts).
  if (!V2_WRITE_BUILD_ALLOWED) {
    throw new Error('Sharing history is not available in this version of the app.')
  }
  // Signed by this device, like every message envelope.
  const ciphertext = await encryptMessageForRecipients(JSON.stringify(bundle), recipients, {
    userId: user.id,
    deviceId: ready.deviceId,
  })
  await channelsApi.createHistoryShare(channelId, {
    recipient_id: recipientId,
    ciphertext,
    item_count: items.length + v3.messageCount,
  })
  return items.length + v3.messageCount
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
  let imported = 0
  for (const share of shares) {
    try {
      const bundle = JSON.parse(
        await decryptMessageCiphertext(user.id, share.ciphertext, share.sender_id),
      ) as Partial<HistoryShareBundle>
      // The envelope is signed by the sharer; the channel inside must match
      // the one the server recorded, so a bundle cannot be replayed elsewhere.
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
        const sharer = signedShareSender(share.ciphertext)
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
  }
  writeProcessed(user.id, processed)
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
