/**
 * History transfer between the account's own devices: the flow. The
 * encryption and wire format are in ../deviceHistoryTransfer.ts.
 *
 * 1. The receiving device accepts a transfer only for a few minutes: after
 *    the user opened "Receive history" on it, or right after they confirmed
 *    its approval code (then the approving device sends the history by
 *    itself, with no further step).
 * 2. The sending device lists the account's devices its cross-signing
 *    identity approved; the history is sealed under a fresh key and left on
 *    the server's relay. It holds the plaintext of the recent messages and
 *    the Megolm sessions the sender holds, so the receiver also reads the
 *    v3 messages and attachments (photos) from the server itself.
 * 3. The key and the blob's hash go over Olm to that device only (to its v3
 *    bundle signed by the approved identity key). The receiver takes them
 *    only from another approved device of the same account, checks the hash
 *    and the bound context, and imports the history.
 *
 * Both devices must be approved (cross-signing, ADR 0003); anything else
 * fails closed. A transfer that arrives before this device trusts the
 * approving one (the approval finishes a moment later) waits in memory and
 * is checked again once it does.
 */

import { channelsApi, usersApi, type Message, type User } from '../api'
import {
  HISTORY_TRANSFER_KIND,
  MAX_TRANSFER_ITEMS,
  MAX_TRANSFER_SESSIONS,
  openHistoryBundle,
  parseTransferKeyMessage,
  randomTransferLabel,
  sealHistory,
  type HistoryTransferItem,
  type TransferSession,
} from '../deviceHistoryTransfer'
import { getStoredDeviceId } from '../deviceIdentity'
import { IMPORTED_HISTORY_EVENT } from '../historyShare'
import { getImportedContent, importHistoryItems, refreshImportedHistoryCache } from '../importedHistoryStore'
import { currentE2eeViewer } from './viewer'
import { decryptMessageText } from './decryptAny'
import {
  approvedOwnDevices,
  approvedOwnSender,
  CROSS_SIGNING_EVENT,
  crossSigningStatus,
  OWN_DEVICE_APPROVED_EVENT,
  THIS_DEVICE_CONFIRMED_EVENT,
  type OwnDeviceApprovedDetail,
} from './crossSigning'
import {
  decryptV3,
  exportSessionsForBackup,
  importSessionsFromOwnDevice,
  isV3Ciphertext,
  onToDeviceKind,
  processToDevice,
  sendToOwnDeviceV3,
} from './v3'

/** How long "Receive history" stays open for a transfer. */
const RECEIVE_WINDOW_MS = 10 * 60 * 1000
/** How long a device accepts the automatic transfer after its approval. */
const AUTO_RECEIVE_WINDOW_MS = 30 * 60 * 1000
/** Messages read per conversation when collecting history. */
const MESSAGES_PER_CHANNEL = 200
/** Conversations an automatic transfer covers (the most recent ones). */
const AUTO_MAX_CHANNELS = 60

/** Fired on window when a transfer was imported (detail: HistoryReceiveEvent). */
export const HISTORY_RECEIVED_EVENT = 'synvora:history-received'

export interface HistoryTarget {
  deviceId: string
  /** The device's v2 identity key, which signs its v3 bundle. */
  identityKey: string
  name: string
}

export type HistoryReceiveEvent =
  | { ok: true; count: number; fromDeviceId: string; automatic: boolean }
  | { ok: false; fromDeviceId: string; automatic: boolean }

/** One conversation's history, as collected for a transfer. */
export interface ChannelHistory {
  channelId: string
  items: HistoryTransferItem[]
  lastSnippet: string
}

let armed: { userId: string; until: number } | null = null
const listeners = new Set<(event: HistoryReceiveEvent) => void>()

/**
 * Accept a history transfer on this device for the next few minutes. Returns
 * a function that stops accepting. While armed, pending to-device messages
 * are fetched every few seconds.
 */
export function armHistoryReceive(user: Pick<User, 'id'>): () => void {
  const session = { userId: user.id, until: Date.now() + RECEIVE_WINDOW_MS }
  armed = session
  const poll = setInterval(() => {
    if (armed === session && Date.now() < session.until) void processToDevice(user).catch(() => {})
  }, 3000)
  void processToDevice(user).catch(() => {})
  return () => {
    clearInterval(poll)
    if (armed === session) armed = null
  }
}

export function onHistoryReceived(listener: (event: HistoryReceiveEvent) => void): () => void {
  listeners.add(listener)
  return () => listeners.delete(listener)
}

/* ───────────────────────── automatic receive ───────────────────────── */

const autoKey = (userId: string) => `synvora:history-auto-until:${userId}`

/** Until when this device takes the automatic transfer (0: not now). */
function autoReceiveUntil(userId: string): number {
  try {
    const value = Number(localStorage.getItem(autoKey(userId)))
    return Number.isFinite(value) ? value : 0
  } catch {
    return 0
  }
}

function setAutoReceiveUntil(userId: string, until: number) {
  try {
    if (until > 0) localStorage.setItem(autoKey(userId), String(until))
    else localStorage.removeItem(autoKey(userId))
  } catch {
    // Storage blocked: the window then lasts for this page only.
  }
  autoMemory.set(userId, until)
}
const autoMemory = new Map<string, number>()

function receiveMode(userId: string): 'manual' | 'automatic' | null {
  const now = Date.now()
  if (armed && armed.userId === userId && now < armed.until) return 'manual'
  if (Math.max(autoReceiveUntil(userId), autoMemory.get(userId) ?? 0) > now) return 'automatic'
  return null
}

// The user confirmed this device's code: the approving device sends the
// history as soon as it approves, so take it for a while.
window.addEventListener(THIS_DEVICE_CONFIRMED_EVENT, event => {
  const userId = (event as CustomEvent<{ userId?: string }>).detail?.userId
  if (!userId) return
  setAutoReceiveUntil(userId, Date.now() + AUTO_RECEIVE_WINDOW_MS)
  void retryDeferred()
})

/* ───────────────────────── receiving ───────────────────────── */

interface Incoming {
  senderUserId: string
  senderDeviceId: string
  content: unknown
  senderKey: string
  at: number
}

/// Transfers whose sender this device could not check yet (it is still
/// being approved): checked again when its identity state changes.
const deferred: Incoming[] = []
const MAX_DEFERRED = 4
let retrying = false

window.addEventListener(CROSS_SIGNING_EVENT, () => {
  void retryDeferred()
})

async function retryDeferred() {
  if (retrying || deferred.length === 0) return
  retrying = true
  try {
    for (const incoming of deferred.splice(0)) {
      if (Date.now() - incoming.at > AUTO_RECEIVE_WINDOW_MS) continue
      await receive(incoming, true)
    }
  } finally {
    retrying = false
  }
}

onToDeviceKind(HISTORY_TRANSFER_KIND, async (senderUserId, senderDeviceId, content, senderKey) => {
  await receive({ senderUserId, senderDeviceId, content, senderKey, at: Date.now() }, false)
})

async function receive(incoming: Incoming, retry: boolean) {
  const { senderUserId, senderDeviceId, content, senderKey } = incoming
  // Only from another device of the account signed in here: history is
  // never taken from (or stored for) any other account.
  if (senderUserId !== currentE2eeViewer()) return
  const self = getStoredDeviceId(senderUserId)
  if (!self || senderDeviceId === self) return
  const message = parseTransferKeyMessage(content)
  if (!message) return
  // Only a device current in the account's device list may hand over
  // history, with the key Olm authenticated.
  const approved = await approvedOwnSender(senderUserId, senderDeviceId, senderKey).catch(() => null)
  const mode = receiveMode(senderUserId)
  if (!approved || !mode) {
    // Sent right after the approval, before this device finished it (or
    // before the user confirmed the code here): wait for that.
    // Kept only while this device is being approved (the window opens when
    // the user confirms its code) or "Receive history" is open.
    const waiting = crossSigningStatus().state !== 'ready' || mode !== null
    if (!retry && waiting && deferred.length < MAX_DEFERRED) deferred.push(incoming)
    return
  }
  const automatic = mode === 'automatic'
  const emit = (event: HistoryReceiveEvent) => {
    for (const listener of listeners) listener(event)
    window.dispatchEvent(new CustomEvent<HistoryReceiveEvent>(HISTORY_RECEIVED_EVENT, { detail: event }))
  }
  try {
    const transfer = await usersApi.getDeviceTransfer(message.transfer_id)
    if (!transfer?.blob) throw new Error('History transfer blob not found')
    const { items, sessions } = await openHistoryBundle(transfer.blob, message, {
      userId: senderUserId,
      transferId: message.transfer_id,
      senderDeviceId,
      receiverDeviceId: self,
    })
    const count = await importHistoryItems(senderUserId, items)
    await refreshImportedHistoryCache(senderUserId)
    // The sessions let this device read the originals (and their photos).
    await importSessionsFromOwnDevice({ id: senderUserId }, senderDeviceId, sessions).catch(() => 0)
    // Open chats show the received messages now, not after a reload.
    window.dispatchEvent(new CustomEvent(IMPORTED_HISTORY_EVENT))
    await usersApi.consumeDeviceTransfer(message.transfer_id).catch(() => {})
    if (armed?.userId === senderUserId) armed = null
    if (automatic) setAutoReceiveUntil(senderUserId, 0)
    emit({ ok: true, count: Math.max(count, items.length), fromDeviceId: senderDeviceId, automatic })
  } catch {
    emit({ ok: false, fromDeviceId: senderDeviceId, automatic })
  }
}

/* ───────────────────────── sending ───────────────────────── */

/**
 * The devices history can be sent to: the account's other devices its
 * identity approved. Empty when this device is not approved itself.
 */
export async function historyTargets(user: Pick<User, 'id'>): Promise<HistoryTarget[]> {
  const approved = await approvedOwnDevices(user.id, true)
  if (approved.length === 0) return []
  const names = new Map<string, string>()
  try {
    for (const device of await usersApi.listDevices()) names.set(device.id, device.device_name)
  } catch {
    // Names are cosmetic; the ids still identify the devices.
  }
  return approved.map(device => ({
    deviceId: device.device_id,
    identityKey: device.identity_key,
    // The end of the id too: the receiver shows the same label.
    name: `${names.get(device.device_id) ?? device.device_id} · ${device.device_id.slice(-4)}`,
  }))
}

function newestFirst(a: { last_message_id?: string }, b: { last_message_id?: string }): number {
  const left = BigInt(a.last_message_id ?? '0')
  const right = BigInt(b.last_message_id ?? '0')
  return left === right ? 0 : left > right ? -1 : 1
}

/**
 * The history this device can read, per conversation: the DMs (most recent
 * first, at most `maxChannels`) and anything already loaded here. Messages
 * this device holds only as transferred text are passed on too.
 */
let loadedMessages: () => Record<string, Message[]> = () => ({})

/** Lets the app hand over the messages it has loaded (set by the message store). */
export function setLoadedMessagesSource(source: () => Record<string, Message[]>): void {
  loadedMessages = source
}

export async function collectHistory(userId: string, maxChannels = Infinity): Promise<ChannelHistory[]> {
  // Snapshot once — do not subscribe, or a panel calling this would run
  // again on every incoming message.
  const storeMessages = loadedMessages()
  const channelIds: string[] = []
  try {
    const dms = (await usersApi.myDms()).filter(dm => /^[0-9]{1,24}$/.test(dm.last_message_id ?? '0'))
    for (const dm of dms.sort(newestFirst)) channelIds.push(dm.id)
  } catch {
    // Fall back to whatever is already loaded locally.
  }
  for (const id of Object.keys(storeMessages)) if (!channelIds.includes(id)) channelIds.push(id)

  const histories: ChannelHistory[] = []
  let total = 0
  for (const channelId of channelIds.slice(0, maxChannels)) {
    if (total >= MAX_TRANSFER_ITEMS) break
    let messages: Message[] = storeMessages[channelId] ?? []
    if (messages.length < MESSAGES_PER_CHANNEL) {
      const fetched = await channelsApi.messages(channelId, { limit: MESSAGES_PER_CHANNEL }).catch(() => null)
      if (fetched && fetched.length >= messages.length) messages = fetched
    }
    const items: HistoryTransferItem[] = []
    for (const message of messages) {
      if (!message.ciphertext) continue
      const ref = { channelId, messageId: message.id, authorId: message.author_id }
      let content: string | undefined
      try {
        // v3 without waiting for keys: one to-device drain per unreadable
        // message would flood the server.
        if (isV3Ciphertext(message.ciphertext)) {
          const result = await decryptV3({ userId, channelId, authorId: message.author_id, messageId: message.id, ciphertext: message.ciphertext })
          if (result.status !== 'ok') throw new Error('unreadable')
          content = result.text
        } else {
          content = await decryptMessageText(userId, message)
        }
      } catch {
        // Not readable here, unless it was transferred to this device.
        content = getImportedContent(userId, ref)
      }
      if (content === undefined) continue
      items.push({ ...ref, content, createdAt: message.created_at })
    }
    if (items.length === 0) continue
    items.sort((a, b) => Date.parse(a.createdAt) - Date.parse(b.createdAt))
    const kept = items.slice(-(MAX_TRANSFER_ITEMS - total))
    total += kept.length
    histories.push({ channelId, items: kept, lastSnippet: kept[kept.length - 1].content.slice(0, 60) })
  }
  return histories
}

/** The Megolm sessions this device holds for `channelIds` (all when omitted). */
export async function sessionsFor(user: Pick<User, 'id'>, channelIds?: Set<string>): Promise<TransferSession[]> {
  const sessions = (await exportSessionsForBackup(user).catch(() => []))
    .filter(session => !channelIds || channelIds.has(session.channel_id)) as unknown as TransferSession[]
  return sessions.slice(-MAX_TRANSFER_SESSIONS)
}

/** Send `items` (and `sessions`) to `target`. Throws when it cannot be done safely. */
export async function sendHistory(
  user: Pick<User, 'id'>,
  target: HistoryTarget,
  items: HistoryTransferItem[],
  sessions: TransferSession[] = [],
): Promise<number> {
  const self = getStoredDeviceId(user.id)
  if (!self) throw new Error('This device is not registered')
  const stillApproved = (await approvedOwnDevices(user.id, true))
    .some(device => device.device_id === target.deviceId && device.identity_key === target.identityKey)
  if (!stillApproved) throw new Error('That device is no longer approved')

  const transfer = await usersApi.createDeviceTransfer(randomTransferLabel())
  try {
    const sealed = await sealHistory(items, {
      userId: user.id,
      transferId: transfer.id,
      senderDeviceId: self,
      receiverDeviceId: target.deviceId,
    }, sessions)
    await usersApi.uploadDeviceTransferBlob(transfer.id, sealed.blob, { v: 2, item_count: items.length })
    const queued = await sendToOwnDeviceV3(user, target.deviceId, target.identityKey, HISTORY_TRANSFER_KIND, {
      transfer_id: transfer.id,
      key: sealed.key,
      sha256: sealed.sha256,
      item_count: items.length,
    })
    if (!queued) throw new Error('The other device could not be reached')
  } catch (cause) {
    await usersApi.consumeDeviceTransfer(transfer.id).catch(() => {})
    throw cause
  }
  return items.length
}

/* ───────────────────────── automatic send ───────────────────────── */

/// Devices this page already sent the automatic transfer to.
const autoSent = new Set<string>()

// This device just approved another one: send it the history, so the user
// finds their conversations there without doing anything else.
window.addEventListener(OWN_DEVICE_APPROVED_EVENT, event => {
  const detail = (event as CustomEvent<OwnDeviceApprovedDetail>).detail
  if (!detail || autoSent.has(detail.deviceId)) return
  autoSent.add(detail.deviceId)
  void autoSend(detail).catch(error => {
    autoSent.delete(detail.deviceId)
    console.warn('Automatic history transfer failed', error)
  })
})

async function autoSend(detail: OwnDeviceApprovedDetail) {
  const user = { id: detail.userId }
  const histories = await collectHistory(detail.userId, AUTO_MAX_CHANNELS)
  const sessions = await sessionsFor(user)
  const items = histories.flatMap(history => history.items)
  if (items.length === 0 && sessions.length === 0) return
  await sendHistory(user, { deviceId: detail.deviceId, identityKey: detail.identityKey, name: '' }, items, sessions)
}
