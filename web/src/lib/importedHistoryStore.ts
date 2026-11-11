import type { HistoryTransferItem } from './deviceHistoryTransfer'

/**
 * Local store for message history explicitly transferred to this device (from
 * another of the account's devices, or shared by a chat member). These are
 * messages this device could not otherwise decrypt (they were never encrypted
 * to its key), so we keep the verified plaintext here and use it as a fallback
 * when rendering a conversation.
 *
 * Every record belongs to the account that imported it and to the chat,
 * message and author it was imported for, and is only ever returned for that
 * exact combination: the server cannot have it shown under another chat or
 * author by reusing the message id, and another account signing in on this
 * browser sees nothing of it. Same rules as
 * mobile/lib/core/storage/imported_history_store.dart.
 *
 * No runtime imports, so web/test/imported-history.test.mjs runs it as is.
 */

/** Where an imported plaintext belongs. */
export interface ImportedMessageRef {
  channelId: string
  messageId: string
  authorId: string
}

export interface StoredImportedItem extends ImportedMessageRef {
  /** `viewer|channel|message|author`: the record's key. */
  key: string
  viewerId: string
  content: string
  createdAt: string
}

/** A record of the store before it was scoped to an account (DB version 1). */
export interface LegacyImportedItem extends ImportedMessageRef {
  content: string
  createdAt: string
}

/** Persistence, swappable in tests. The default is IndexedDB. */
export interface ImportedHistoryBackend {
  forViewer(viewerId: string): Promise<StoredImportedItem[]>
  put(items: StoredImportedItem[]): Promise<void>
  legacy(): Promise<LegacyImportedItem[]>
  clearLegacy(): Promise<void>
}

const ID = /^[0-9]{1,24}$/

export function importedRecordKey(viewerId: string, ref: ImportedMessageRef): string {
  return [viewerId, ref.channelId, ref.messageId, ref.authorId].join('|')
}

function validRef(ref: Partial<ImportedMessageRef>): ref is ImportedMessageRef {
  return typeof ref.channelId === 'string' && ID.test(ref.channelId)
    && typeof ref.messageId === 'string' && ID.test(ref.messageId)
    && typeof ref.authorId === 'string' && ID.test(ref.authorId)
}

/* ───────────────────────── IndexedDB ───────────────────────── */

const DB_NAME = 'synvora-imported-history'
const DB_VERSION = 2
const LEGACY_STORE = 'messages'
const STORE = 'messages-v2'

let dbPromise: Promise<IDBDatabase> | null = null

function openDb(): Promise<IDBDatabase> {
  if (dbPromise) return dbPromise
  if (typeof window === 'undefined' || !window.indexedDB) {
    return Promise.reject(new Error('IndexedDB unavailable'))
  }
  dbPromise = new Promise((resolve, reject) => {
    const request = window.indexedDB.open(DB_NAME, DB_VERSION)
    request.onupgradeneeded = () => {
      const db = request.result
      if (!db.objectStoreNames.contains(STORE)) {
        const store = db.createObjectStore(STORE, { keyPath: 'key' })
        store.createIndex('viewerId', 'viewerId', { unique: false })
      }
    }
    request.onsuccess = () => resolve(request.result)
    request.onerror = () => reject(request.error ?? new Error('Could not open imported-history store'))
  })
  return dbPromise
}

function requestResult<T>(request: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result)
    request.onerror = () => reject(request.error ?? new Error('Imported-history store request failed'))
  })
}

const indexedDbBackend: ImportedHistoryBackend = {
  async forViewer(viewerId) {
    const db = await openDb()
    const index = db.transaction(STORE, 'readonly').objectStore(STORE).index('viewerId')
    return (await requestResult(index.getAll(viewerId))) as StoredImportedItem[]
  },
  async put(items) {
    const db = await openDb()
    const tx = db.transaction(STORE, 'readwrite')
    const store = tx.objectStore(STORE)
    for (const item of items) store.put(item)
    await new Promise<void>((resolve, reject) => {
      tx.oncomplete = () => resolve()
      tx.onerror = () => reject(tx.error ?? new Error('Failed to import history'))
    })
  },
  async legacy() {
    const db = await openDb()
    if (!db.objectStoreNames.contains(LEGACY_STORE)) return []
    return (await requestResult(db.transaction(LEGACY_STORE, 'readonly').objectStore(LEGACY_STORE).getAll())) as LegacyImportedItem[]
  },
  async clearLegacy() {
    const db = await openDb()
    if (!db.objectStoreNames.contains(LEGACY_STORE)) return
    await requestResult(db.transaction(LEGACY_STORE, 'readwrite').objectStore(LEGACY_STORE).clear())
  },
}

let backend: ImportedHistoryBackend = indexedDbBackend

export function setImportedHistoryBackendForTests(next: ImportedHistoryBackend | null): void {
  backend = next ?? indexedDbBackend
  cacheViewer = null
  memoryCache.clear()
  loading = null
}

/* ───────────────────────── import and lookup ───────────────────────── */

/** Store verified items for `viewerId`. Returns how many were stored. */
export async function importHistoryItems(viewerId: string, items: HistoryTransferItem[]): Promise<number> {
  const records: StoredImportedItem[] = []
  for (const item of items) {
    if (!validRef(item) || typeof item.content !== 'string' || !item.content) continue
    const ref = { channelId: item.channelId, messageId: item.messageId, authorId: item.authorId }
    records.push({ ...ref, key: importedRecordKey(viewerId, ref), viewerId, content: item.content, createdAt: item.createdAt })
  }
  if (records.length === 0) return 0
  await backend.put(records)
  return records.length
}

/** In-memory copy for the signed-in account, so the chat render path stays synchronous. */
const memoryCache = new Map<string, string>()
let cacheViewer: string | null = null
let loading: Promise<void> | null = null

/**
 * Load `viewerId`'s imported history (null: signed out, nothing). Records
 * from before the store was scoped carry chat and author but no account: they
 * are adopted only when `adoptUnscoped` says this browser never had another
 * account (e2ee/viewer.ts `ownsUnscopedRecords`), and ignored otherwise.
 */
export function warmImportedHistoryCache(viewerId: string | null, adoptUnscoped = false): Promise<void> {
  if (viewerId === cacheViewer && loading) return loading
  cacheViewer = viewerId
  memoryCache.clear()
  loading = viewerId ? load(viewerId, adoptUnscoped) : Promise.resolve()
  return loading
}

async function load(viewerId: string, adoptUnscoped: boolean): Promise<void> {
  try {
    if (adoptUnscoped) {
      const legacy = await backend.legacy()
      if (legacy.length > 0) {
        await importHistoryItems(viewerId, legacy)
        await backend.clearLegacy()
      }
    }
    const records = await backend.forViewer(viewerId)
    if (cacheViewer !== viewerId) return
    for (const record of records) {
      if (record.viewerId === viewerId && record.key === importedRecordKey(viewerId, record)) {
        memoryCache.set(record.key, record.content)
      }
    }
  } catch {
    // Store unavailable; imported history simply won't be shown.
  }
}

/**
 * The plaintext `viewerId` imported for exactly this chat, message and
 * author (after warm-up); undefined for any other account, chat or author.
 */
export function getImportedContent(viewerId: string | null | undefined, ref: ImportedMessageRef): string | undefined {
  if (!viewerId || viewerId !== cacheViewer) return undefined
  return memoryCache.get(importedRecordKey(viewerId, ref))
}

/**
 * Reload after an import by `viewerId`; nothing when another account signed
 * in meanwhile (its cache is never switched to the importing account).
 */
export async function refreshImportedHistoryCache(viewerId: string): Promise<void> {
  if (viewerId !== cacheViewer) return
  loading = null
  cacheViewer = null
  await warmImportedHistoryCache(viewerId)
}
