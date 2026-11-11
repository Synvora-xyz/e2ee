import { renamedKey } from './legacyNames'

const DB_NAME = 'synvora-secure-store'
const STORE_NAME = 'secrets'
const DB_VERSION = 1

let openDbPromise: Promise<IDBDatabase> | null = null

function ensureIndexedDb(): IDBFactory {
  if (typeof window === 'undefined' || !window.indexedDB) {
    throw new Error('Secure browser storage is unavailable in this environment')
  }
  return window.indexedDB
}

function openDatabase(): Promise<IDBDatabase> {
  if (openDbPromise) {
    return openDbPromise
  }

  const indexedDb = ensureIndexedDb()
  openDbPromise = new Promise((resolve, reject) => {
    const request = indexedDb.open(DB_NAME, DB_VERSION)

    request.onupgradeneeded = () => {
      const db = request.result
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME)
      }
    }

    request.onsuccess = () => resolve(request.result)
    request.onerror = () => reject(request.error ?? new Error('Could not open secure browser storage'))
  })

  // Keys stored under pre-rename names (legacyNames.ts) move to their
  // current names before the first read.
  openDbPromise = openDbPromise.then(async db => {
    await renameLegacyKeys(db)
    return db
  })
  return openDbPromise
}

/// Rename keys stored under pre-rename names in place (one transaction:
/// copy, then delete the old key; a value already under the new name wins).
function renameLegacyKeys(db: IDBDatabase): Promise<void> {
  return new Promise(resolve => {
    const tx = db.transaction(STORE_NAME, 'readwrite')
    const store = tx.objectStore(STORE_NAME)
    const request = store.openCursor()
    request.onsuccess = () => {
      const cursor = request.result
      if (!cursor) return
      const key = cursor.primaryKey
      const current = typeof key === 'string' ? renamedKey(key) : null
      if (current) {
        const value = cursor.value
        const existing = store.getKey(current)
        existing.onsuccess = () => {
          if (existing.result === undefined) store.put(value, current)
          store.delete(key)
        }
      }
      cursor.continue()
    }
    tx.oncomplete = () => resolve()
    tx.onerror = () => resolve()
    tx.onabort = () => resolve()
  })
}

async function withStore<T>(
  mode: IDBTransactionMode,
  action: (store: IDBObjectStore) => IDBRequest<T>,
): Promise<T> {
  const db = await openDatabase()
  return new Promise<T>((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, mode)
    const store = tx.objectStore(STORE_NAME)
    const request = action(store)

    request.onsuccess = () => resolve(request.result)
    request.onerror = () => reject(request.error ?? new Error('IndexedDB request failed'))
    tx.onerror = () => reject(tx.error ?? new Error('IndexedDB transaction failed'))
  })
}

export async function getBrowserStoredValue<T = unknown>(key: string): Promise<T | null> {
  const value = await withStore<unknown>('readonly', store => store.get(key))
  return value == null ? null : value as T
}

export async function setBrowserStoredValue(key: string, value: unknown): Promise<void> {
  await withStore('readwrite', store => store.put(value, key))
}

export async function removeBrowserStoredValue(key: string): Promise<void> {
  await withStore('readwrite', store => store.delete(key))
}

export async function listBrowserStoredKeys(): Promise<string[]> {
  const keys = await withStore<IDBValidKey[]>('readonly', store => store.getAllKeys())
  return keys
    .map(key => (typeof key === 'string' ? key : null))
    .filter((key): key is string => Boolean(key))
}

export async function getBrowserSecret(key: string): Promise<string | null> {
  const value = await getBrowserStoredValue<unknown>(key)
  return typeof value === 'string' ? value : null
}

export async function setBrowserSecret(key: string, value: string): Promise<void> {
  await setBrowserStoredValue(key, value)
}

export async function removeBrowserSecret(key: string): Promise<void> {
  await removeBrowserStoredValue(key)
}

export async function migrateLegacySecretFromLocalStorage(storageKey: string): Promise<void> {
  if (typeof window === 'undefined') return
  const legacyValue = window.localStorage.getItem(storageKey)
  if (!legacyValue) return
  await setBrowserSecret(storageKey, legacyValue)
  window.localStorage.removeItem(storageKey)
}

export async function migrateLegacySecretsByPrefix(prefixes: string[]): Promise<void> {
  if (typeof window === 'undefined') return
  const keys: string[] = []
  for (let index = 0; index < window.localStorage.length; index += 1) {
    const key = window.localStorage.key(index)
    if (!key) continue
    if (prefixes.some(prefix => key.startsWith(prefix))) {
      keys.push(key)
    }
  }

  for (const key of keys) {
    await migrateLegacySecretFromLocalStorage(key)
  }
}
