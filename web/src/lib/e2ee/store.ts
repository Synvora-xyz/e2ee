/// Local persistence for the v3 engine (IndexedDB).
///
/// Everything stored is a vodozemac pickle (already encrypted under the
/// device's pickle key) or non-secret metadata. The 32-byte pickle key itself
/// is kept wrapped by a non-extractable AES-GCM key, so the raw key never
/// sits in storage.

const DB_NAME = 'synvora-e2ee-v3'
const STORE = 'kv'
const DB_VERSION = 1

let dbPromise: Promise<IDBDatabase> | null = null

function openDb(): Promise<IDBDatabase> {
  dbPromise ??= new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, DB_VERSION)
    request.onupgradeneeded = () => {
      if (!request.result.objectStoreNames.contains(STORE)) request.result.createObjectStore(STORE)
    }
    request.onsuccess = () => resolve(request.result)
    request.onerror = () => {
      dbPromise = null
      reject(request.error ?? new Error('Could not open the E2EE store'))
    }
  })
  return dbPromise
}

function run<T>(mode: IDBTransactionMode, body: (store: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  return openDb().then(db => new Promise<T>((resolve, reject) => {
    const tx = db.transaction(STORE, mode)
    const request = body(tx.objectStore(STORE))
    request.onsuccess = () => resolve(request.result)
    request.onerror = () => reject(request.error ?? new Error('E2EE store request failed'))
  }))
}

export function kvGet<T>(key: string): Promise<T | undefined> {
  return run<T | undefined>('readonly', store => store.get(key) as IDBRequest<T | undefined>)
}

export async function kvSet(key: string, value: unknown): Promise<void> {
  await run('readwrite', store => store.put(value, key))
}

export async function kvDelete(key: string): Promise<void> {
  await run('readwrite', store => store.delete(key))
}

/// Atomically store `value` under `key` unless the key already holds a value;
/// returns what the key holds afterwards. One transaction, so two tabs can
/// never both claim the same key.
export function kvClaim(key: string, value: string): Promise<string> {
  return openDb().then(db => new Promise<string>((resolve, reject) => {
    const tx = db.transaction(STORE, 'readwrite')
    const store = tx.objectStore(STORE)
    let result = value
    const read = store.get(key)
    read.onsuccess = () => {
      if (typeof read.result === 'string') result = read.result
      else store.put(value, key)
    }
    tx.oncomplete = () => resolve(result)
    tx.onerror = () => reject(tx.error ?? new Error('E2EE store request failed'))
    tx.onabort = () => reject(tx.error ?? new Error('E2EE store transaction aborted'))
  }))
}

interface WrappedPickleKey {
  wrappingKey: CryptoKey
  iv: Uint8Array<ArrayBuffer>
  ciphertext: ArrayBuffer
}

const pickleKeys = new Map<string, Promise<Uint8Array>>()

/// The device's 32-byte pickle key (created on first use; unwrapped once per
/// page load).
export function loadPickleKey(scope: string): Promise<Uint8Array> {
  let pending = pickleKeys.get(scope)
  if (!pending) {
    pending = unwrapPickleKey(scope)
    pending.catch(() => pickleKeys.delete(scope))
    pickleKeys.set(scope, pending)
  }
  return pending
}

async function unwrapPickleKey(scope: string): Promise<Uint8Array> {
  const storageKey = `pickle-key:${scope}`
  const existing = await kvGet<WrappedPickleKey>(storageKey)
  if (existing) {
    const raw = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: existing.iv }, existing.wrappingKey, existing.ciphertext)
    return new Uint8Array(raw)
  }
  const pickleKey = crypto.getRandomValues(new Uint8Array(32))
  const wrappingKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, wrappingKey, pickleKey)
  await kvSet(storageKey, { wrappingKey, iv, ciphertext } satisfies WrappedPickleKey)
  return pickleKey
}

/// Every key starting with `prefix`.
export function kvKeys(prefix: string): Promise<string[]> {
  return run<IDBValidKey[]>('readonly', store => store.getAllKeys(IDBKeyRange.bound(prefix, `${prefix}￿`)))
    .then(keys => keys.map(String))
}
