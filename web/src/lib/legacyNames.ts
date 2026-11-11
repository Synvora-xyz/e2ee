/**
 * Synvora was called Hearth before it was renamed: versions from then stored
 * this browser's data under `hearth*` names. Each store moves its own data to
 * the new names before it is first used (localStorage here, run first thing
 * at start-up; browserSecretStore.ts for its IndexedDB keys). Web Locks are
 * taken under both names while older tabs may still be open. No runtime
 * imports.
 */

export const LEGACY_PREFIX = 'hearth'
export const PREFIX = 'synvora'

/**
 * Run `body` holding the Web Lock `name` and its pre-rename name too: a tab
 * still running an older version takes only the old one, and the two must
 * still exclude each other.
 */
export function requestRenamedLock<T>(name: string, body: () => Promise<T>): Promise<T> {
  const legacy = renamedFrom(name)
  return navigator.locks.request(name, () =>
    legacy ? navigator.locks.request(legacy, body) : body(),
  ) as Promise<T>
}

/** The pre-rename name of a current name, or null. */
export function renamedFrom(name: string): string | null {
  return name.startsWith(PREFIX) ? LEGACY_PREFIX + name.slice(PREFIX.length) : null
}

/** The current name of a key stored under its pre-rename name, or null. */
export function renamedKey(key: string): string | null {
  return key.startsWith(LEGACY_PREFIX) ? PREFIX + key.slice(LEGACY_PREFIX.length) : null
}

/**
 * Move localStorage keys to their current names. A value already stored
 * under the new name wins; the old key is removed only once the new one holds
 * a value.
 */
export function migrateLocalStorage(storage: Storage | undefined = globalThis.localStorage): void {
  if (!storage) return
  try {
    const legacy: string[] = []
    for (let i = 0; i < storage.length; i += 1) {
      const key = storage.key(i)
      if (key && renamedKey(key)) legacy.push(key)
    }
    for (const key of legacy) {
      const current = renamedKey(key)!
      const value = storage.getItem(key)
      if (value === null) continue
      if (storage.getItem(current) === null) storage.setItem(current, value)
      if (storage.getItem(current) !== null) storage.removeItem(key)
    }
  } catch {
    // Storage blocked or full: the old keys stay, nothing is lost.
  }
}
