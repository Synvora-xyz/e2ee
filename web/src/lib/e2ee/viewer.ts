import {
  getBrowserStoredValue,
  removeBrowserStoredValue,
  setBrowserStoredValue,
} from '../browserSecretStore'
import { storedDeviceAccounts } from '../deviceIdentity'
import { bumpTrustGeneration } from './trustGeneration'

/**
 * The account signed in on this browser, for E2EE state that belongs to it:
 * device pins, sender identity pins, strict mode. Every such record is keyed
 * by `viewer:contact`, so signing in with another account on the same browser
 * never inherits the first account's trust decisions. Set by the auth store
 * (src/store/authStore.ts) whenever the signed-in user changes.
 */
let viewer: string | null = null

export function setE2eeViewer(userId: string | null | undefined): void {
  const next = userId?.trim() || null
  if (next !== viewer) bumpTrustGeneration()
  viewer = next
}

/** The signed-in account, or null when signed out. */
export function currentE2eeViewer(): string | null {
  return viewer
}

/** The signed-in account; throws when there is none (nothing to trust yet). */
export function e2eeViewer(): string {
  if (!viewer) throw new Error('No account is signed in on this device')
  return viewer
}

/**
 * Records written before they were scoped to an account carry no owner. They
 * are adopted only by the account that created them without doubt: the one
 * and only account that ever registered a device on this browser. With two or
 * more, the old records are ignored (pins are rebuilt on first use, and
 * verifications must be redone) rather than handed to the wrong account.
 */
export function ownsUnscopedRecords(account: string): boolean {
  if (typeof window === 'undefined') return false
  const accounts = new Set(storedDeviceAccounts())
  return accounts.size === 1 && accounts.has(account)
}

/** Read a per-account value, adopting its pre-scoping copy once (see above). */
export async function readViewerScoped<T>(scopedKey: string, unscopedKey: string): Promise<T | null> {
  const value = await getBrowserStoredValue<T>(scopedKey)
  if (value != null) return value
  if (!ownsUnscopedRecords(e2eeViewer())) return null
  const legacy = await getBrowserStoredValue<T>(unscopedKey)
  if (legacy == null) return null
  await setBrowserStoredValue(scopedKey, legacy)
  await removeBrowserStoredValue(unscopedKey)
  return legacy
}

/** Same as {@link readViewerScoped}, for small flags kept in localStorage. */
export function readViewerScopedFlag(scopedKey: string, unscopedKey: string): string | null {
  if (typeof window === 'undefined') return null
  const value = window.localStorage.getItem(scopedKey)
  if (value != null) return value
  if (!ownsUnscopedRecords(e2eeViewer())) return null
  const legacy = window.localStorage.getItem(unscopedKey)
  if (legacy == null) return null
  window.localStorage.setItem(scopedKey, legacy)
  window.localStorage.removeItem(unscopedKey)
  return legacy
}
