/**
 * The E2EE key backup: what goes in it, how it is uploaded, and how a device
 * restores from it. Encryption is in ../e2eeBackup.ts.
 *
 * Contents: this device's identity and message keys, the Megolm sessions it
 * can read, and the account's cross-signing keys when this device holds them
 * (restoring them approves the restoring device).
 *
 * The backup is protected by a random recovery key that the app generates
 * and shows; it is never stored on the device. The account has one backup:
 * updating it needs the recovery key that opens the current one, so the key
 * the user wrote down always stays the valid one. A new key replaces it only
 * when the user asks for one.
 */

import { ApiError, usersApi, type E2eeBackupInfo, type User } from '../api'
import { exportIdentityStateForBackup, importIdentityStateFromBackup } from '../deviceIdentity'
import {
  BACKUP_VERSION,
  decryptBackup,
  encryptBackupWithRecoveryKey,
  generateRecoveryKey,
  isRecoveryKey,
} from '../e2eeBackup'
import {
  ensureCurrentDeviceMessageE2eeReady,
  exportMessageIdentityForBackup,
  importMessageIdentityFromBackup,
} from '../messageE2ee'
import {
  checkCrossSigningBackup,
  ensureCrossSigning,
  exportCrossSigningForBackup,
  restoreCrossSigningFromBackup,
  type CheckedBackup,
} from './crossSigning'
import { restoreBackupInOrder } from './identitySync'
import { exportSessionsForBackup, importSessionsFromBackup, resignV3Bundle } from './v3'

interface BackupPayload {
  v: number
  created_at?: string
  identity?: {
    public_key_b64?: string
    private_key_pkcs8_b64?: string
    device_id?: string
  }
  messaging_identity?: {
    device_id?: string
    public_key_b64?: string
    private_key_pkcs8_b64?: string
    legacy_public_key_b64?: string
    legacy_private_key_pkcs8_b64?: string
  }
  megolm_sessions?: unknown[]
  cross_signing?: string | null
}

export type BackupErrorCode =
  /** A backup protected by a recovery key exists: updating it needs that key. */
  | 'recovery-key-required'
  /** The key or passphrase does not open the stored backup. */
  | 'wrong-secret'
  /** The stored backup decrypts but is not a valid backup. */
  | 'damaged'
  /** The backup holds a different account identity from the current one. */
  | 'identity-mismatch'
  /** Another device stored a newer backup meanwhile; it was kept. */
  | 'changed'
  /** The account identity could not be restored; nothing else was. */
  | 'identity-failed'
  /** This device's conversation keys could not be exported; nothing was uploaded. */
  | 'sessions-failed'
  | 'not-found'

export class BackupError extends Error {
  constructor(readonly code: BackupErrorCode) {
    super(code)
    this.name = 'BackupError'
  }
}

export interface UploadResult {
  updatedAt: string
  /** Set when the backup uses a new recovery key: show it to the user once. */
  newRecoveryKey: string | null
}

/**
 * Upload a fresh backup of this device's keys.
 *
 * - `recoveryKey`: the key of the account's current backup, required when one
 *   protected by a recovery key exists; it keeps protecting the new backup.
 * - `newKey`: replace the recovery key (the old one stops working).
 *
 * Without a current recovery-key backup (none yet, or an old passphrase
 * backup), a new key is generated and returned.
 */
export async function uploadBackup(
  user: Pick<User, 'id'>,
  deviceId: string | null,
  options: { recoveryKey?: string; newKey?: boolean } = {},
): Promise<UploadResult> {
  let recoveryKey: string | null = null
  // The upload replaces exactly this backup, or none: if another device
  // stores one meanwhile, the server keeps the newer one (409).
  const current = await currentBackup()
  const expectedBackup = current ? await backupBlobSha256(current.blob) : null
  if (!options.newKey) {
    if (current && current.version >= BACKUP_VERSION) {
      const typed = options.recoveryKey?.trim() ?? ''
      if (!isRecoveryKey(typed)) throw new BackupError('recovery-key-required')
      await openBackup(current, typed)
      recoveryKey = typed
    }
  }
  const newRecoveryKey = recoveryKey ? null : generateRecoveryKey()

  // The account identity (cross-signing private keys), when this device
  // holds it: restoring the backup approves the new device. If its records
  // cannot be synced this stops here rather than replace the previous backup
  // with a copy missing the identity.
  const crossSigning = await exportCrossSigningForBackup(user)
  // Likewise the conversation keys: a backup without them would replace one
  // that can read the history.
  let megolmSessions: Awaited<ReturnType<typeof exportSessionsForBackup>>
  try {
    megolmSessions = await exportSessionsForBackup(user)
  } catch (cause) {
    console.warn('E2EE backup: conversation keys could not be exported', cause)
    throw new BackupError('sessions-failed')
  }
  const payload = {
    v: 1,
    created_at: new Date().toISOString(),
    identity: await exportIdentityStateForBackup(user.id),
    messaging_identity: await exportMessageIdentityForBackup(user.id),
    // E2EE v3 conversation keys (Megolm sessions) this browser can read.
    megolm_sessions: megolmSessions,
    cross_signing: crossSigning?.data ?? null,
  }
  const encrypted = await encryptBackupWithRecoveryKey(recoveryKey ?? newRecoveryKey!, payload)
  let saved: E2eeBackupInfo
  try {
    saved = await usersApi.upsertE2eeBackup({
      device_id: deviceId ?? undefined,
      version: encrypted.version,
      blob: encrypted.blob,
      metadata: encrypted.metadata,
      // Kept by the server only while this is still the account identity…
      expected_cross_signing_master: crossSigning?.master ?? null,
      // …and the backup this device read is still the stored one.
      expected_backup_sha256: expectedBackup,
    })
  } catch (cause) {
    if (cause instanceof ApiError && cause.status === 409) {
      const now = await currentBackup().catch(() => undefined)
      const nowHash = now ? await backupBlobSha256(now.blob) : now === null ? null : undefined
      if (nowHash !== undefined && nowHash !== expectedBackup) throw new BackupError('changed')
    }
    throw cause
  }
  return { updatedAt: saved.updated_at, newRecoveryKey }
}

/** Base64 SHA-256 of a backup blob (itself base64), as the server compares it. */
async function backupBlobSha256(blob: string): Promise<string> {
  const bytes = Uint8Array.from(atob(blob), char => char.charCodeAt(0))
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))
  let binary = ''
  for (const value of digest) binary += String.fromCharCode(value)
  return btoa(binary)
}

export interface RestoreResult {
  updatedAt: string
  /** The device id the restored identity belongs to, if any. */
  deviceId: string | null
  /** Restored from an old passphrase backup: suggest a new backup. */
  legacy: boolean
}

/**
 * Restore this device from the account's backup. `secret` is the recovery
 * key (or, for an old backup, its passphrase). Everything is checked before
 * anything on this device is replaced.
 */
export async function restoreBackup(user: User, secret: string): Promise<RestoreResult> {
  const backup = await currentBackup()
  if (!backup) throw new BackupError('not-found')
  const decrypted = await openBackup(backup, secret)
  const identityBackup = decrypted.identity
  if (!identityBackup) throw new BackupError('damaged')

  let identity: CheckedBackup | null = null
  if (typeof decrypted.cross_signing === 'string') {
    const checked = await checkCrossSigningBackup(user, decrypted.cross_signing)
    if (checked === 'damaged') throw new BackupError('damaged')
    if (checked === 'mismatch') throw new BackupError('identity-mismatch')
    identity = checked
  }

  // The account identity first: it is the step that can still be refused
  // (an approval or reset in another tab since the check), and then nothing
  // else on this device has been replaced.
  let identityFailed = false
  const checkedIdentity = identity
  const outcome = await restoreBackupInOrder({
    restoreIdentity: checkedIdentity
      ? async () => {
        try {
          return await restoreCrossSigningFromBackup(user, checkedIdentity)
        } catch {
          identityFailed = true
          return 'mismatch'
        }
      }
      : null,
    importKeys: async () => {
      await importIdentityStateFromBackup(user.id, identityBackup)
      // The restored identity key must vouch for this device's v3 bundle.
      void resignV3Bundle(user).catch(() => undefined)
      if (decrypted.messaging_identity) {
        await importMessageIdentityFromBackup(user.id, decrypted.messaging_identity)
      }
      try {
        await ensureCurrentDeviceMessageE2eeReady(user)
      } catch {
        // The backup may be legacy-only; the privacy panel shows the setup state.
      }
      if (Array.isArray(decrypted.megolm_sessions)) {
        await importSessionsFromBackup(user, decrypted.megolm_sessions).catch(() => 0)
      }
    },
  })
  if (outcome === 'mismatch') throw new BackupError(identityFailed ? 'identity-failed' : 'identity-mismatch')
  // Signs this (restored) device with the restored identity.
  if (identity) await ensureCrossSigning(user)
  return {
    updatedAt: backup.updated_at,
    deviceId: identityBackup.device_id ?? null,
    legacy: backup.version < BACKUP_VERSION,
  }
}

/** The account's stored backup, or null when there is none. */
export async function currentBackup(): Promise<E2eeBackupInfo | null> {
  try {
    return (await usersApi.getE2eeBackup()) ?? null
  } catch (cause) {
    if (cause instanceof ApiError && cause.status === 404) return null
    throw cause
  }
}

async function openBackup(backup: E2eeBackupInfo, secret: string): Promise<BackupPayload> {
  let decrypted: BackupPayload
  try {
    decrypted = await decryptBackup<BackupPayload>(backup.version, secret, backup.blob)
  } catch {
    throw new BackupError('wrong-secret')
  }
  if (!decrypted || typeof decrypted !== 'object') throw new BackupError('damaged')
  return decrypted
}
