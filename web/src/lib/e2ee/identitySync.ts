/**
 * Pure pieces of the identity-records sync (crossSigning.ts): freshness,
 * causal revisions of decisions, when a restored device may trust its
 * records again, how far a chain may be followed, and the checkpoint
 * exchange between the account's devices. Tested in
 * web/test/identity-sync.test.mjs; mobile/lib/core/crypto/identity_sync.dart
 * follows the same rules.
 */

/**
 * Whether the records were synced since the last event that may have
 * changed them. Each sync takes a token when it starts; one started before
 * an invalidation cannot mark the records fresh (nor report success) when
 * it finishes after it.
 */
export class RecordsFreshness {
  private epoch = 0
  private readonly synced = new Set<string>()

  begin(): number {
    return this.epoch
  }

  invalidate(): void {
    this.epoch += 1
    this.synced.clear()
  }

  /** False when the records were invalidated since `token` was taken. */
  complete(viewerId: string, token: number): boolean {
    if (token !== this.epoch) return false
    this.synced.add(viewerId)
    return true
  }

  isFresh(viewerId: string): boolean {
    return this.synced.has(viewerId)
  }
}

export interface Checkpoint {
  version: number
  hash: string
}

/**
 * A device restored from a backup at version `restoredFloor` trusts its
 * records again only once an established device (not itself restored)
 * vouched for a version at least as recent as the backup's, and this device
 * verified the chain up to it (from the backup's checkpoint, so through the
 * vouched hash). An older checkpoint proves nothing about what changed
 * after the backup. `peer` only ever holds vouches ([vouchedPeer]).
 */
export function restoreUnlocked(input: {
  restoredFloor: number
  peer: Checkpoint | null
  verifiedVersion: number
}): boolean {
  const { restoredFloor, peer, verifiedVersion } = input
  return peer !== null && peer.version >= restoredFloor && verifiedVersion >= peer.version
}

/**
 * Whether a checkpoint another device sent can be held against this
 * device's history: a version this device still has to verify (the chain
 * check will meet it), or one whose hash it remembers. An older version it
 * no longer remembers cannot be compared, so it vouches for nothing.
 */
export function checkpointComparable(version: number, verifiedVersion: number, knownHash: string | undefined): boolean {
  return version > verifiedVersion || knownHash !== undefined
}

/**
 * The checkpoint to keep as "vouched for by another device" after `sender`
 * sent `checkpoint`. A device still restored from a backup knows nothing
 * past it, so it vouches for nothing: two restored devices cannot release
 * each other.
 */
export function vouchedPeer(current: Checkpoint | null, checkpoint: Checkpoint, senderRestored: boolean): Checkpoint | null {
  if (senderRestored) return current
  return current && current.version >= checkpoint.version ? current : checkpoint
}

/** What a decision made on this device was, exactly. */
export interface DecisionPrint { master: string; state: string; rev: number }

/**
 * Whether a record counts as trusted on a restored device: only a decision
 * made on this device since the restore, and only while the current record
 * is still exactly that decision (same master key, state and revision). A
 * later record about the same contact — from another restored device, say
 * — is not. `restoredLocal` is null when the device is not restored.
 */
export function restoredRecordTrusted(
  restoredLocal: Readonly<Record<string, DecisionPrint>> | null,
  contactId: string,
  record: { master: string; state: string; rev?: number } | undefined,
): boolean {
  if (restoredLocal === null) return true
  const print = restoredLocal[contactId]
  return Boolean(print && record && print.master === record.master && print.state === record.state && print.rev === (record.rev ?? 0))
}

/** Revision of a new decision about a contact: one past the one synced. */
export function nextRecordRev(existing: { rev?: number } | undefined): number {
  return (existing?.rev ?? 0) + 1
}

/**
 * Whether the decision this device wrote survived the merge. A concurrent
 * decision on the same revision may win (the more restrictive one); the
 * user must then be told rather than shown success.
 */
export function decisionKept(
  written: { master: string; state: string; rev?: number },
  merged: { master: string; state: string; rev?: number } | undefined,
): boolean {
  return merged !== undefined && merged.master === written.master && merged.state === written.state && (merged.rev ?? 0) === (written.rev ?? 0)
}

/** Longest chain a device follows in one sync (the server keeps no more). */
export const MAX_CHAIN_DISTANCE = 2000

function chainReachable(from: number, remoteVersion: number, oldest: number | null): boolean {
  return remoteVersion - from <= MAX_CHAIN_DISTANCE && (from === remoteVersion || (oldest !== null && oldest <= from + 1))
}

/**
 * Where to verify the chain to `remoteVersion` from. A device with a
 * history of its own (`verified`) only ever continues it: if the server no
 * longer keeps the link from there, it stays restricted ('stale') — taking
 * another device's checkpoint instead would accept a history it cannot
 * prove descends from its own, which is how a fork would be hidden. Only a
 * device with no history yet (just approved) starts from a checkpoint an
 * established device vouched for, or from version 1. Null: refuse.
 */
export function planChain(input: {
  verified: Checkpoint | null
  remoteVersion: number
  oldest: number | null
  peer: Checkpoint | null
}): { from: 'verified' | 'peer' | 'genesis'; version: number } | 'stale' | null {
  const { verified, remoteVersion, oldest, peer } = input
  if (verified) {
    if (remoteVersion < verified.version) return null
    return chainReachable(verified.version, remoteVersion, oldest) ? { from: 'verified', version: verified.version } : 'stale'
  }
  if (chainReachable(0, remoteVersion, oldest)) return { from: 'genesis', version: 0 }
  if (peer && peer.version <= remoteVersion && chainReachable(peer.version, remoteVersion, oldest)) {
    return { from: 'peer', version: peer.version }
  }
  return null
}

/**
 * The explicit "realign with my other devices" action, for a stale device:
 * the user accepts an established device's checkpoint as the new starting
 * point (decisions known only to this device may be lost, and divergence
 * before that point is not checked). Only a vouched checkpoint newer than
 * this device's own, and reachable, qualifies.
 */
export function realignTarget(input: {
  verified: Checkpoint | null
  remoteVersion: number
  oldest: number | null
  peer: Checkpoint | null
}): Checkpoint | null {
  const { verified, remoteVersion, oldest, peer } = input
  if (!peer || peer.version <= (verified?.version ?? 0) || peer.version > remoteVersion) return null
  return chainReachable(peer.version, remoteVersion, oldest) ? peer : null
}

export const GOSSIP_FIRST_RETRY_MS = 30_000
export const GOSSIP_MAX_RETRY_MS = 30 * 60_000

/**
 * Which of the account's devices still need this device's checkpoint. A
 * checkpoint counts as delivered only once the other device acknowledges it
 * (over Olm); until then it is sent again with backoff, so a server that
 * drops the first copies cannot keep two devices from comparing histories.
 */
export class CheckpointGossip {
  private tag: string | null = null
  private readonly devices = new Map<string, { acked: boolean; attempts: number; lastSent: number }>()

  constructor(private readonly now: () => number = Date.now) {}

  /** The checkpoint to deliver; a new one restarts delivery to everyone. */
  setCheckpoint(tag: string): void {
    if (tag === this.tag) return
    this.tag = tag
    this.devices.clear()
  }

  private retryDelay(attempts: number): number {
    return Math.min(GOSSIP_FIRST_RETRY_MS * 2 ** Math.max(0, attempts - 1), GOSSIP_MAX_RETRY_MS)
  }

  /** Devices to send to now: not acknowledged, and their backoff elapsed. */
  due(deviceIds: string[]): string[] {
    if (this.tag === null) return []
    const now = this.now()
    return deviceIds.filter(id => {
      const state = this.devices.get(id)
      if (!state) return true
      return !state.acked && now - state.lastSent >= this.retryDelay(state.attempts)
    })
  }

  /** A send was attempted (whether or not it went through). */
  noteSent(deviceId: string): void {
    const state = this.devices.get(deviceId) ?? { acked: false, attempts: 0, lastSent: 0 }
    state.attempts += 1
    state.lastSent = this.now()
    this.devices.set(deviceId, state)
  }

  /** The device acknowledged `tag`; an acknowledgement of an older one is ignored. */
  noteAck(deviceId: string, tag: string): void {
    if (tag !== this.tag) return
    const state = this.devices.get(deviceId) ?? { acked: false, attempts: 0, lastSent: 0 }
    state.acked = true
    this.devices.set(deviceId, state)
  }

  /** Milliseconds until the next retry is due, or null when nothing is pending. */
  nextRetryIn(deviceIds: string[]): number | null {
    if (this.tag === null) return null
    const now = this.now()
    let next: number | null = null
    for (const id of deviceIds) {
      const state = this.devices.get(id)
      if (!state) return 0
      if (state.acked) continue
      const wait = Math.max(0, state.lastSent + this.retryDelay(state.attempts) - now)
      next = next === null ? wait : Math.min(next, wait)
    }
    return next
  }

  reset(): void {
    this.tag = null
    this.devices.clear()
  }
}

export function checkpointTag(checkpoint: Checkpoint): string {
  return `${checkpoint.version}:${checkpoint.hash}`
}

/**
 * Whether a backup's identity may be restored on this device. The identity
 * is always the one derived from the backup's own private keys
 * (`backupMaster`); the server's word alone never decides. A device that
 * already trusts an identity (`anchor`) never swaps it for another one —
 * whatever the server presents — or a server could put back an identity
 * reset since, and with it the devices it signed (a lost one, say). When
 * the server presents keys, the backup must hold exactly their private
 * half. `serverMaster` null: the server shows no identity.
 */
export function backupIdentityVerdict(input: {
  backupMaster: string
  anchor: string | null
  serverMaster: string | null
  secretsMatchServer: boolean
}): 'ok' | 'mismatch' {
  const { backupMaster, anchor, serverMaster, secretsMatchServer } = input
  if (anchor !== null && anchor !== backupMaster) return 'mismatch'
  if (serverMaster !== null && (serverMaster !== backupMaster || !secretsMatchServer)) return 'mismatch'
  return 'ok'
}

/**
 * What a backup export does about the account identity. Nothing to back
 * up only when neither the server nor this device knows of one; when this
 * device does (it trusts one, or holds its keys) and the server shows
 * none, the server withheld it: the export must stop, not write a backup
 * without the identity over a good one.
 */
export function backupExportPlan(input: {
  serverHasKeys: boolean
  anchored: boolean
  holdsSecrets: boolean
}): 'export' | 'nothing' | 'withheld' {
  if (input.serverHasKeys) return 'export'
  return input.anchored || input.holdsSecrets ? 'withheld' : 'nothing'
}

/**
 * Whether this device may put its identity in a backup: its own private
 * keys (`localMaster`, derived from them) must be the identity it trusts
 * and exactly the keys the server returns now. A device still on an old
 * identity while another device reset it must not back the old one up.
 */
export function exportIdentityVerdict(input: {
  localMaster: string | null
  anchor: string | null
  serverMaster: string | null
  secretsMatchServer: boolean
}): 'ok' | 'mismatch' {
  const { localMaster, anchor, serverMaster, secretsMatchServer } = input
  return localMaster !== null && anchor === localMaster && serverMaster === localMaster && secretsMatchServer ? 'ok' : 'mismatch'
}

/**
 * Apply a checked backup identity: re-read this device's anchor and write
 * under the same lock every anchor change takes, so an approval or reset
 * in another tab between the check and now is seen, and nothing is written
 * then. `write(setAnchor)`: store the keys (and the anchor when the device
 * had none).
 */
export async function applyBackupIdentity(input: {
  backupMaster: string
  withLock: <T>(body: () => Promise<T>) => Promise<T>
  readAnchor: () => Promise<string | null>
  write: (setAnchor: boolean) => Promise<void>
}): Promise<'applied' | 'mismatch'> {
  return input.withLock(async () => {
    const anchor = await input.readAnchor()
    if (anchor !== null && anchor !== input.backupMaster) return 'mismatch'
    await input.write(anchor === null)
    return 'applied'
  })
}

/**
 * Order of a backup restore: the account identity first (it is the step
 * that can still be refused), the device's other keys only after it was
 * accepted. A refused identity leaves the device untouched.
 */
export async function restoreBackupInOrder(input: {
  restoreIdentity: (() => Promise<'restored' | 'mismatch'>) | null
  importKeys: () => Promise<void>
}): Promise<'restored' | 'mismatch'> {
  if (input.restoreIdentity && (await input.restoreIdentity()) === 'mismatch') return 'mismatch'
  await input.importKeys()
  return 'restored'
}
