// Identity-records sync rules (web side): freshness under concurrent
// invalidation, unlocking a restored device, checkpoint delivery with
// acknowledgements, backup identity checks. The mobile client runs the sync cases in
// mobile/test/identity_sync_test.dart. Chain verification (grafts, gaps)
// lives in synvora-e2ee (identity_records.rs tests).
//
//   node --test web/test/identity-sync.test.mjs

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'

const here = path.dirname(fileURLToPath(import.meta.url))
const source = await readFile(path.resolve(here, '..', 'src', 'lib', 'e2ee', 'identitySync.ts'), 'utf8')
const { outputText } = ts.transpileModule(source, {
  compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
})
const sync = await import(`data:text/javascript;base64,${Buffer.from(outputText).toString('base64')}`)

test('a sync that started before an invalidation does not count as fresh', async () => {
  const freshness = new sync.RecordsFreshness()
  let releaseGet
  const pendingGet = new Promise(resolve => { releaseGet = resolve })
  const run = (async () => {
    const token = freshness.begin()
    await pendingGet // GET /manifest in flight
    return freshness.complete('me', token)
  })()
  freshness.invalidate() // RESUMED / account event while the GET is pending
  releaseGet()
  assert.equal(await run, false, 'the stale sync reports no success')
  assert.equal(freshness.isFresh('me'), false)
  assert.equal(freshness.complete('me', freshness.begin()), true, 'a sync started afterwards counts')
  assert.equal(freshness.isFresh('me'), true)
  freshness.invalidate()
  assert.equal(freshness.isFresh('me'), false)
})

test('a restored device needs a checkpoint at least as recent as its backup', () => {
  const restoredFloor = 10
  const old = { version: 2, hash: 'a'.repeat(64) }
  assert.equal(sync.restoreUnlocked({ restoredFloor, peer: old, verifiedVersion: 10 }), false, 'an older checkpoint proves nothing')
  assert.equal(sync.restoreUnlocked({ restoredFloor, peer: null, verifiedVersion: 12 }), false)
  const current = { version: 12, hash: 'b'.repeat(64) }
  assert.equal(sync.restoreUnlocked({ restoredFloor, peer: current, verifiedVersion: 11 }), false, 'not yet reached through the chain')
  assert.equal(sync.restoreUnlocked({ restoredFloor, peer: current, verifiedVersion: 12 }), true)
  assert.equal(sync.restoreUnlocked({ restoredFloor, peer: { version: 10, hash: 'c'.repeat(64) }, verifiedVersion: 13 }), true)
})

test('only checkpoints the device can hold against its history count', () => {
  assert.equal(sync.checkpointComparable(8, 5, undefined), true, 'ahead: the chain check will meet it')
  assert.equal(sync.checkpointComparable(3, 5, 'f'.repeat(64)), true, 'remembered hash')
  assert.equal(sync.checkpointComparable(3, 5, undefined), false, 'forgotten: cannot be compared')
})

test('a checkpoint whose first sends are dropped is sent again until acknowledged', () => {
  let now = 0
  const gossip = new sync.CheckpointGossip(() => now)
  const devices = ['A', 'B']
  const tag = sync.checkpointTag({ version: 4, hash: 'd'.repeat(64) })
  gossip.setCheckpoint(tag)
  assert.deepEqual(gossip.due(devices), ['A', 'B'])
  for (const id of devices) gossip.noteSent(id) // both sends fail or are withheld
  assert.deepEqual(gossip.due(devices), [], 'not before the backoff')
  assert.equal(gossip.nextRetryIn(devices), sync.GOSSIP_FIRST_RETRY_MS)
  now += sync.GOSSIP_FIRST_RETRY_MS
  assert.deepEqual(gossip.due(devices), ['A', 'B'], 'retried, not forgotten')
  for (const id of devices) gossip.noteSent(id)
  gossip.noteAck('A', tag)
  gossip.noteAck('B', sync.checkpointTag({ version: 3, hash: 'e'.repeat(64) }))
  now += 2 * sync.GOSSIP_FIRST_RETRY_MS
  assert.deepEqual(gossip.due(devices), ['B'], 'an ack of an older checkpoint does not count')
  for (let i = 0; i < 20; i += 1) {
    gossip.noteSent('B')
    now += sync.GOSSIP_MAX_RETRY_MS
  }
  assert.deepEqual(gossip.due(devices), ['B'], 'backoff is capped, retries continue')
  gossip.noteAck('B', tag)
  assert.deepEqual(gossip.due(devices), [])
  assert.equal(gossip.nextRetryIn(devices), null)
  gossip.setCheckpoint(sync.checkpointTag({ version: 5, hash: 'd'.repeat(64) }))
  assert.deepEqual(gossip.due(devices), ['A', 'B'], 'a new checkpoint goes to everyone again')
})

test('two restored devices cannot release each other; an established one can', () => {
  const restoredFloor = 10
  const fromRestored = { version: 12, hash: 'a'.repeat(64) }
  let peer = sync.vouchedPeer(null, fromRestored, true)
  assert.equal(peer, null, 'a restored sender vouches for nothing')
  assert.equal(sync.restoreUnlocked({ restoredFloor, peer, verifiedVersion: 12 }), false)
  const fromEstablished = { version: 11, hash: 'b'.repeat(64) }
  peer = sync.vouchedPeer(peer, fromEstablished, false)
  assert.deepEqual(peer, fromEstablished)
  assert.equal(sync.restoreUnlocked({ restoredFloor, peer, verifiedVersion: 12 }), true)
  assert.deepEqual(sync.vouchedPeer(peer, { version: 9, hash: 'c'.repeat(64) }, false), fromEstablished, 'keeps the most recent vouch')
})

test('on a restored device only its own decisions count, and only while unchanged', () => {
  const bob = { master: 'M1', state: 'verified', rev: 3 }
  assert.equal(sync.restoredRecordTrusted(null, '7', bob), true, 'not restored')
  assert.equal(sync.restoredRecordTrusted({}, '7', bob), false, 'backed-up record, whatever its timestamp')
  const local = { 7: { master: 'M1', state: 'verified', rev: 3 } }
  assert.equal(sync.restoredRecordTrusted(local, '7', bob), true, 'decided here after the restore')
  // Another restored device later uploads a higher revision about Bob.
  assert.equal(sync.restoredRecordTrusted(local, '7', { master: 'M2', state: 'verified', rev: 4 }), false)
  assert.equal(sync.restoredRecordTrusted(local, '7', { master: 'M1', state: 'seen', rev: 4 }), false)
  assert.equal(sync.restoredRecordTrusted(local, '7', undefined), false)
})

test('decisions carry the next revision and report when a concurrent one won', () => {
  assert.equal(sync.nextRecordRev(undefined), 1)
  assert.equal(sync.nextRecordRev({ rev: 4 }), 5)
  const written = { master: 'M', state: 'removed', rev: 5 }
  assert.equal(sync.decisionKept(written, { ...written }), true)
  assert.equal(sync.decisionKept({ ...written, state: 'verified' }, written), false, 'a concurrent removal won')
  assert.equal(sync.decisionKept(written, undefined), false)
})

test('a device never swaps its own history for another checkpoint on its own', () => {
  const mine = { version: 5, hash: 'a'.repeat(64) } // on branch A
  const peerOnB = { version: 4990, hash: 'b'.repeat(64) } // the other device, on branch B
  assert.deepEqual(sync.planChain({ verified: mine, remoteVersion: 9, oldest: 1, peer: null }), { from: 'verified', version: 5 })
  assert.equal(
    sync.planChain({ verified: mine, remoteVersion: Number.MAX_SAFE_INTEGER, oldest: 1, peer: peerOnB }),
    'stale',
    'a huge announced version is not followed',
  )
  // The server split the devices, waited for the divergence to be pruned,
  // then let the other device's checkpoint through: this device must not
  // adopt it silently.
  assert.equal(sync.planChain({ verified: mine, remoteVersion: 5000, oldest: 3001, peer: peerOnB }), 'stale')
  assert.equal(sync.planChain({ verified: mine, remoteVersion: 4, oldest: 1, peer: null }), null, 'older than its own')
  // Only an explicit realign (user action) takes the vouched checkpoint.
  assert.deepEqual(sync.realignTarget({ verified: mine, remoteVersion: 5000, oldest: 3001, peer: peerOnB }), peerOnB)
  assert.equal(sync.realignTarget({ verified: mine, remoteVersion: 5000, oldest: 4995, peer: peerOnB }), null, 'unreachable')
  assert.equal(sync.realignTarget({ verified: mine, remoteVersion: 5000, oldest: 1, peer: { version: 4, hash: 'c'.repeat(64) } }), null, 'older')
})

test('a device with no history of its own starts from version 1 or a vouched checkpoint', () => {
  const peer = { version: 4990, hash: 'd'.repeat(64) }
  assert.deepEqual(sync.planChain({ verified: null, remoteVersion: 3, oldest: 1, peer: null }), { from: 'genesis', version: 0 })
  assert.deepEqual(sync.planChain({ verified: null, remoteVersion: 5000, oldest: 3001, peer }), { from: 'peer', version: 4990 })
  assert.equal(sync.planChain({ verified: null, remoteVersion: 5000, oldest: 3001, peer: null }), null)
})

// Backup restore and export: the identity checks, with real keys from the
// shared core (the same calls crossSigning.ts makes).
const pkg = path.resolve(here, '..', 'src', 'lib', 'e2ee', 'pkg')
const core = await import(path.join(pkg, 'synvora_e2ee.js'))
core.initSync({ module: await readFile(path.join(pkg, 'synvora_e2ee_bg.wasm')) })

const USER = '105422690289979392'

/** What checkCrossSigningBackup decides, given the backup's secrets, this device's anchor and what the server presents. */
function checkBackup(backupSecrets, anchor, serverPublic) {
  const backupMaster = JSON.parse(core.xsignPublic(USER, backupSecrets)).master_key
  return sync.backupIdentityVerdict({
    backupMaster,
    anchor,
    serverMaster: serverPublic?.master_key ?? null,
    secretsMatchServer: serverPublic ? core.xsignSecretsMatch(backupSecrets, JSON.stringify(serverPublic)) : true,
  })
}

test('an old backup cannot roll back an identity this device trusts, even if the server presents the old keys', () => {
  const old = JSON.parse(core.xsignGenerate(USER))
  const reset = JSON.parse(core.xsignGenerate(USER))
  // This browser anchored NEW after the reset; a hostile server shows OLD again.
  assert.equal(core.xsignSecretsMatch(old.secrets, JSON.stringify(old.public)), true)
  assert.equal(checkBackup(old.secrets, reset.public.master_key, old.public), 'mismatch')
  // Or shows no identity at all.
  assert.equal(checkBackup(old.secrets, reset.public.master_key, null), 'mismatch')
  // The current identity's backup restores.
  assert.equal(checkBackup(reset.secrets, reset.public.master_key, reset.public), 'ok')
})

test('a backup of an identity reset since is refused on a new device', () => {
  const old = JSON.parse(core.xsignGenerate(USER))
  const reset = JSON.parse(core.xsignGenerate(USER))
  assert.equal(checkBackup(old.secrets, null, reset.public), 'mismatch')
  assert.equal(checkBackup(reset.secrets, null, reset.public), 'ok')
})

test('the server cannot pass off other public keys under the backup master', () => {
  const mine = JSON.parse(core.xsignGenerate(USER))
  const other = JSON.parse(core.xsignGenerate(USER))
  // Same master key, swapped signing keys.
  const forged = { ...other.public, master_key: mine.public.master_key }
  assert.equal(checkBackup(mine.secrets, null, forged), 'mismatch')
})

test('a backup export stops when the server withholds an identity this device knows', () => {
  assert.equal(sync.backupExportPlan({ serverHasKeys: false, anchored: true, holdsSecrets: true }), 'withheld')
  assert.equal(sync.backupExportPlan({ serverHasKeys: false, anchored: true, holdsSecrets: false }), 'withheld')
  assert.equal(sync.backupExportPlan({ serverHasKeys: false, anchored: false, holdsSecrets: true }), 'withheld')
  assert.equal(sync.backupExportPlan({ serverHasKeys: false, anchored: false, holdsSecrets: false }), 'nothing')
  assert.equal(sync.backupExportPlan({ serverHasKeys: true, anchored: true, holdsSecrets: true }), 'export')
})

test('a device still on the old identity cannot back it up after another device reset it', () => {
  const old = JSON.parse(core.xsignGenerate(USER))
  const reset = JSON.parse(core.xsignGenerate(USER))
  const exportVerdict = (secrets, anchor, serverPublic) => sync.exportIdentityVerdict({
    localMaster: JSON.parse(core.xsignPublic(USER, secrets)).master_key,
    anchor,
    serverMaster: serverPublic?.master_key ?? null,
    secretsMatchServer: serverPublic ? core.xsignSecretsMatch(secrets, JSON.stringify(serverPublic)) : false,
  })
  // Status still "ready" on OLD (keys and anchor OLD), server already NEW.
  assert.equal(exportVerdict(old.secrets, old.public.master_key, reset.public), 'mismatch')
  // Keys OLD, anchor already NEW (approved meanwhile): not exported either.
  assert.equal(exportVerdict(old.secrets, reset.public.master_key, reset.public), 'mismatch')
  // Same master but other signing keys from the server.
  assert.equal(exportVerdict(old.secrets, old.public.master_key, { ...reset.public, master_key: old.public.master_key }), 'mismatch')
  assert.equal(exportVerdict(reset.secrets, reset.public.master_key, reset.public), 'ok')
})

/** One lock shared by every anchor change, as navigator.locks does across tabs. */
function fakeLock() {
  let tail = Promise.resolve()
  return body => {
    const run = tail.then(body)
    tail = run.catch(() => {})
    return run
  }
}

test('an anchor changed between the backup check and the restore is never overwritten', async () => {
  const old = JSON.parse(core.xsignGenerate(USER))
  const reset = JSON.parse(core.xsignGenerate(USER))
  const store = { anchor: null, secrets: null }
  const withLock = fakeLock()
  // Check passed (no anchor yet). Then another tab approves this browser on NEW.
  assert.equal(checkBackup(old.secrets, store.anchor, null), 'ok')
  await withLock(async () => { store.anchor = reset.public.master_key })
  const imported = []
  const outcome = await sync.restoreBackupInOrder({
    restoreIdentity: async () => {
      const applied = await sync.applyBackupIdentity({
        backupMaster: old.public.master_key,
        withLock,
        readAnchor: async () => store.anchor,
        write: async setAnchor => {
          store.secrets = old.secrets
          if (setAnchor) store.anchor = old.public.master_key
        },
      })
      return applied === 'applied' ? 'restored' : 'mismatch'
    },
    importKeys: async () => { imported.push('device keys', 'message keys', 'sessions') },
  })
  assert.equal(outcome, 'mismatch')
  assert.equal(store.anchor, reset.public.master_key)
  assert.equal(store.secrets, null)
  assert.deepEqual(imported, [], 'no other key is imported when the identity is refused')
})

test('a change that takes the lock while the restore holds it comes after it', async () => {
  const mine = JSON.parse(core.xsignGenerate(USER))
  const other = JSON.parse(core.xsignGenerate(USER))
  const store = { anchor: null, secrets: null }
  const withLock = fakeLock()
  let release
  const gate = new Promise(resolve => { release = resolve })
  const restoring = sync.applyBackupIdentity({
    backupMaster: mine.public.master_key,
    withLock,
    readAnchor: async () => store.anchor,
    write: async setAnchor => {
      await gate // the other tab tries to write in the meantime
      store.secrets = mine.secrets
      if (setAnchor) store.anchor = mine.public.master_key
    },
  })
  const competing = withLock(async () => {
    // Another tab's approval re-reads the anchor under the lock.
    if (store.anchor === null) store.anchor = other.public.master_key
    return store.anchor
  })
  release()
  assert.equal(await restoring, 'applied')
  assert.equal(await competing, mine.public.master_key, 'the other change saw the restored anchor')
})

test('the identity is restored before any other key, and a refusal imports nothing', async () => {
  const steps = []
  assert.equal(await sync.restoreBackupInOrder({
    restoreIdentity: async () => { steps.push('identity'); return 'restored' },
    importKeys: async () => { steps.push('keys') },
  }), 'restored')
  assert.deepEqual(steps, ['identity', 'keys'])
  steps.length = 0
  assert.equal(await sync.restoreBackupInOrder({ restoreIdentity: null, importKeys: async () => { steps.push('keys') } }), 'restored')
  assert.deepEqual(steps, ['keys'])
})
