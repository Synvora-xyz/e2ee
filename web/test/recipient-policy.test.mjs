// Who may receive a key (web side). The mobile client runs the same cases in
// mobile/test/recipient_policy_test.dart.
//
//   node --test web/test/recipient-policy.test.mjs

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'

const here = path.dirname(fileURLToPath(import.meta.url))
const source = await readFile(path.resolve(here, '..', 'src', 'lib', 'recipientPolicy.ts'), 'utf8')
const { outputText } = ts.transpileModule(source, {
  compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
})
const { allowedDevices, senderVerdict } = await import(`data:text/javascript;base64,${Buffer.from(outputText).toString('base64')}`)

const phone = { deviceId: '1', identityKey: 'I1', publicKey: 'P1' }
const laptop = { deviceId: '2', identityKey: 'I2', publicKey: 'P2' }
const ghost = { deviceId: '9', identityKey: 'I9', publicKey: 'P9' }
const keys = d => ({ identityKey: d.identityKey, publicKey: d.publicKey })

const base = {
  strict: false,
  identity: 'none',
  devices: [phone, laptop, ghost],
  verifiedPins: new Map(),
  crossSigned: new Map(),
  everVerified: false,
  legacyAllowed: true,
}
const ids = result => (result ? [...result.keys()].sort() : null)

test('a never-verified user without cross-signing stays trust-on-first-use while older apps are admitted', () => {
  assert.equal(allowedDevices(base), null)
  assert.deepEqual(ids(allowedDevices({ ...base, legacyAllowed: false })), [], 'closed once they are retired')
})

test('anything uncertain fails closed (own device not approved, module not running)', () => {
  const signed = new Map([['1', keys(phone)], ['9', keys(ghost)]])
  assert.deepEqual(ids(allowedDevices({ ...base, identity: 'unknown', crossSigned: signed })), [])
})

test('strict mode never trusts unverified (auto-pinned) devices', () => {
  assert.deepEqual(ids(allowedDevices({ ...base, strict: true })), [])
  const pinned = { ...base, strict: true, verifiedPins: new Map([['1', keys(phone)]]) }
  assert.deepEqual(ids(allowedDevices(pinned)), ['1'])
})

test('first-use identity: only devices its owner approved', () => {
  const input = { ...base, identity: 'tofu', crossSigned: new Map([['1', keys(phone)], ['2', keys(laptop)]]) }
  assert.deepEqual(ids(allowedDevices(input)), ['1', '2'], 'the ghost device is not signed by the owner')
  assert.deepEqual(ids(allowedDevices({ ...input, strict: true })), [], 'strict needs a verification')
})

test('a changed or unreadable identity stops everything but code-verified devices', () => {
  const signed = new Map([['1', keys(phone)], ['9', keys(ghost)]])
  for (const identity of ['tofu_changed', 'previously_verified', 'unknown']) {
    assert.deepEqual(ids(allowedDevices({ ...base, identity, crossSigned: signed })), [], identity)
  }
  const pinned = { ...base, identity: 'previously_verified', crossSigned: signed, verifiedPins: new Map([['2', keys(laptop)]]) }
  assert.deepEqual(ids(allowedDevices(pinned)), ['2'])
})

test('a verified identity trusts what it signs, with the exact keys signed', () => {
  const swapped = { ...laptop, publicKey: 'OTHER' }
  const input = {
    ...base,
    identity: 'verified',
    devices: [phone, swapped],
    crossSigned: new Map([['1', keys(phone)], ['2', keys(laptop)]]),
  }
  assert.deepEqual(ids(allowedDevices(input)), ['1'], 'a key the owner did not sign is refused')
  assert.equal(allowedDevices(input).get('1'), 'I1')
})

test('once anything was verified, a user without cross-signing is restricted too', () => {
  assert.deepEqual(ids(allowedDevices({ ...base, everVerified: true, verifiedPins: new Map([['1', keys(phone)]]) })), ['1'])
})

// Senders: the same rule decides whose content is accepted.
const approved = new Map([['1', 'I1']])
const sender = over => senderVerdict({
  allowed: approved,
  identity: 'tofu',
  deviceId: '1',
  identityKey: 'I1',
  listed: true,
  pin: 'none',
  ...over,
})

test('sender: a device its owner approved, with the approved key', () => {
  assert.equal(sender({}), 'accept')
  assert.equal(sender({ pin: 'same' }), 'accept')
})

test('sender: a device the server added is refused, or waits while trust is unknown', () => {
  assert.equal(sender({ deviceId: '9', identityKey: 'I9' }), 'reject')
  assert.equal(sender({ deviceId: '9', identityKey: 'I9', identity: 'unknown', allowed: new Map() }), 'wait')
  assert.equal(sender({ deviceId: '9', identityKey: 'I9', identity: 'tofu_changed', allowed: new Map() }), 'reject')
})

test('sender: content bound to another key than the approved one is refused', () => {
  assert.equal(sender({ identityKey: 'I9' }), 'reject')
  assert.equal(sender({ identityKey: null }), 'reject', 'a v3 bundle no identity vouches for')
})

test('sender: a changed pinned key blocks unless the identity vouches for the new one', () => {
  assert.equal(sender({ deviceId: '9', identityKey: 'I9', pin: 'different' }), 'reject')
  assert.equal(sender({ allowed: null, pin: 'different' }), 'reject', 'not even on first-use trust')
  assert.equal(sender({ pin: 'different' }), 'accept', 'the approved key replaces the pin')
})

test('sender: first-use trust only for listed devices, without cross-signing, while older apps are admitted', () => {
  assert.equal(sender({ allowed: null, deviceId: '9', identityKey: 'I9' }), 'accept')
  assert.equal(sender({ allowed: null, deviceId: '9', identityKey: 'I9', listed: false, pin: 'same' }), 'history')
  assert.equal(sender({ allowed: null, deviceId: '9', identityKey: 'I9', listed: false, pin: 'none' }), 'reject')
})

test('sender: a removed device keeps recorded content only, even one its owner approved', () => {
  // A stolen laptop removed from the account: its keys sign nothing new.
  const removed = { deviceId: '9', identityKey: 'I9', listed: false, allowed: new Map() }
  assert.equal(sender({ ...removed, pin: 'same' }), 'history')
  assert.equal(sender({ ...removed, pin: 'same', identity: 'verified' }), 'history')
  assert.equal(sender({ ...removed, pin: 'same', identity: 'unknown' }), 'history', 'only what was accepted before')
  assert.equal(sender({ ...removed, pin: 'none' }), 'reject')
  assert.equal(sender({ ...removed, pin: 'none', identity: 'unknown' }), 'wait')
})
