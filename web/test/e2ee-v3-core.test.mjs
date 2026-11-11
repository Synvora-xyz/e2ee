// E2EE v3 — JS-side interop test of the shared Rust core as the web client
// uses it (web/src/lib/e2ee/pkg, built by scripts/build-e2ee-wasm.sh). Covers
// the JSON shapes web/src/lib/e2ee/v3.ts relies on.
//
//   node --test web/test/e2ee-v3-core.test.mjs

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const here = path.dirname(fileURLToPath(import.meta.url))
const pkg = path.resolve(here, '..', 'src', 'lib', 'e2ee', 'pkg')
const core = await import(path.join(pkg, 'synvora_e2ee.js'))
core.initSync({ module: await readFile(path.join(pkg, 'synvora_e2ee_bg.wasm')) })

const KEY = new Uint8Array(32).fill(3)

function pair() {
  const alice = new core.Device('alice', 'A1')
  const bob = new core.Device('bob', 'B1')
  const bobKeys = bob.deviceKeys()
  const [otk] = JSON.parse(bob.generateOneTimeKeys(1))
  bob.markKeysAsPublished()
  const channel = alice.openChannel(bobKeys, JSON.stringify(otk))
  return { alice, bob, channel }
}

test('room key over Olm, then Megolm messages, as the engine does it', () => {
  const { alice, bob, channel } = pair()
  const outbound = new core.Outbound('chan-1', Date.now())
  const own = outbound.ownInbound(alice)

  const ciphertext = JSON.parse(channel.encrypt(alice, 'room_key', outbound.roomKey()))
  assert.equal(ciphertext.message_type, 0)
  assert.equal(typeof ciphertext.body, 'string')

  const accepted = bob.acceptChannel(alice.deviceKeys(), 0, ciphertext.body)
  const message = accepted.message()
  assert.equal(JSON.parse(message).kind, 'room_key')
  const inbound = core.Inbound.fromRoomKey(message, alice.deviceKeys())
  assert.equal(inbound.sessionId, outbound.sessionId)

  const wire = outbound.encrypt(alice, 'ciao', 'nonce-1', Date.now())
  assert.equal(core.wireVersion(wire), 3)
  assert.equal(JSON.parse(core.inspectMessage(wire)).session_id, outbound.sessionId)

  const guard = new core.Guard()
  const got = JSON.parse(inbound.decrypt(wire, 'chan-1', 'alice', 'm1', guard))
  assert.equal(got.body, 'ciao')
  assert.equal(got.authenticity, 'direct')
  // The sender reads its own message too.
  assert.equal(JSON.parse(own.decrypt(wire, 'chan-1', 'alice', 'm1', new core.Guard())).body, 'ciao')

  // Replay and channel moves are refused.
  assert.throws(() => inbound.decrypt(wire, 'chan-1', 'alice', 'm2', guard), /already used/)
  assert.throws(() => inbound.decrypt(wire, 'other', 'alice', 'm3', new core.Guard()), /another conversation/)
})

test('state round-trips through pickles and guard JSON', () => {
  const { alice, channel } = pair()
  const restoredAlice = core.Device.fromPickle(alice.pickle(KEY), KEY)
  assert.equal(restoredAlice.deviceId, 'A1')
  const restoredChannel = core.Channel.fromPickle(channel.pickle(KEY), KEY)
  assert.equal(restoredChannel.sessionId, channel.sessionId)
  const outbound = core.Outbound.fromPickle(new core.Outbound('c', 1).pickle(KEY), KEY)
  assert.equal(outbound.channelId, 'c')
  const guard = core.Guard.fromJson(new core.Guard().toJson())
  assert.ok(guard)
  assert.throws(() => core.Device.fromPickle(alice.pickle(KEY), new Uint8Array(32)))
})

test('one-time keys from a failed upload stay unpublished, across pickles, until marked', () => {
  // v3.ts re-sends these instead of generating more after a failed upload:
  // piling up keys would exceed the server's 100-key limit for good.
  const device = new core.Device('carol', 'C1')
  const first = JSON.parse(device.generateOneTimeKeys(50))
  const restored = core.Device.fromPickle(device.pickle(KEY), KEY)
  assert.deepEqual(JSON.parse(restored.unpublishedOneTimeKeys()), first)
  // Topping up to the same target adds nothing new.
  const pending = JSON.parse(restored.unpublishedOneTimeKeys())
  assert.equal(pending.length, 50)
  assert.equal(JSON.parse(restored.generateOneTimeKeys(0)).length, 50)
  restored.markKeysAsPublished()
  assert.deepEqual(JSON.parse(restored.unpublishedOneTimeKeys()), [])
})

test('v2 envelopes are recognised as v2', () => {
  const v2 = Buffer.from(JSON.stringify({ v: 2, alg: 'RSA-OAEP-256/AES-GCM-256', iv: 'x', ciphertext: 'y', keys: [] })).toString('base64')
  assert.equal(core.wireVersion(v2), 2)
})

test('shared policy: conversation plan, vouching, payload formats', async () => {
  const me = new core.Device('me', 'M1')
  const bob = new core.Device('bob', 'B1')
  const bobKeys = JSON.parse(bob.deviceKeys())

  // Bob's v2 identity (WebCrypto Ed25519, raw key) vouches for his v3 bundle,
  // exactly as v3.ts signWithDeviceIdentity does.
  const identity = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify'])
  const b64 = bytes => Buffer.from(bytes).toString('base64')
  const identityKey = b64(await crypto.subtle.exportKey('raw', identity.publicKey))
  const input = core.identitySigningInput(JSON.stringify(bobKeys))
  const signature = b64(await crypto.subtle.sign('Ed25519', identity.privateKey, new TextEncoder().encode(input)))
  const listing = { device_id: 'B1', device_keys: bobKeys, identity_key: identityKey, identity_signature: signature }

  const checked = JSON.parse(core.checkDevice('bob', JSON.stringify(listing)))
  assert.equal(checked.vouched_by, identityKey)
  const forged = JSON.parse(core.checkDevice('bob', JSON.stringify({ ...listing, identity_signature: b64(new Uint8Array(64)) })))
  assert.equal(forged.keys, null)

  const directory = { me: [{ device_id: 'M1', device_keys: JSON.parse(me.deviceKeys()) }], bob: [listing] }
  const plan = JSON.parse(core.planConversation(JSON.stringify({ self_user_id: 'me', self_device_id: 'M1', directory })))
  assert.equal(plan.write_v3, true)
  assert.deepEqual(plan.recipients.map(keys => keys.device_id), ['B1'])
  const strict = JSON.parse(core.planConversation(JSON.stringify({ self_user_id: 'me', self_device_id: 'M1', directory, strict: true })))
  assert.equal(strict.blocker, 'unverified_device')
  const verified = JSON.parse(core.planConversation(JSON.stringify({
    self_user_id: 'me', self_device_id: 'M1', directory, strict: true, pins: { 'bob:B1': identityKey },
  })))
  assert.equal(verified.write_v3, true)

  const key = b64(new Uint8Array(32))
  const decoded = JSON.parse(core.decodeAttachmentPayload(core.encodeAttachmentPayload(key, '{"filename":"a"}')))
  assert.equal(decoded.key, key)
  assert.throws(() => core.decodeAttachmentPayload('{"t":"attachment","v":1,"key":"c2hvcnQ="}'))

  const room = JSON.stringify({ server_id: 's', channel_id: 'c', e2ee_version: 1, key: 'k' })
  assert.equal(core.validateVoiceKey(core.voiceRoomKeyKind(), room, 's', 'c', 1), 'k')
  assert.throws(() => core.validateVoiceKey(core.voiceRoomKeyKind(), room, 's', 'other', 1))
  me.free()
  bob.free()
})

test('device-approval codes cover the device list and the approving device', () => {
  const { public: keys } = JSON.parse(core.xsignGenerate('1'))
  const device = JSON.stringify({ device_id: '7', identity_key: Buffer.alloc(32, 7).toString('base64'), message_key: '' })
  const approver = JSON.stringify({ device_id: '3', identity_key: Buffer.alloc(32, 3).toString('base64') })
  const legacy = JSON.parse(core.xsignDeviceCode('1', keys.master_key, device, '', ''))
  assert.ok(legacy.qr_payload.startsWith('synvora-device:1:1:7:'))
  const now = JSON.parse(core.xsignDeviceCode('1', keys.master_key, device, 'a'.repeat(64), approver))
  assert.ok(now.qr_payload.startsWith('synvora-device:2:1:7:'))
  assert.notDeepEqual(now.digits, legacy.digits)
  // A list from before a removal (another version) gives another code.
  const older = JSON.parse(core.xsignDeviceCode('1', keys.master_key, device, 'b'.repeat(64), approver))
  assert.notDeepEqual(older.digits, now.digits)
  // Another device current in that version (one the user did not compare with).
  const stolen = JSON.stringify({ device_id: '4', identity_key: Buffer.alloc(32, 4).toString('base64') })
  assert.notDeepEqual(JSON.parse(core.xsignDeviceCode('1', keys.master_key, device, 'a'.repeat(64), stolen)).digits, now.digits)
  assert.throws(() => core.xsignDeviceCode('1', keys.master_key, device, 'not-a-hash', approver))
  assert.throws(() => core.xsignDeviceCode('1', keys.master_key, device, 'a'.repeat(64), ''))
})

test('a manifest version counts only with its author device signature', async () => {
  const { secrets } = JSON.parse(core.xsignGenerate('1'))
  const sealed = core.manifestSeal(secrets, JSON.stringify({ v: 1, user_id: '1', version: 1, parent: null, entries: {} }))
  const keyPair = async () => {
    const pair = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify'])
    const raw = Buffer.from(await crypto.subtle.exportKey('raw', pair.publicKey)).toString('base64')
    return { raw, sign: async text => Buffer.from(await crypto.subtle.sign('Ed25519', pair.privateKey, new TextEncoder().encode(text))).toString('base64') }
  }
  const author = await keyPair()
  const removed = await keyPair()
  const input = core.manifestUploadInput('1', '7', 1, 0, '', sealed)
  const signature = await author.sign(input)
  assert.equal(core.manifestUploadValid(author.raw, '1', '7', 1, 0, '', sealed, signature), true)
  // A removed device holds the sealing key, not the author's identity.
  assert.equal(core.manifestUploadValid(removed.raw, '1', '7', 1, 0, '', sealed, signature), false)
  assert.equal(core.manifestUploadValid(author.raw, '1', '7', 1, 0, '', sealed, await removed.sign(input)), false)
  assert.equal(core.manifestUploadValid(author.raw, '1', '8', 1, 0, '', sealed, signature), false)
})

test('contact codes cover both device lists, the same on both sides', () => {
  const alice = JSON.parse(core.xsignGenerate('1')).public.master_key
  const bob = JSON.parse(core.xsignGenerate('2')).public.master_key
  const [a, b] = ['a'.repeat(64), 'b'.repeat(64)]
  const mine = JSON.parse(core.xsignContactCode('1', alice, a, '2', bob, b))
  assert.deepEqual(JSON.parse(core.xsignContactCode('2', bob, b, '1', alice, a)), mine)
  assert.ok(mine.qr_payload.startsWith('synvora-verify:3:1:2:'))
  // Shown an older list of Bob's (from before a removal): another code.
  assert.notDeepEqual(JSON.parse(core.xsignContactCode('1', alice, a, '2', bob, 'c'.repeat(64))).digits, mine.digits)
  // Without device lists on either side: the v3 code apps without lists compute.
  assert.ok(JSON.parse(core.xsignContactCode('1', alice, '', '2', bob, '')).qr_payload.startsWith('synvora-verify:2:'))
})
