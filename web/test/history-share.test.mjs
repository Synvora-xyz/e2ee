// History shares with later members (src/lib/historyShareSeal.ts): the wire
// format against the shared vector (the mobile client checks the same one in
// mobile/test/history_share_seal_test.dart), and the receiver's checks.
//
//   node --test web/test/history-share.test.mjs

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { webcrypto } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'

if (!globalThis.crypto) globalThis.crypto = webcrypto

const here = path.dirname(fileURLToPath(import.meta.url))
const source = await readFile(path.resolve(here, '..', 'src', 'lib', 'historyShareSeal.ts'), 'utf8')
const { outputText } = ts.transpileModule(source, {
  compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
})
const seal = await import(`data:text/javascript;base64,${Buffer.from(outputText).toString('base64')}`)
const vector = JSON.parse(
  await readFile(path.resolve(here, '..', '..', 'test-vectors', 'history-share-vectors.json'), 'utf8'),
)

const fromB64 = value => new Uint8Array(Buffer.from(value, 'base64'))
const message = (overrides = {}) => ({
  channel_id: vector.context.channelId,
  key: vector.key,
  sha256: vector.sha256,
  item_count: 2,
  ...overrides,
})

test('vector: sealing the inputs gives the exact blob and hash', async () => {
  const sealed = await seal.sealShareWith(fromB64(vector.key), fromB64(vector.iv), vector.bundle, vector.context)
  assert.equal(sealed.blob, vector.blob)
  assert.equal(sealed.sha256, vector.sha256)
  assert.equal(await seal.shareBlobHash(vector.blob), vector.sha256)
  assert.equal(new TextDecoder().decode(seal.shareAdditionalData(vector.context)), vector.additionalData)
})

test('vector: the recipient opens it', async () => {
  assert.equal(await seal.openShare(vector.blob, message(), vector.context), vector.bundle)
})

test('random key and IV: round trip', async () => {
  const sealed = await seal.sealShare(vector.bundle, vector.context)
  const opened = await seal.openShare(sealed.blob, message({ key: sealed.key, sha256: sealed.sha256 }), vector.context)
  assert.equal(opened, vector.bundle)
})

test('sealed shares are told apart from v2 envelopes', async () => {
  assert.equal(seal.isSealedShare(vector.blob), true)
  const v2 = Buffer.from(JSON.stringify({ v: 2, recipients: [], signature: 'x' })).toString('base64')
  assert.equal(seal.isSealedShare(v2), false)
  assert.equal(seal.isSealedShare('not base64 json'), false)
})

test('the blob must match the hash that came over Olm', async () => {
  // A blob the server sealed itself, under its own key, with its own hash.
  const forged = await seal.sealShare(vector.bundle, vector.context)
  await assert.rejects(seal.openShare(forged.blob, message(), vector.context), /does not match its hash/)
})

test('the share is bound to its chat, the sharing device and the recipient', async () => {
  for (const field of ['channelId', 'senderUserId', 'senderDeviceId', 'recipientUserId']) {
    const other = { ...vector.context, [field]: `${vector.context[field]}9` }
    const msg = field === 'channelId' ? message({ channel_id: other.channelId }) : message()
    await assert.rejects(seal.openShare(vector.blob, msg, other), `context field ${field}`)
  }
  // A key sent for another chat does not open this one.
  await assert.rejects(seal.openShare(vector.blob, message({ channel_id: '1' }), vector.context), /chat mismatch/)
})

test('only well-formed key payloads are accepted', () => {
  assert.deepEqual(seal.parseShareKeyMessage(message()), message())
  const bad = [
    null,
    'text',
    message({ channel_id: '' }),
    message({ channel_id: 'x'.repeat(65) }),
    message({ key: Buffer.alloc(16).toString('base64') }),
    message({ sha256: 'not base64!' }),
    message({ item_count: 101 }),
    message({ item_count: 1.5 }),
    message({ item_count: '2' }),
  ]
  for (const content of bad) assert.equal(seal.parseShareKeyMessage(content), null, JSON.stringify(content))
})
