// History transfer between own devices (src/lib/deviceHistoryTransfer.ts):
// the wire format against the shared vector (the mobile client checks the same
// one in mobile/test/history_transfer_test.dart), and the receiver's checks.
//
//   node --test web/test/history-transfer.test.mjs

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { webcrypto } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'

if (!globalThis.crypto) globalThis.crypto = webcrypto

const here = path.dirname(fileURLToPath(import.meta.url))
const source = await readFile(path.resolve(here, '..', 'src', 'lib', 'deviceHistoryTransfer.ts'), 'utf8')
const { outputText } = ts.transpileModule(source, {
  compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
})
const transfer = await import(`data:text/javascript;base64,${Buffer.from(outputText).toString('base64')}`)
const vector = JSON.parse(
  await readFile(path.resolve(here, '..', '..', 'test-vectors', 'history-transfer-vectors.json'), 'utf8'),
)

const fromB64 = value => new Uint8Array(Buffer.from(value, 'base64'))
const message = (overrides = {}) => ({
  transfer_id: vector.context.transferId,
  key: vector.key,
  sha256: vector.sha256,
  item_count: vector.items.length,
  ...overrides,
})

test('vector: sealing the inputs gives the exact blob and hash', async () => {
  const sealed = await transfer.sealWith(fromB64(vector.key), fromB64(vector.iv), vector.items, vector.context)
  assert.equal(sealed.blob, vector.blob)
  assert.equal(sealed.sha256, vector.sha256)
  assert.equal(new TextDecoder().decode(transfer.transferAdditionalData(vector.context)), vector.additionalData)
})

test('vector: the receiver opens it', async () => {
  assert.deepEqual(await transfer.openHistory(vector.blob, message(), vector.context), vector.items)
})

test('random key and IV: round trip', async () => {
  const sealed = await transfer.sealHistory(vector.items, vector.context)
  const opened = await transfer.openHistory(sealed.blob, { ...message(), key: sealed.key, sha256: sealed.sha256 }, vector.context)
  assert.deepEqual(opened, vector.items)
})

test('the blob must match the hash that came over Olm', async () => {
  const sealed = await transfer.sealHistory(vector.items, vector.context)
  // A blob the relay sealed itself, under its own key, with its own hash.
  await assert.rejects(transfer.openHistory(sealed.blob, message(), vector.context), /does not match its hash/)
})

test('the transfer is bound to its account, id and both devices', async () => {
  for (const field of ['userId', 'transferId', 'senderDeviceId', 'receiverDeviceId']) {
    const other = { ...vector.context, [field]: `${vector.context[field]}9` }
    const msg = field === 'transferId' ? message({ transfer_id: other.transferId }) : message()
    await assert.rejects(transfer.openHistory(vector.blob, msg, other), `context field ${field}`)
  }
})

test('malformed or oversized content is rejected before import', async () => {
  const bad = [
    [{ ...vector.items[0], messageId: '' }],
    [{ ...vector.items[0], content: 42 }],
    [{ ...vector.items[0], authorId: 'x'.repeat(65) }],
    'not a list',
  ]
  for (const items of bad) {
    await assert.rejects(transfer.sealHistory(items, vector.context))
  }
})

const session = {
  v: 1,
  channel_id: vector.items[0].channelId,
  session_id: 'S'.repeat(43),
  session_key: 'k'.repeat(300),
  first_index: 0,
  sender_user_id: vector.items[0].authorId,
  sender_device_id: '1',
  sender_ed25519: 'e'.repeat(43),
}

test('sessions travel with the items; without them the bundle is unchanged', async () => {
  const sealed = await transfer.sealHistory(vector.items, vector.context, [session])
  const opened = await transfer.openHistoryBundle(sealed.blob, { ...message(), key: sealed.key, sha256: sealed.sha256 }, vector.context)
  assert.deepEqual(opened, { items: vector.items, sessions: [session] })
  // Older receivers read only the items.
  assert.deepEqual(await transfer.openHistory(sealed.blob, { ...message(), key: sealed.key, sha256: sealed.sha256 }, vector.context), vector.items)
  // No sessions: byte-identical to the vector (the field is left out).
  const plain = await transfer.sealWith(fromB64(vector.key), fromB64(vector.iv), vector.items, vector.context, [])
  assert.equal(plain.blob, vector.blob)
  assert.deepEqual(await transfer.openHistoryBundle(vector.blob, message(), vector.context), { items: vector.items, sessions: [] })
})

test('malformed or too many sessions are rejected', async () => {
  const bad = [
    [{ ...session, session_id: '' }],
    [{ ...session, channel_id: 7 }],
    [{ ...session, session_key: 'k'.repeat(9000) }],
    ['not an object'],
    Array.from({ length: transfer.MAX_TRANSFER_SESSIONS + 1 }, () => session),
  ]
  for (const sessions of bad) {
    await assert.rejects(transfer.sealHistory(vector.items, vector.context, sessions))
  }
})

test('Olm payload validation', () => {
  assert.deepEqual(transfer.parseTransferKeyMessage(message()), message())
  assert.equal(transfer.parseTransferKeyMessage(null), null)
  assert.equal(transfer.parseTransferKeyMessage(message({ key: 'c2hvcnQ=' })), null)
  assert.equal(transfer.parseTransferKeyMessage(message({ sha256: 42 })), null)
  assert.equal(transfer.parseTransferKeyMessage(message({ transfer_id: '' })), null)
  assert.equal(transfer.parseTransferKeyMessage(message({ item_count: -1 })), null)
  assert.equal(transfer.parseTransferKeyMessage(message({ item_count: 1e9 })), null)
})
