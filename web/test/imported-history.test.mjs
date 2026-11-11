// Imported history (src/lib/importedHistoryStore.ts): plaintext transferred
// or shared to this device is shown only to the account that imported it,
// in the chat and under the author it was imported for. The mobile store
// is checked the same way in mobile/test/imported_history_store_test.dart.
//
//   node --test web/test/imported-history.test.mjs

import { test, beforeEach } from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'

const here = path.dirname(fileURLToPath(import.meta.url))
const source = await readFile(path.resolve(here, '..', 'src', 'lib', 'importedHistoryStore.ts'), 'utf8')
const { outputText } = ts.transpileModule(source, {
  compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
})
const store = await import(`data:text/javascript;base64,${Buffer.from(outputText).toString('base64')}`)

function memoryBackend(legacy = []) {
  const records = new Map()
  let old = [...legacy]
  return {
    records,
    get legacyLeft() { return old.length },
    async forViewer(viewerId) { return [...records.values()].filter(r => r.viewerId === viewerId) },
    async put(items) { for (const item of items) records.set(item.key, item) },
    async legacy() { return old },
    async clearLegacy() { old = [] },
  }
}

const ALICE = '1001'
const MALLORY = '1002'
const item = { channelId: '500', messageId: '9000', authorId: '2001', content: 'secret', createdAt: '2026-10-01T00:00:00Z' }
const ref = { channelId: item.channelId, messageId: item.messageId, authorId: item.authorId }

let backend
beforeEach(() => {
  backend = memoryBackend()
  store.setImportedHistoryBackendForTests(backend)
})

test('shown for the exact chat, message and author it was imported for', async () => {
  await store.warmImportedHistoryCache(ALICE)
  assert.equal(await store.importHistoryItems(ALICE, [item]), 1)
  await store.refreshImportedHistoryCache(ALICE)
  assert.equal(store.getImportedContent(ALICE, ref), 'secret')
})

test('the same message id under another chat or author shows nothing', async () => {
  await store.warmImportedHistoryCache(ALICE)
  await store.importHistoryItems(ALICE, [item])
  await store.refreshImportedHistoryCache(ALICE)
  assert.equal(store.getImportedContent(ALICE, { ...ref, channelId: '501' }), undefined)
  assert.equal(store.getImportedContent(ALICE, { ...ref, authorId: '2002' }), undefined)
})

test('another account on the same browser sees nothing, and signing out clears it', async () => {
  await store.importHistoryItems(ALICE, [item])
  await store.warmImportedHistoryCache(ALICE)
  await store.warmImportedHistoryCache(MALLORY)
  assert.equal(store.getImportedContent(MALLORY, ref), undefined)
  // Nor through a lookup that names the first account while the second is signed in.
  assert.equal(store.getImportedContent(ALICE, ref), undefined)
  await store.warmImportedHistoryCache(null)
  assert.equal(store.getImportedContent(ALICE, ref), undefined)
  await store.warmImportedHistoryCache(ALICE)
  assert.equal(store.getImportedContent(ALICE, ref), 'secret')
})

test('items without a valid chat, message or author are not stored', async () => {
  const bad = [
    { ...item, channelId: '' },
    { ...item, authorId: undefined },
    { ...item, messageId: '9000|x' },
    { ...item, content: '' },
  ]
  assert.equal(await store.importHistoryItems(ALICE, bad), 0)
  assert.equal(backend.records.size, 0)
})

test('records from before scoping are adopted only by the browser\'s one account', async () => {
  backend = memoryBackend([{ ...item }])
  store.setImportedHistoryBackendForTests(backend)
  // Two accounts ever used this browser: ignored, kept out of reach.
  await store.warmImportedHistoryCache(MALLORY, false)
  assert.equal(store.getImportedContent(MALLORY, ref), undefined)
  assert.equal(backend.legacyLeft, 1)
  // The only account: adopted under it, then removed from the old store.
  await store.warmImportedHistoryCache(ALICE, true)
  assert.equal(store.getImportedContent(ALICE, ref), 'secret')
  assert.equal(backend.legacyLeft, 0)
})

test('an import of account A that finishes after B signed in never switches B\'s cache', async () => {
  await store.warmImportedHistoryCache(ALICE)
  await store.warmImportedHistoryCache(MALLORY)
  await store.importHistoryItems(ALICE, [item])
  await store.refreshImportedHistoryCache(ALICE)
  assert.equal(store.getImportedContent(MALLORY, ref), undefined)
  assert.equal(store.getImportedContent(ALICE, ref), undefined)
  await store.warmImportedHistoryCache(ALICE)
  assert.equal(store.getImportedContent(ALICE, ref), 'secret')
})
