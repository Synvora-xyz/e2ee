// When a message must be encrypted (src/lib/conversationEncryption.ts).
//
//   node --test web/test/conversation-encryption.test.mjs

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'

const here = path.dirname(fileURLToPath(import.meta.url))
const source = await readFile(path.resolve(here, '..', 'src', 'lib', 'conversationEncryption.ts'), 'utf8')
const { outputText } = ts.transpileModule(source, {
  compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
})
const { conversationEncryption } = await import(`data:text/javascript;base64,${Buffer.from(outputText).toString('base64')}`)

test('a direct message is encrypted even when the server says it is not', () => {
  for (const type of [10, 11]) {
    const channel = { type, e2ee_enabled: false }
    assert.equal(conversationEncryption({ isDirectMessage: true, channel }), 'encrypted')
    assert.equal(conversationEncryption({ isDirectMessage: false, channel }), 'encrypted')
  }
  assert.equal(conversationEncryption({ isDirectMessage: true }), 'encrypted')
  assert.equal(conversationEncryption({ isDirectMessage: true, channel: { type: 0, e2ee_enabled: false } }), 'encrypted')
})

test('a server channel follows its setting', () => {
  assert.equal(conversationEncryption({ isDirectMessage: false, channel: { type: 0, e2ee_enabled: true } }), 'encrypted')
  assert.equal(conversationEncryption({ isDirectMessage: false, channel: { type: 0, e2ee_enabled: false } }), 'plain')
})

test('a thread of an encrypted conversation is encrypted', () => {
  assert.equal(
    conversationEncryption({ isDirectMessage: false, channel: { type: 12, e2ee_enabled: false }, parentEncrypted: true }),
    'encrypted',
  )
})

test('a conversation that has not loaded is not a plaintext one', () => {
  assert.equal(conversationEncryption({ isDirectMessage: false }), 'unknown')
  assert.equal(conversationEncryption({ isDirectMessage: false, channel: null }), 'unknown')
})
