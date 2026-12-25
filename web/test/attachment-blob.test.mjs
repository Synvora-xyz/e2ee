// The type a decrypted attachment is opened with (src/lib/attachmentBlob.ts).
//
//   node --test web/test/attachment-blob.test.mjs

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'

const here = path.dirname(fileURLToPath(import.meta.url))
const lib = path.resolve(here, '..', 'src', 'lib')
const source = await readFile(path.join(lib, 'attachmentBlob.ts'), 'utf8')
const { outputText } = ts.transpileModule(source, {
  compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
})
const { inertBlobType } = await import(`data:text/javascript;base64,${Buffer.from(outputText).toString('base64')}`)

test('a page posing as a PDF is opened as a PDF, never as a page', () => {
  assert.equal(inertBlobType('text/html', 'invoice.pdf'), 'application/pdf')
  assert.equal(inertBlobType('text/html', 'invoice.PDF '), 'application/pdf')
})

test('types that can run scripts become plain bytes', () => {
  for (const type of [
    'text/html',
    'TEXT/HTML; charset=utf-8',
    'application/xhtml+xml',
    'image/svg+xml',
    'image/SVG+XML;charset=utf-8',
    'text/xml',
    'application/xml',
    'application/javascript',
    'text/html,image/png',
    'image/png\ntext/html',
    'image/',
    '',
    undefined,
    null,
  ]) {
    assert.equal(inertBlobType(type, 'file.bin'), 'application/octet-stream', String(type))
  }
})

test('media keeps its type', () => {
  for (const type of ['image/png', 'image/webp', 'video/mp4', 'audio/ogg', 'audio/x-m4a', 'application/pdf', 'text/plain']) {
    assert.equal(inertBlobType(type, 'file'), type)
  }
  assert.equal(inertBlobType('Audio/WebM; codecs=opus', 'voice'), 'audio/webm')
})

test('no decrypted attachment gets the sender\'s type as it is', async () => {
  for (const file of ['messageE2ee.ts', 'e2ee/attachments.ts']) {
    const text = await readFile(path.join(lib, file), 'utf8')
    for (const [, type] of text.matchAll(/new Blob\([^{]*\{\s*type:\s*([^}]*)\}/g)) {
      assert.match(type, /^inertBlobType\(/, file)
    }
  }
})
