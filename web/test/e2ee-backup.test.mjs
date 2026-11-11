// E2EE key backup encryption (src/lib/e2eeBackup.ts): v2 backups are
// protected by a random 160-bit recovery key, so the blob the server stores
// cannot be attacked offline; old v1 (passphrase) backups stay restorable but
// are never written again.
//
//   node --test web/test/e2ee-backup.test.mjs

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { webcrypto } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'

if (!globalThis.crypto) globalThis.crypto = webcrypto

const here = path.dirname(fileURLToPath(import.meta.url))
const source = await readFile(path.resolve(here, '..', 'src', 'lib', 'e2eeBackup.ts'), 'utf8')
const { outputText } = ts.transpileModule(source, {
  compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
})
const backup = await import(`data:text/javascript;base64,${Buffer.from(outputText).toString('base64')}`)

const payload = { v: 1, identity: { device_id: 'device-1', private_key_pkcs8_b64: 'secret' } }

test('recovery keys: 160 bits, 8 groups of 4 Crockford base32 characters', () => {
  const seen = new Set()
  for (let i = 0; i < 50; i += 1) {
    const key = backup.generateRecoveryKey()
    assert.match(key, /^[0-9A-HJKMNP-TV-Z]{4}(-[0-9A-HJKMNP-TV-Z]{4}){7}$/)
    assert.equal(backup.parseRecoveryKey(key).length, 20)
    seen.add(key)
  }
  assert.equal(seen.size, 50)
})

test('recovery keys: typing variations parse to the same key', () => {
  const key = backup.generateRecoveryKey()
  const bytes = backup.parseRecoveryKey(key)
  const variants = [
    key.toLowerCase(),
    key.replaceAll('-', ''),
    key.replaceAll('-', ' '),
    key.replaceAll('0', 'O').replaceAll('1', 'I'),
  ]
  for (const variant of variants) assert.deepEqual(backup.parseRecoveryKey(variant), bytes)
  assert.equal(backup.parseRecoveryKey('correct horse battery staple'), null)
  assert.equal(backup.parseRecoveryKey(key.slice(0, -1)), null)
  assert.equal(backup.parseRecoveryKey(key.slice(0, -1) + 'U'), null)
})

test('v2: round trip with the recovery key', async () => {
  const key = backup.generateRecoveryKey()
  const encrypted = await backup.encryptBackupWithRecoveryKey(key, payload)
  assert.equal(encrypted.version, 2)
  assert.deepEqual(await backup.decryptBackup(encrypted.version, key, encrypted.blob), payload)
  assert.deepEqual(await backup.decryptBackup(encrypted.version, key.toLowerCase(), encrypted.blob), payload)
})

test('v2: a wrong key, a passphrase or a tampered blob is rejected', async () => {
  const key = backup.generateRecoveryKey()
  const encrypted = await backup.encryptBackupWithRecoveryKey(key, payload)
  await assert.rejects(backup.decryptBackup(2, backup.generateRecoveryKey(), encrypted.blob))
  await assert.rejects(backup.decryptBackup(2, 'a', encrypted.blob), /recovery key/)
  const bytes = Buffer.from(encrypted.blob, 'base64')
  bytes[bytes.length - 1] ^= 1
  await assert.rejects(backup.decryptBackup(2, key, bytes.toString('base64')))
})

test('v2: no passphrase-protected backup can be written', async () => {
  await assert.rejects(backup.encryptBackupWithRecoveryKey('a', payload), /Invalid recovery key/)
  assert.equal(backup.encryptBackupObject, undefined)
})

test('v1: an old passphrase backup still restores', async () => {
  // Written exactly as the v1 client did: salt | iv | AES-GCM(PBKDF2-SHA256 x 210,000).
  const passphrase = 'an old passphrase'
  const salt = crypto.getRandomValues(new Uint8Array(16))
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const material = await crypto.subtle.importKey('raw', new TextEncoder().encode(passphrase), 'PBKDF2', false, ['deriveKey'])
  const aes = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 210_000 },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt'],
  )
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aes, new TextEncoder().encode(JSON.stringify(payload))))
  const blob = Buffer.concat([salt, iv, ciphertext]).toString('base64')
  assert.deepEqual(await backup.decryptBackup(1, passphrase, blob), payload)
  await assert.rejects(backup.decryptBackup(1, 'wrong passphrase', blob))
})
