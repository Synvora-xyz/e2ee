// Cross-client E2EE conformance test — web side (K-18).
//
// Runs with Node's built-in test runner against the shared vectors in
// test-vectors/e2ee-test-vectors.json, using the same WebCrypto API the browser client
// uses. It reproduces the web client's decrypt + signature-verify path
// (web/src/lib/messageE2ee.ts) at the primitive level so drift between the
// TS/Dart/Rust implementations of the wire format fails CI here.
//
//   node --test web/test/e2ee-vectors.test.mjs

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { webcrypto as crypto } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const here = path.dirname(fileURLToPath(import.meta.url))
const vectorsPath = path.resolve(here, '..', '..', 'test-vectors', 'e2ee-test-vectors.json')
const vectors = JSON.parse(await readFile(vectorsPath, 'utf8'))

const dec = new TextDecoder()
const enc = new TextEncoder()
const fromB64 = (s) => Uint8Array.from(Buffer.from(s, 'base64'))
const parseEnvelope = (b64) => JSON.parse(dec.decode(fromB64(b64)))

// Mirror of serializeMessageEnvelopeForSignature in messageE2ee.ts.
function canonicalSigningString(envelope) {
  return JSON.stringify({
    v: envelope.v,
    alg: envelope.alg,
    iv: envelope.iv,
    ciphertext: envelope.ciphertext,
    keys: envelope.keys,
    sender_user_id: envelope.sender_user_id,
    sender_device_id: envelope.sender_device_id,
    sender_identity_key: envelope.sender_identity_key,
    sig_alg: envelope.sig_alg,
  })
}

async function importRecipientKey(pkcs8Base64) {
  return crypto.subtle.importKey(
    'pkcs8',
    fromB64(pkcs8Base64),
    { name: 'RSA-OAEP', hash: 'SHA-256' },
    false,
    ['decrypt'],
  )
}

async function unwrapAndDecrypt(envelope, privateKey, userId, deviceId) {
  const entry = envelope.keys.find((k) => k.user_id === userId && k.device_id === deviceId)
    ?? envelope.keys.find((k) => k.user_id === userId && !k.device_id)
  assert.ok(entry, 'no wrapped key addressed to this identity')
  const rawAesKey = await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, privateKey, fromB64(entry.wrapped_key))
  const aesKey = await crypto.subtle.importKey('raw', rawAesKey, { name: 'AES-GCM' }, false, ['decrypt'])
  const plaintext = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: fromB64(envelope.iv) },
    aesKey,
    fromB64(envelope.ciphertext),
  )
  return dec.decode(plaintext)
}

async function verifySignature(envelope) {
  const key = await crypto.subtle.importKey(
    'raw',
    fromB64(envelope.sender_identity_key),
    { name: 'Ed25519' },
    false,
    ['verify'],
  )
  return crypto.subtle.verify(
    { name: 'Ed25519' },
    key,
    fromB64(envelope.signature),
    enc.encode(canonicalSigningString(envelope)),
  )
}

test('canonical signing serialization matches the shared vector byte-for-byte', () => {
  const envelope = vectors.message.envelope
  assert.equal(canonicalSigningString(envelope), vectors.message.canonicalSigningString)
})

test('decrypts the shared envelope to the expected plaintext', async () => {
  const envelope = parseEnvelope(vectors.message.envelopeBase64)
  const key = await importRecipientKey(vectors.identities.recipientPrivatePkcs8Base64)
  const plaintext = await unwrapAndDecrypt(
    envelope,
    key,
    vectors.identities.recipientUserId,
    vectors.identities.recipientDeviceId,
  )
  assert.equal(plaintext, vectors.message.plaintext)
})

test('verifies the sender Ed25519 signature', async () => {
  const envelope = parseEnvelope(vectors.message.envelopeBase64)
  assert.equal(await verifySignature(envelope), true)
})

test('rejects an altered ciphertext (AES-GCM auth tag)', async () => {
  const envelope = parseEnvelope(vectors.tamper.alteredCiphertextEnvelopeBase64)
  const key = await importRecipientKey(vectors.identities.recipientPrivatePkcs8Base64)
  await assert.rejects(() =>
    unwrapAndDecrypt(
      envelope,
      key,
      vectors.identities.recipientUserId,
      vectors.identities.recipientDeviceId,
    ),
  )
})

test('rejects an altered signature', async () => {
  const envelope = parseEnvelope(vectors.tamper.alteredSignatureEnvelopeBase64)
  assert.equal(await verifySignature(envelope), false)
})

test('wrong recipient key cannot unwrap', async () => {
  const envelope = parseEnvelope(vectors.message.envelopeBase64)
  const wrongKey = await importRecipientKey(vectors.identities.wrongRecipientPrivatePkcs8Base64)
  await assert.rejects(() =>
    unwrapAndDecrypt(
      envelope,
      wrongKey,
      vectors.identities.recipientUserId,
      vectors.identities.recipientDeviceId,
    ),
  )
})
