// Contact security code conformance: web side. The mobile client checks the
// same vectors (mobile/test/contact_safety_code_test.dart), so both platforms
// show identical codes and accept each other's QR.
//
//   node --test web/test/contact-safety-code.test.mjs

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'

const here = path.dirname(fileURLToPath(import.meta.url))

// CI runs Node 20, which cannot import .ts files: transpile the (dependency-
// free) module with the project's own TypeScript and import the result.
const source = await readFile(path.resolve(here, '..', 'src', 'lib', 'contactSafetyCode.ts'), 'utf8')
const { outputText } = ts.transpileModule(source, {
  compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
})
const { contactSafetyCode, checkScannedContactCode, isCodeDevice } = await import(
  `data:text/javascript;base64,${Buffer.from(outputText).toString('base64')}`
)
const { vectors } = JSON.parse(
  await readFile(path.resolve(here, '..', '..', 'test-vectors', 'contact-safety-code-vectors.json'), 'utf8'),
)

const devices = list => list.map(d => ({ deviceId: d.device_id, identityKey: d.identity_key, publicKey: d.public_key }))

for (const [index, v] of vectors.entries()) {
  test(`vector ${index}: same code from both sides`, async () => {
    const mine = await contactSafetyCode(v.self_user_id, devices(v.self_devices), v.contact_user_id, devices(v.contact_devices))
    const theirs = await contactSafetyCode(
      v.contact_user_id,
      devices([...v.contact_devices].reverse()),
      v.self_user_id,
      devices([...v.self_devices].reverse()),
    )
    assert.deepEqual(mine.digits, v.digits)
    assert.equal(mine.qrPayload, v.qr_payload)
    assert.deepEqual(theirs, mine)
  })

  test(`vector ${index}: QR checks`, async () => {
    const mine = await contactSafetyCode(v.self_user_id, devices(v.self_devices), v.contact_user_id, devices(v.contact_devices))
    assert.equal(checkScannedContactCode(v.qr_payload, v.self_user_id, v.contact_user_id, mine), 'match')
    const extraDevice = await contactSafetyCode(v.self_user_id, devices(v.self_devices), v.contact_user_id, [
      ...devices(v.contact_devices),
      { deviceId: '1', identityKey: 'R0hPU1Q=', publicKey: 'R0hPU1Q=' },
    ])
    assert.equal(checkScannedContactCode(extraDevice.qrPayload, v.self_user_id, v.contact_user_id, mine), 'mismatch')
    // Same identity key, swapped message key: must not match either.
    const swapped = devices(v.contact_devices).map(d => ({ ...d, publicKey: 'QVRUQUNLRVI=' }))
    const swappedCode = await contactSafetyCode(v.self_user_id, devices(v.self_devices), v.contact_user_id, swapped)
    assert.equal(checkScannedContactCode(swappedCode.qrPayload, v.self_user_id, v.contact_user_id, mine), 'mismatch')
    assert.equal(checkScannedContactCode(v.qr_payload, v.self_user_id, '1', mine), 'other-contact')
    assert.equal(checkScannedContactCode('https://example.com', v.self_user_id, v.contact_user_id, mine), 'invalid')
  })
}

test('only unambiguous devices are committed to', async () => {
  assert.equal(isCodeDevice({ deviceId: '123', identityKey: 'QUJD', publicKey: 'REVG' }), true)
  // Separators or non-decimal ids could make two device sets hash the same.
  assert.equal(isCodeDevice({ deviceId: '123', identityKey: 'QU|JD', publicKey: 'REVG' }), false)
  assert.equal(isCodeDevice({ deviceId: '12,3', identityKey: 'QUJD', publicKey: 'REVG' }), false)
  assert.equal(isCodeDevice({ deviceId: 'abc', identityKey: 'QUJD', publicKey: 'REVG' }), false)
  assert.equal(isCodeDevice({ deviceId: '123', identityKey: '', publicKey: 'REVG' }), false)
  await assert.rejects(contactSafetyCode('1:2', [], '3', []))
})
