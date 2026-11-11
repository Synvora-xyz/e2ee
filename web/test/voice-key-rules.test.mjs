// Room keys of encrypted server calls (src/lib/e2ee/voiceKeyRules.ts): which
// ones a device decrypts and installs, against the shared cases (the mobile
// client checks the same ones in mobile/test/voice_key_rules_test.dart).
//
//   node --test web/test/voice-key-rules.test.mjs

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'

const here = path.dirname(fileURLToPath(import.meta.url))
const source = await readFile(path.resolve(here, '..', 'src', 'lib', 'e2ee', 'voiceKeyRules.ts'), 'utf8')
const { outputText } = ts.transpileModule(source, {
  compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
})
const rules = await import(`data:text/javascript;base64,${Buffer.from(outputText).toString('base64')}`)
const vectors = JSON.parse(
  await readFile(path.resolve(here, '..', '..', 'test-vectors', 'voice-key-vectors.json'), 'utf8'),
)

const room = r => ({ serverId: r.server_id, channelId: r.channel_id, version: r.version })
const device = d => ({ userId: d.user_id, deviceId: d.device_id })
const call = c => c && { serverId: c.server_id, channelId: c.channel_id, installedVersion: c.installed_version }

test('v2 plaintext is byte for byte the shared one', () => {
  for (const vector of vectors.encode) {
    assert.equal(rules.encodeVoiceKeyV2(room(vector.room), vector.key), vector.plaintext)
  }
})

for (const vector of vectors.decode) {
  test(`v2 decode: ${vector.name}`, () => {
    if (vector.key === null) {
      assert.throws(() => rules.decodeVoiceKeyV2(vector.plaintext, room(vector.room)))
    } else {
      assert.equal(rules.decodeVoiceKeyV2(vector.plaintext, room(vector.room)), vector.key)
    }
  })
}

for (const vector of vectors.signal) {
  test(`signal: ${vector.name}`, () => {
    const run = () => rules.roomForKeySignal(call(vector.call), room(vector.room))
    if (vector.ok) assert.deepEqual(run(), room(vector.room))
    else assert.throws(run)
  })
}

for (const vector of vectors.accept) {
  test(`install: ${vector.name}`, () => {
    assert.equal(
      rules.acceptsRoomKey(
        { room: room(vector.received.room), from: device(vector.received.from) },
        { room: room(vector.expected.room), leader: device(vector.expected.leader) },
        vector.installed_version,
      ),
      vector.ok,
    )
  })
}

for (const vector of vectors.setup) {
  test(`setup: ${vector.name}`, () => {
    assert.equal(
      rules.callSetupRefusal({
        scope: vector.scope,
        provider: vector.provider,
        e2eeEnabled: vector.e2ee_enabled,
        leader: vector.leader ? device(vector.leader) : null,
      }),
      vector.refusal,
    )
  })
}

for (const vector of vectors.sdp) {
  test(`sdp: ${vector.name}`, () => {
    if (vector.fingerprints === null) {
      assert.throws(() => rules.sdpFingerprints(vector.sdp))
      return
    }
    assert.deepEqual(rules.sdpFingerprints(vector.sdp), vector.fingerprints)
    const input = vector.statement_input
    assert.equal(
      rules.callSdpStatement({
        scope: input.scope,
        serverId: input.server_id,
        channelId: input.channel_id,
        kind: input.kind,
        from: { userId: input.from.user_id, deviceId: input.from.device_id, identityKey: input.from.identity_key },
        toUserId: input.to_user_id,
        sdp: vector.sdp,
      }),
      vector.statement,
    )
  })
}
