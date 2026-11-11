// Trust decisions against a stable state (src/lib/e2ee/stableTrust.ts); the
// same cases run in mobile/test/stable_trust_test.dart.
//
//   node --test web/test/stable-trust.test.mjs

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'

const here = path.dirname(fileURLToPath(import.meta.url))
const source = await readFile(path.resolve(here, '..', 'src', 'lib', 'e2ee', 'stableTrust.ts'), 'utf8')
const { outputText } = ts.transpileModule(source, {
  compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
})
const { decideAtStableTrust } = await import(`data:text/javascript;base64,${Buffer.from(outputText).toString('base64')}`)

// A trust state a test can change while a decision is suspended. `revoke`
// is what another writer does: it changes the pin and bumps the generation.
function world() {
  const state = { generation: 0, revoked: false, pin: 'old' }
  return {
    state,
    revoke() {
      state.revoked = true
      state.pin = 'revoked'
      state.generation += 1
    },
    generation: () => state.generation,
  }
}

function decide(w, { duringEvaluation, duringCommit } = {}) {
  return decideAtStableTrust(w.generation, async () => {
    const accepted = !w.state.revoked
    const read = w.state.pin
    // The query is suspended here; the test changes trust meanwhile.
    await duringEvaluation?.()
    if (!accepted) return { result: 'reject' }
    return {
      result: 'accept',
      commit: async () => {
        if (w.state.pin !== read) return false // compare-and-set
        w.state.pin = 'approved'
        await duringCommit?.()
        return true
      },
      rollback: async () => {
        // Only our own write.
        if (w.state.pin === 'approved') w.state.pin = read
      },
    }
  }, 'wait')
}

test('a stable state: the decision and its writes stand', async () => {
  const w = world()
  assert.equal(await decide(w), 'accept')
  assert.equal(w.state.pin, 'approved')
})

test('trust revoked while the query is suspended: decided again, refused, nothing written', async () => {
  const w = world()
  let once = false
  const verdict = await decide(w, {
    duringEvaluation: async () => {
      if (!once) {
        once = true
        w.revoke()
      }
    },
  })
  assert.equal(verdict, 'reject')
  assert.equal(w.state.pin, 'revoked')
})

test('trust revoked while writing: the revocation stands, the old pin is not brought back', async () => {
  const w = world()
  let once = false
  const verdict = await decide(w, {
    duringCommit: async () => {
      if (!once) {
        once = true
        w.revoke()
      }
    },
  })
  assert.equal(verdict, 'reject')
  assert.equal(w.state.pin, 'revoked', 'rollback leaves a newer value alone')
})

test('the state changed between reading and writing: nothing is written, decided again', async () => {
  const w = world()
  let once = false
  const verdict = await decideAtStableTrust(w.generation, async () => {
    const read = w.state.pin
    if (!once) {
      once = true
      w.state.pin = 'someone-else' // a write without a generation bump
    }
    return {
      result: 'accept',
      commit: async () => {
        if (w.state.pin !== read) return false
        w.state.pin = 'approved'
        return true
      },
    }
  }, 'wait')
  assert.equal(verdict, 'accept')
  assert.equal(w.state.pin, 'approved', 'the second attempt read and replaced the current value')
})

test('a state that never settles: wait, nothing written', async () => {
  const w = world()
  const verdict = await decide(w, { duringEvaluation: async () => { w.state.generation += 1 } })
  assert.equal(verdict, 'wait')
  assert.equal(w.state.pin, 'old')
})
