// Which format a new encrypted write uses (src/lib/e2ee/v3WritePolicy.ts),
// against the cases shared with mobile/test/v3_write_policy_test.dart.
//
//   node --test web/test/v3-write-policy.test.mjs

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'

const here = path.dirname(fileURLToPath(import.meta.url))
const source = await readFile(path.resolve(here, '..', 'src', 'lib', 'e2ee', 'v3WritePolicy.ts'), 'utf8')
const { outputText } = ts.transpileModule(source, {
  compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
})
const { v3Downgrades, writeDecision } = await import(`data:text/javascript;base64,${Buffer.from(outputText).toString('base64')}`)
const vectors = JSON.parse(
  await readFile(path.resolve(here, '..', '..', 'test-vectors', 'v3-write-policy-vectors.json'), 'utf8'),
)

for (const vector of vectors.downgrades) {
  test(`downgrades: ${vector.name}`, () => {
    assert.deepEqual(v3Downgrades(vector.devices, new Set(vector.known)), {
      capable: vector.capable,
      downgraded: vector.downgraded,
    })
  })
}

for (const vector of vectors.decisions) {
  test(`decision: ${vector.name}`, () => {
    const decision = writeDecision({ plan: vector.plan, knownV3: vector.knownV3, v2Allowed: vector.v2Allowed })
    assert.equal('write' in decision ? decision.write : `blocked:${decision.blocked}`, vector.decision)
  })
}
