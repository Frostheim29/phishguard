import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import ts from 'typescript'

const source = await readFile(new URL('../src/classification.ts', import.meta.url), 'utf8')
const compiled = ts.transpileModule(source, {
  compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
}).outputText
const classification = await import(`data:text/javascript;base64,${Buffer.from(compiled).toString('base64')}`)

test('unverifiable assessments are excluded from safe and flagged analytics', () => {
  const items = [
    { verdict: 'Likely Safe', risk_level: 'Low', risk_score: 12 },
    { verdict: 'Likely Phishing', risk_level: 'High', risk_score: 80 },
    { verdict: 'Unverifiable', risk_level: 'Unverifiable', risk_score: 0 },
  ]
  assert.equal(classification.assessmentCategory(items[2]), 'unverifiable')
  assert.deepEqual(classification.assessmentStats(items), {
    safe: 1, flagged: 1, unverifiable: 1, classified: 2, high: 1, avg: 46,
  })
})
