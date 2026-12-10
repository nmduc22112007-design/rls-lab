// The CLI tests read committed CSV exports. Fail if they no longer match the schema, fix or variants,
// so the Python tests never pass against a stale picture. Regenerate with: npm run fixtures
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { exportCsv } from '../scripts/export.mjs'
import { FIXTURES } from '../scripts/fixtures.mjs'

for (const [name, files] of Object.entries(FIXTURES)) {
  test(`cli fixture ${name}.csv is up to date`, async () => {
    const committed = readFileSync(`cli/tests/fixtures/${name}.csv`, 'utf8').replace(/\r\n/g, '\n')
    assert.equal(await exportCsv(files), committed)
  })
}
