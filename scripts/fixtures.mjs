// Every CSV the CLI tests read, and the SQL that produces it (applied in order on test/supabase-shim.sql).
// Each cli/tests/variants/<name>.sql is applied on top of the fixed lab. Paths are relative to the package root.
// Regenerate: npm run fixtures
import { readdirSync, writeFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
import { exportCsv } from './export.mjs'

const LAB = 'supabase/migrations/20261210000000_lab_schema.sql'
const FIX = 'audit/fix.sql'
const VARIANTS = 'cli/tests/variants'

export const FIXTURES = {
  'lab-vulnerable': [LAB],
  'lab-fixed': [LAB, FIX],
  ...Object.fromEntries(readdirSync(VARIANTS).filter((f) => f.endsWith('.sql'))
    .map((f) => [f.slice(0, -'.sql'.length), [LAB, FIX, `${VARIANTS}/${f}`]])),
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  for (const [name, files] of Object.entries(FIXTURES)) {
    writeFileSync(`cli/tests/fixtures/${name}.csv`, await exportCsv(files))
    console.log(`cli/tests/fixtures/${name}.csv`)
  }
}
