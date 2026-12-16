// Produce the audit export (audit/export-policies.sql) as CSV, the same shape a project owner
// downloads from the Supabase SQL Editor, for any schema loaded into PGlite.
// Usage: node scripts/export.mjs <sql file>... > export.csv
//   (Windows PowerShell 5.1 "> file" writes UTF-16; rlscheck reads it, but prefer: ... | Out-File -Encoding utf8 export.csv)
// Files are applied in order on top of test/supabase-shim.sql; paths are relative to the cwd.
// The query also emits the "(column)", "(check)", "(column grant ...)", "(trigger)" and "(function args)" rows.
import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
import { PGlite } from '@electric-sql/pglite'

const own = (p) => readFileSync(new URL(p, import.meta.url), 'utf8')

export async function exportCsv(files) {
  const db = new PGlite()
  let res
  try {
    await db.exec(own('../test/supabase-shim.sql'))
    await db.exec(`set rls_lab.i_understand = 'yes'`) // opt in to the lab schema's load guard (harmless for other files)
    for (const f of files) await db.exec(readFileSync(f, 'utf8'))
    res = (await db.exec(own('../audit/export-policies.sql'))).at(-1)
  } finally {
    await db.close()  // one database per fixture: without this, npm run fixtures keeps every one in memory
  }
  const cols = res.fields.map((f) => f.name)
  const cell = (v) => (v == null ? '' : `"${String(v).replaceAll('"', '""')}"`)
  return [cols.join(','), ...res.rows.map((r) => cols.map((c) => cell(r[c])).join(','))].join('\n') + '\n'
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const files = process.argv.slice(2)
  if (!files.length) {
    console.error('usage: node scripts/export.mjs <sql file>... > export.csv')
    process.exit(2)
  }
  process.stdout.write(await exportCsv(files))
}
