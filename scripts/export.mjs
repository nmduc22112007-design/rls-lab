// Produce the audit export (audit/export-policies.sql) as CSV, the same shape a project owner
// downloads from the Supabase SQL Editor, for any schema loaded into PGlite.
// Usage: node scripts/export.mjs <sql file>... > export.csv
// Files are applied in order on top of test/supabase-shim.sql; paths are relative to the cwd.
import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
import { PGlite } from '@electric-sql/pglite'

const own = (p) => readFileSync(new URL(p, import.meta.url), 'utf8')

export async function exportCsv(files) {
  const db = new PGlite()
  await db.exec(own('../test/supabase-shim.sql'))
  for (const f of files) await db.exec(readFileSync(f, 'utf8'))
  const res = (await db.exec(own('../audit/export-policies.sql'))).at(-1)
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
