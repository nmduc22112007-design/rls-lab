// Real-world evaluation (docs/eval-plan.md): apply a project's supabase/migrations to PGlite, export it with
// audit/export-policies.sql and write the CSV. Usage: node eval/run.mjs <repo dir> <out.csv> [splinter.sql]
// With splinter.sql (github.com/supabase/splinter), its lint rows go to <out>.splinter.json for comparison.
// Best effort: statements run one by one and failures are logged, so one unsupported statement (an extension
// PGlite lacks, a publication) does not lose the rest. The repo is untrusted: only its .sql files are read.
import { readFileSync, readdirSync, writeFileSync, existsSync } from 'node:fs'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { PGlite } from '@electric-sql/pglite'
import { pgcrypto } from '@electric-sql/pglite/contrib/pgcrypto'
import { uuid_ossp } from '@electric-sql/pglite/contrib/uuid_ossp'
import { pg_trgm } from '@electric-sql/pglite/contrib/pg_trgm'
import { citext } from '@electric-sql/pglite/contrib/citext'
import { hstore } from '@electric-sql/pglite/contrib/hstore'
import { ltree } from '@electric-sql/pglite/contrib/ltree'
import { unaccent } from '@electric-sql/pglite/contrib/unaccent'
import { fuzzystrmatch } from '@electric-sql/pglite/contrib/fuzzystrmatch'
import { btree_gist } from '@electric-sql/pglite/contrib/btree_gist'
import { btree_gin } from '@electric-sql/pglite/contrib/btree_gin'

const EXT = { pgcrypto, uuid_ossp, pg_trgm, citext, hstore, ltree, unaccent, fuzzystrmatch, btree_gist, btree_gin }
const own = (p) => readFileSync(new URL(p, import.meta.url), 'utf8')

/** Split SQL text into statements on top-level semicolons (quotes, dollar quotes and comments respected). */
export function splitSql(sql) {
  const out = []
  let start = 0, i = 0
  while (i < sql.length) {
    const c = sql[i], two = sql.slice(i, i + 2)
    if (two === '--') { i = sql.indexOf('\n', i); if (i < 0) break; continue }
    if (two === '/*') {
      let depth = 1; i += 2
      while (i < sql.length && depth) {
        if (sql.startsWith('/*', i)) { depth++; i += 2 } else if (sql.startsWith('*/', i)) { depth--; i += 2 } else i++
      }
      continue
    }
    if (c === "'" || c === '"') {
      const esc = c === "'" && /[eE]$/.test(sql.slice(Math.max(0, i - 1), i)) && !/\w/.test(sql[i - 2] ?? ' ')
      i++
      while (i < sql.length) {
        if (esc && sql[i] === '\\') { i += 2; continue }
        if (sql[i] === c) { if (sql[i + 1] === c) { i += 2; continue } break }
        i++
      }
      i++
      continue
    }
    if (c === '$') {
      const m = /^\$([A-Za-z_]\w*)?\$/.exec(sql.slice(i))
      if (m && !/[\w$]/.test(sql[i - 1] ?? ' ')) {
        const end = sql.indexOf(m[0], i + m[0].length)
        i = end < 0 ? sql.length : end + m[0].length
        continue
      }
    }
    if (c === ';') { out.push(sql.slice(start, i)); start = i + 1 }
    i++
  }
  out.push(sql.slice(start))
  return out.map((s) => s.trim()).filter((s) => s.replace(/--[^\n]*|\/\*[\s\S]*?\*\//g, '').trim())
}

/** Rewrite what PGlite cannot run; null skips the statement. */
export function adapt(stmt) {
  const ext = /^create\s+extension\s+(?:if\s+not\s+exists\s+)?"?([\w-]+)"?/i.exec(stmt.replace(/^(?:--[^\n]*\n|\s)+/, ''))
  if (ext) {
    const name = ext[1].toLowerCase().replace('-', '_')
    const schema = /\bschema\s+"?(\w+)"?/i.exec(stmt)?.[1]
    if (name === 'vector' && schema && schema !== 'extensions')  // "remote_schema" dumps put pgvector in public
      return `create domain ${schema}.vector as real[]; create domain ${schema}.halfvec as real[]`
    return EXT[name] ? `create extension if not exists "${ext[1]}" schema extensions` : null
  }
  // vector(1536) -> vector (a real[] domain, see eval/supabase-extra.sql), quoted or not
  return stmt.replace(/\b(vector|halfvec)("?)\s*\(\s*\d+\s*\)/gi, '$1$2')
}

export async function evalRepo(dir, lintSql) {
  const mig = join(dir, 'supabase', 'migrations')
  const files = existsSync(mig) ? readdirSync(mig).filter((f) => f.endsWith('.sql')).sort() : []
  const db = new PGlite({ extensions: EXT })
  const log = { files: files.length, statements: 0, skipped: 0, failed: [] }
  try {
    await db.exec(own('../test/supabase-shim.sql'))
    await db.exec(own('./supabase-extra.sql'))
    await db.exec('set check_function_bodies = off; set search_path = public, extensions;')
    for (const f of files) {
      for (const raw of splitSql(readFileSync(join(mig, f), 'utf8'))) {
        log.statements++
        const stmt = adapt(raw)
        if (stmt == null) { log.skipped++; continue }
        try {
          await db.exec(stmt)
        } catch (e) {
          log.failed.push({ file: f, stmt: raw.slice(0, 120).replace(/\s+/g, ' '), error: String(e.message).slice(0, 160) })
          await db.exec('rollback').catch(() => {})
        }
      }
    }
    await db.exec('reset search_path')
    const res = (await db.exec(own('../audit/export-policies.sql'))).at(-1)
    const cols = res.fields.map((f) => f.name)
    const cell = (v) => (v == null ? '' : `"${String(v).replaceAll('"', '""')}"`)
    log.csv = [cols.join(','), ...res.rows.map((r) => cols.map((c) => cell(r[c])).join(','))].join('\n') + '\n'
    if (lintSql) {
      try {
        log.lints = (await db.exec(`begin; ${lintSql}; `)).at(-1).rows
          .map((r) => ({ name: r.name, level: r.level, categories: r.categories, detail: r.detail }))
      } catch (e) {
        log.lints = { error: String(e.message).slice(0, 200) }
      }
      await db.exec('rollback').catch(() => {})
    }
    log.tables = (await db.query("select count(*)::int n from pg_tables where schemaname = 'public'")).rows[0].n
  } finally {
    await db.close()
  }
  return log
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [dir, out, lint] = process.argv.slice(2)
  if (!dir || !out) { console.error('usage: node eval/run.mjs <repo dir> <out.csv>'); process.exit(2) }
  const { csv, lints, ...log } = await evalRepo(dir, lint && readFileSync(lint, 'utf8'))
  if (lint) writeFileSync(out.replace(/\.csv$/, '.splinter.json'), JSON.stringify(lints, null, 1))
  writeFileSync(out, csv)
  writeFileSync(out.replace(/\.csv$/, '.log.json'), JSON.stringify(log, null, 1))
  console.log(`${dir}: ${log.files} files, ${log.statements} statements, ${log.skipped} skipped, ` +
              `${log.failed.length} failed, ${log.tables} public tables`)
}
