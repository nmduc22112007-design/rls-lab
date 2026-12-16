// Shared helpers: build a fresh lab database and run queries as a given Supabase caller.
import { readFileSync } from 'node:fs'
import { PGlite } from '@electric-sql/pglite'

export const sql = (p) => readFileSync(new URL(p, import.meta.url), 'utf8')

const BASE = [
  './supabase-shim.sql',
  '../supabase/migrations/20261210000000_lab_schema.sql',
  '../supabase/seed.sql',
]

export const ALICE = '11111111-1111-1111-1111-111111111111'
export const BOB = '22222222-2222-2222-2222-222222222222'
export const CAROL = '33333333-3333-3333-3333-333333333333'
export const MALLORY = '44444444-4444-4444-4444-444444444444'
export const ALPHA = 'aaaaaaaa-0000-0000-0000-000000000001'

// extra: more SQL files (relative to test/) applied after the seed, e.g. the audit fix.
export async function freshDb(...extra) {
  const db = new PGlite()
  await db.exec(`set rls_lab.i_understand = 'yes'`) // opt in to the deliberately vulnerable lab schema
  for (const f of [...BASE, ...extra]) await db.exec(sql(f))
  return db
}

// Run fn the way PostgREST would: JWT claims in request.jwt.claims, then switch to the API role.
// claims = null means the anon key with no login.
export function as(db, claims, fn) {
  const jwt = claims ? { role: 'authenticated', ...claims } : { role: 'anon' }
  return db.transaction(async (tx) => {
    await tx.query(`select set_config('request.jwt.claims', $1, true)`, [JSON.stringify(jwt)])
    await tx.exec(`set local role ${jwt.role}`)
    return fn(tx)
  })
}

export const user = (sub, extra = {}) => ({ sub, ...extra })
