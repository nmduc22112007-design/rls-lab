// Safety guards: the lab schema must refuse a plain `supabase db push`, and the
// REST exploit script must refuse any target that is not a confirmed throwaway project.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { PGlite } from '@electric-sql/pglite'
import { projectRef, assertLabTarget } from './rest/exploit-rest.mjs'

const read = (p) => readFileSync(new URL(p, import.meta.url), 'utf8')
const SHIM = read('./supabase-shim.sql')
const SCHEMA = read('../supabase/migrations/20261210000000_lab_schema.sql')

// --- migration guard: `supabase db push` sets no opt-in, so it must abort ---
test('lab schema refuses to load without the opt-in', async () => {
  const db = new PGlite()
  await db.exec(SHIM)
  await assert.rejects(db.exec(SCHEMA), /i_understand|deliberately vulnerable|db push/i)
  await db.close()
})

test('lab schema loads once the opt-in is set', async () => {
  const db = new PGlite()
  await db.exec(SHIM)
  await db.exec(`set rls_lab.i_understand = 'yes'`)
  await db.exec(SCHEMA) // must not throw
  await db.close()
})

// --- exploit-rest target guard ---
const LAB = 'https://abcdefghijklmnopqrst.supabase.co'
const OTHER = 'https://zzzzzzzzzzzzzzzzzzzz.supabase.co'

test('assertLabTarget refuses without explicit confirmation', () => {
  assert.throws(() => assertLabTarget({ url: LAB, confirmed: false }), /RLS_LAB_I_OWN_THIS/)
})

test('assertLabTarget refuses a non-supabase.co URL', () => {
  assert.throws(() => assertLabTarget({ url: 'https://api.mybank.example', confirmed: true }), /supabase\.co/)
})

test('assertLabTarget refuses when the URL ref differs from the state file', () => {
  assert.throws(() => assertLabTarget({ url: OTHER, stateRef: projectRef(LAB), confirmed: true }), /does not match/)
})

test('assertLabTarget returns the ref for a confirmed, matching project', () => {
  const ref = projectRef(LAB)
  assert.equal(assertLabTarget({ url: LAB, stateRef: ref, confirmed: true }), ref)
})
