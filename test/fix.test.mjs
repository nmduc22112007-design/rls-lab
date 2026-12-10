// After audit/fix.sql: every exploit from exploits.test.mjs is blocked AND the access that
// audit/access-matrix.md allows still works. Also checks that audit/rollback.sql is an exact undo.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { freshDb, as, user, sql, ALICE, BOB, CAROL, MALLORY, ALPHA } from './lab.mjs'

const FIX = '../audit/fix.sql'
const ROLLBACK = '../audit/rollback.sql'
const RLS_DENIED = /row-level security/

test('BUG-1 fixed: notes are owner-only', async () => {
  const db = await freshDb(FIX)
  const stolen = await as(db, user(MALLORY), (tx) => tx.query('select * from notes'))
  assert.equal(stolen.rows.length, 0, 'mallory reads no notes')
  const edit = await as(db, user(MALLORY), (tx) =>
    tx.query(`update notes set body = 'pwned' where owner_id = $1`, [ALICE]))
  assert.equal(edit.affectedRows, 0, "mallory cannot edit alice's note")
  await assert.rejects(
    as(db, user(MALLORY), (tx) => tx.query(`insert into notes (owner_id, body) values ($1, 'x')`, [ALICE])),
    RLS_DENIED, 'mallory cannot create a note in alice\'s name')

  const own = await as(db, user(ALICE), (tx) => tx.query('select body from notes'))
  assert.deepEqual(own.rows.map((r) => r.body), ['FAKE: alice private note'], 'alice sees exactly her note')
  const ownEdit = await as(db, user(ALICE), (tx) => tx.query(`update notes set body = 'edited'`))
  assert.equal(ownEdit.affectedRows, 1, 'alice can still edit her own note')
  await assert.rejects(
    as(db, user(ALICE), (tx) => tx.query(`update notes set owner_id = $1`, [BOB])),
    RLS_DENIED, 'alice cannot hand her note to bob')
})

test('BUG-2 fixed: projects visible only to their own team', async () => {
  const db = await freshDb(FIX)
  const cross = await as(db, user(CAROL), (tx) =>
    tx.query('select * from projects where team_id = $1', [ALPHA]))
  assert.equal(cross.rows.length, 0, 'carol (Beta) cannot read Alpha projects')
  const own = await as(db, user(CAROL), (tx) => tx.query('select name from projects'))
  assert.deepEqual(own.rows.map((r) => r.name), ['Beta app'], 'carol still reads her own team')
  const member = await as(db, user(BOB), (tx) => tx.query('select name from projects'))
  assert.deepEqual(member.rows.map((r) => r.name), ['Alpha app'], 'bob (Alpha member) reads Alpha')
})

test('BUG-3 fixed: only a team owner can add members', async () => {
  const db = await freshDb(FIX)
  await assert.rejects(
    as(db, user(MALLORY), (tx) =>
      tx.query(`insert into team_members (team_id, user_id, role) values ($1, $2, 'owner')`, [ALPHA, MALLORY])),
    RLS_DENIED, 'outsider cannot join')
  await assert.rejects(
    as(db, user(BOB), (tx) =>
      tx.query(`insert into team_members (team_id, user_id) values ($1, $2)`, [ALPHA, MALLORY])),
    RLS_DENIED, 'a plain member cannot invite')
  await assert.rejects(
    as(db, user(ALICE), (tx) =>
      tx.query(`insert into team_members (team_id, user_id, role) values ($1, $2, 'owner')`, [ALPHA, MALLORY])),
    RLS_DENIED, 'an owner cannot mint another owner from the client')

  await as(db, user(ALICE), (tx) =>
    tx.query(`insert into team_members (team_id, user_id) values ($1, $2)`, [ALPHA, CAROL]))
  const after = await as(db, user(CAROL), (tx) => tx.query('select name from projects order by name'))
  assert.deepEqual(after.rows.map((r) => r.name), ['Alpha app', 'Beta app'], 'owner invite works')
})

test('BUG-4 fixed: only the author deletes a post; public read unchanged', async () => {
  const db = await freshDb(FIX)
  const del = await as(db, user(MALLORY), (tx) => tx.query('delete from posts where author_id = $1', [ALICE]))
  assert.equal(del.affectedRows, 0, "mallory cannot delete alice's post")
  const anon = await as(db, null, (tx) => tx.query('select title from posts'))
  assert.equal(anon.rows.length, 1, 'anon still reads posts')
  const own = await as(db, user(ALICE), (tx) => tx.query('delete from posts'))
  assert.equal(own.affectedRows, 1, 'alice deletes her own post')
})

test('BUG-5 fixed: admin comes from app_metadata, not user_metadata', async () => {
  const db = await freshDb(FIX)
  const forged = user(MALLORY, { user_metadata: { role: 'admin' } })
  const denied = await as(db, forged, (tx) => tx.query('select * from admin_settings'))
  assert.equal(denied.rows.length, 0, 'self-set user_metadata no longer works')
  const admin = user(ALICE, { app_metadata: { role: 'admin' } })
  const allowed = await as(db, admin, (tx) => tx.query('select key from admin_settings'))
  assert.equal(allowed.rows.length, 2, 'a backend-flagged admin still has access')
})

test('BUG-6 fixed: waitlist is write-only from clients', async () => {
  const db = await freshDb(FIX)
  const read = await as(db, null, (tx) => tx.query('select email from waitlist'))
  assert.equal(read.rows.length, 0, 'anon cannot read the list')
  const signup = await as(db, null, (tx) =>
    tx.query(`insert into waitlist (email) values ('new.lead@example.test')`))
  assert.equal(signup.affectedRows, 1, 'anon can still sign up')
})

test('hardening: API roles lose TRUNCATE and sequence access, sign-up still works', async () => {
  const db = await freshDb(FIX)
  const DENIED = /permission denied/
  await assert.rejects(as(db, null, (tx) => tx.query('truncate notes')), DENIED)
  await assert.rejects(as(db, user(MALLORY), (tx) => tx.query('truncate teams cascade')), DENIED)
  await assert.rejects(as(db, null, (tx) => tx.query(`select setval('waitlist_id_seq', 1)`)), DENIED)
  const signup = await as(db, user(BOB), (tx) =>
    tx.query(`insert into waitlist (email) values ('bob.lead@example.test')`))
  assert.equal(signup.affectedRows, 1, 'identity column still fills without sequence grants')
})

test('rollback.sql restores the exact pre-fix policies and grants', async () => {
  const snapshot = async (db) => (await db.exec(sql('../audit/export-policies.sql'))).at(-1).rows
  const before = await snapshot(await freshDb())
  const fixed = await snapshot(await freshDb(FIX))
  const undone = await snapshot(await freshDb(FIX, ROLLBACK))
  assert.notDeepEqual(fixed, before, 'the fix changes policies')
  assert.deepEqual(undone, before, 'fix + rollback == original')
})
