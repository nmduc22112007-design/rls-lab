// Self-checks for the real-world evaluation runner (eval/run.mjs).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { splitSql, adapt } from '../eval/run.mjs'

test('splitSql keeps quoted, dollar-quoted and commented semicolons inside one statement', () => {
  const sql = `create table t (a text default 'x;y'); -- c; d
create function f() returns int language plpgsql as $f$ begin return 1; end $f$;
/* a; /* nested; */ b; */ select "we;ird", E'it\\'s;', $$ ; $$, $1;
select 1`
  assert.deepEqual(splitSql(sql).map((s) => s.slice(0, 12)),
    ['create table', '-- c; d\ncrea', '/* a; /* nes', 'select 1'])
})

test('adapt skips extensions PGlite lacks and maps vector columns', () => {
  assert.equal(adapt('create extension if not exists vector with schema extensions'), null)
  assert.match(adapt('create extension "uuid-ossp" with schema extensions'), /if not exists "uuid-ossp"/)
  assert.equal(adapt('create table d (e extensions.vector(1536), h halfvec (3), q "public"."vector"(3))'),
    'create table d (e extensions.vector, h halfvec, q "public"."vector")')
  assert.equal(adapt('CREATE EXTENSION IF NOT EXISTS "vector" WITH SCHEMA "public"'),
    'create domain public.vector as real[]; create domain public.halfvec as real[]')
})
