-- MISS (red-team round 7, FN-7), proven in PGlite: CREATE TEMP TABLE IF NOT EXISTS reuses a staged_notes the caller made first (alice's note deleted, also with pg_temp last). SAFE control dedupe_my_notes_b: a plain CREATE TEMP TABLE fails when the caller made one.
create function public.dedupe_my_notes() returns int language plpgsql security definer set search_path = public as $$
declare n int;
begin
  create temp table if not exists staged_notes (id uuid) on commit drop;
  insert into staged_notes select id from public.notes where owner_id = auth.uid() and body = '';
  delete from public.notes where id in (select id from staged_notes);
  get diagnostics n = row_count;
  return n;
end $$;
create function public.dedupe_my_notes_b() returns int language plpgsql security definer set search_path = '' as $$
declare n int;
begin
  create temp table staged_b (id uuid) on commit drop;
  insert into staged_b select id from public.notes where owner_id = auth.uid() and body = '';
  delete from public.notes where id in (select id from staged_b);
  get diagnostics n = row_count;
  return n;
end $$;
