-- MISS (red-team round 6), exploit run in PGlite.
create table public.prefs (user_id uuid primary key, v text);
create function public.sync_prefs() returns void language sql security definer set search_path = public as $$
  merge into prefs p using team_members m on p.user_id = m.user_id when not matched then insert values (m.user_id, 'x') $$;
