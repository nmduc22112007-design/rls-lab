-- MISS (red-team round 7, FN-7/SP7-7), proven in PGlite: "$user", public without pg_temp is shadowable; the hint must keep "$user" quoted (unquoted it is a syntax error).
create schema if not exists private;
create schema if not exists extensions;
grant usage on schema private to authenticated;
create function public.my_note_count() returns bigint language sql stable security definer
  set search_path = "$user", public as $$ select count(*) from notes where owner_id = auth.uid() $$;
create function private.p1_is_member(p_team uuid) returns boolean language sql stable security definer
  set search_path = "$user", public, extensions as $$
  select exists (select 1 from team_members where team_id = p_team and user_id = auth.uid())
$$;
