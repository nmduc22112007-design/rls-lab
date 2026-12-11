-- MISS (red-team round 7, SP7-8), proven in PGlite: the definer has pg_temp last, but the invoker helper it calls sets search_path = public, so a temp team_members made p4_is_member return true.
create schema if not exists private;
grant usage on schema private to authenticated;
create function private.p4_helper(p_team uuid) returns boolean language sql stable
  set search_path = public as $$
  select exists (select 1 from team_members where team_id = p_team and user_id = auth.uid())
$$;
create function private.p4_is_member(p_team uuid) returns boolean language sql stable security definer
  set search_path = public, pg_temp as $$ select private.p4_helper(p_team) $$;
