-- MISS (red-team round 6), exploit run in PGlite.
-- MISS?: the SECURITY DEFINER wrapper names everything with a schema; its invoker helper does not and inherits
-- the wrapper's search_path (public, no pg_temp) and the owner's rights.
create schema if not exists private;
grant usage on schema private to authenticated;
create function private.member_teams() returns setof uuid language sql stable
  as $$ select team_id from team_members where user_id = auth.uid() $$;
create function private.is_member(p_team uuid) returns boolean language sql stable security definer
  set search_path = public as $$
  select p_team in (select private.member_teams())
$$;
drop policy "projects: team members read" on public.projects;
create policy "projects: team members read" on public.projects for select to authenticated
  using (private.is_member(team_id));
