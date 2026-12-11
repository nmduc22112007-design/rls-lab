-- MISS (red-team round 6), exploit run in PGlite.
-- MISS?: SECURITY DEFINER, search_path = public, unqualified team_members only after a comma (implicit join).
create schema if not exists private;
grant usage on schema private to authenticated;
create function private.is_member(p_team uuid) returns boolean language sql stable security definer
  set search_path = public as $$
  select exists (select 1 from public.teams t, team_members m
                 where t.id = p_team and m.team_id = t.id and m.user_id = auth.uid())
$$;
drop policy "projects: team members read" on public.projects;
create policy "projects: team members read" on public.projects for select to authenticated
  using (private.is_member(team_id));
