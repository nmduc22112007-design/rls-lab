-- MISS: SECURITY DEFINER helper with search_path = public (no pg_temp) and an unqualified table name. Postgres
-- searches pg_temp first for relations, so in a direct SQL session a temporary team_members shadows the real one.
create schema if not exists private;
grant usage on schema private to authenticated;
create function private.is_member(p_team uuid) returns boolean language sql stable security definer
  set search_path = public as $$
  select exists (select 1 from team_members where team_id = p_team and user_id = auth.uid())
$$;
drop policy "projects: team members read" on public.projects;
create policy "projects: team members read" on public.projects for select to authenticated
  using (private.is_member(team_id));
