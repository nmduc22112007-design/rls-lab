-- MISS: an invoker policy helper with no SET at all resolves names through the caller's search_path, where pg_temp
-- comes first for relations unless it is listed.
create schema if not exists private;
grant usage on schema private to authenticated;
create function private.is_member(p_team uuid) returns boolean language sql stable as $$
  select exists (select 1 from team_members where team_id = p_team and user_id = auth.uid())
$$;
drop policy "projects: team members read" on public.projects;
create policy "projects: team members read" on public.projects for select to authenticated
  using (private.is_member(team_id));
