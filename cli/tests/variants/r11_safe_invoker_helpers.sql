-- SAFE: invoker policy helper with qualified names, one with pg_temp last, and an unqualified invoker function no
-- policy uses.
create schema if not exists private;
grant usage on schema private to authenticated;
create function private.is_member(p_team uuid) returns boolean language sql stable as $$
  select exists (select 1 from public.team_members where team_id = p_team and user_id = auth.uid())
$$;
create function private.is_member_b(p_team uuid) returns boolean language sql stable set search_path = public, pg_temp as $$
  select exists (select 1 from team_members where team_id = p_team and user_id = auth.uid())
$$;
create function public.my_team_count() returns bigint language sql stable as $$
  select count(*) from team_members where user_id = auth.uid()
$$;
drop policy "projects: team members read" on public.projects;
create policy "projects: team members read" on public.projects for select to authenticated
  using (private.is_member(team_id) or private.is_member_b(team_id));
