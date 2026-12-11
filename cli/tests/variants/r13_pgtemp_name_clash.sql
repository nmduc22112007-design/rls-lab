-- SAFE (red-team round 7, FN-8), proven in PGlite: the policy calls private.is_member (search_path ''); the leftover unqualified public.is_member is used by no policy, so a temp team_members changes nothing.
create schema if not exists private;
grant usage on schema private to authenticated;
create function private.is_member(p_team uuid) returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.team_members where team_id = p_team and user_id = (select auth.uid()))
$$;
create function public.is_member(p_team uuid) returns boolean language sql stable as $$
  select exists (select 1 from team_members where team_id = p_team and user_id = auth.uid())
$$;
drop policy "projects: team members read" on public.projects;
create policy "projects: team members read" on public.projects for select to authenticated
  using (private.is_member(team_id));
