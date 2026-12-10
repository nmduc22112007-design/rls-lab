-- SAFE (needs review): membership delegated to SECURITY DEFINER helpers, as the Supabase docs suggest.
create function public.is_member_of(_team_id uuid) returns boolean language sql stable security definer set search_path = ''
  as $$ select exists (select 1 from public.team_members where team_id = _team_id and user_id = (select auth.uid())) $$;
create function public.is_owner_of(_team_id uuid) returns boolean language sql stable security definer set search_path = ''
  as $$ select exists (select 1 from public.team_members where team_id = _team_id and user_id = (select auth.uid()) and role = 'owner') $$;
drop policy "projects: team members read" on public.projects;
create policy "projects: team members read" on public.projects for select to authenticated using (public.is_member_of(team_id));
drop policy "teams: members read" on public.teams;
create policy "teams: members read" on public.teams for select to authenticated using (public.is_member_of(id));
drop policy "team_members: owners add members" on public.team_members;
create policy "team_members: owners add members" on public.team_members for insert to authenticated
  with check (role = 'member' and public.is_owner_of(team_id));
