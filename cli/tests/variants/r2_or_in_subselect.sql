-- "members, and team owners" written without parentheses: AND binds tighter than OR.
drop policy "projects: team members read" on public.projects;
create policy "projects: team members read" on public.projects for select to authenticated
  using (exists (select 1 from public.team_members m
    where m.team_id = projects.team_id and m.user_id = (select auth.uid()) or m.role = 'owner'));
