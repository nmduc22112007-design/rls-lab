-- SAFE: team membership written as team_id = any(array(select ...)) (PC-6).
drop policy "projects: team members read" on public.projects;
create policy "projects: team members read" on public.projects for select to authenticated
  using (team_id = any (array(select m.team_id from public.team_members m where m.user_id = (select auth.uid()))));
