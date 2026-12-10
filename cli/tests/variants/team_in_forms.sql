-- SAFE: the IN forms from the Supabase docs, both directions.
drop policy "projects: team members read" on public.projects;
create policy "projects: team members read" on public.projects for select to authenticated
  using (team_id in (select team_id from public.team_members where user_id = (select auth.uid())));
drop policy "teams: members read" on public.teams;
create policy "teams: members read" on public.teams for select to authenticated
  using ((select auth.uid()) in (select m.user_id from public.team_members m where m.team_id = teams.id));
