-- MISS: BUG-2 as = any(array(select ...)): the caller is checked, the project's team is not (PC-6).
drop policy "projects: team members read" on public.projects;
create policy "projects: team members read" on public.projects for select to authenticated
  using ((select auth.uid()) = any (array(select m.user_id from public.team_members m)));
