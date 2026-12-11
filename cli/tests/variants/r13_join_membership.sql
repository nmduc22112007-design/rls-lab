-- SAFE: membership sub-select that starts with a join (deparsed FROM (team_members m JOIN teams t ...)) (PC-5).
alter table public.teams add column archived boolean not null default false;
drop policy "projects: team members read" on public.projects;
create policy "projects: team members read" on public.projects for select to authenticated
  using (exists (select 1 from public.team_members m join public.teams t on t.id = m.team_id
    where m.team_id = projects.team_id and m.user_id = (select auth.uid()) and not t.archived));
