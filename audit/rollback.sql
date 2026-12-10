-- Undo audit/fix.sql: restores the exact policies and RLS state from before the fix.
-- WARNING: this re-opens all six vulnerabilities. Use only if the fix breaks the app,
-- and only long enough to correct the fix.
begin;

drop policy "notes: owner only" on public.notes;
create policy "notes: signed-in users" on public.notes
  for all to authenticated
  using (auth.role() = 'authenticated')
  with check (auth.role() = 'authenticated');

drop policy "projects: team members read" on public.projects;
create policy "projects: team members read" on public.projects
  for select to authenticated
  using (exists (
    select 1 from public.team_members m
    where m.user_id = auth.uid()
  ));

drop policy "team_members: owners add members" on public.team_members;
create policy "team_members: join" on public.team_members
  for insert to authenticated
  with check (user_id = auth.uid());

drop policy "posts: author delete" on public.posts;
create policy "posts: delete" on public.posts
  for delete to authenticated
  using (auth.uid() is not null);

drop policy "admin_settings: admins only" on public.admin_settings;
create policy "admin_settings: admins only" on public.admin_settings
  for all to authenticated
  using ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin')
  with check ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin');

drop policy "waitlist: anyone can sign up" on public.waitlist;
alter table public.waitlist disable row level security;

grant truncate, trigger, references on all tables in schema public to anon, authenticated;
grant all on all sequences in schema public to anon, authenticated;
alter default privileges in schema public grant truncate, trigger, references on tables to anon, authenticated;
alter default privileges in schema public grant all on sequences to anon, authenticated;

commit;
