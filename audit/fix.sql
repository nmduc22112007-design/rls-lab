-- Audit fix for rls-lab, matched to audit/access-matrix.md.
-- Apply on a staging copy first, run the tests, then production. Undo with audit/rollback.sql.
-- auth.uid() / auth.jwt() are wrapped in (select ...) so Postgres evaluates them once per query,
-- not once per row (Supabase's documented RLS performance pattern).
begin;

-- BUG-1 notes (owner): role check -> ownership check, also on writes so nobody can create or move
-- a note into someone else's name.
drop policy "notes: signed-in users" on public.notes;
create policy "notes: owner only" on public.notes
  for all to authenticated
  using (owner_id = (select auth.uid()))
  with check (owner_id = (select auth.uid()));

-- BUG-2 projects (team): tie the membership check to the project's own team.
drop policy "projects: team members read" on public.projects;
create policy "projects: team members read" on public.projects
  for select to authenticated
  using (exists (
    select 1 from public.team_members m
    where m.team_id = projects.team_id
      and m.user_id = (select auth.uid())
  ));

-- BUG-3 team_members (team): only an existing owner of that team may add members, and only as
-- 'member'. Granting 'owner' stays a backend job: from the client an added owner could not be removed.
-- The subquery only sees the caller's own membership rows (select policy), which is exactly the
-- row we need, so there is no policy recursion.
drop policy "team_members: join" on public.team_members;
create policy "team_members: owners add members" on public.team_members
  for insert to authenticated
  with check (role = 'member' and exists (
    select 1 from public.team_members m
    where m.team_id = team_members.team_id
      and m.user_id = (select auth.uid())
      and m.role = 'owner'
  ));

-- BUG-4 posts (public-read / owner-write): delete only your own posts.
drop policy "posts: delete" on public.posts;
create policy "posts: author delete" on public.posts
  for delete to authenticated
  using (author_id = (select auth.uid()));

-- BUG-5 admin_settings (admin): trust app_metadata (only the service role can write it),
-- not user_metadata (every user can write their own).
drop policy "admin_settings: admins only" on public.admin_settings;
create policy "admin_settings: admins only" on public.admin_settings
  for all to authenticated
  using (((select auth.jwt()) -> 'app_metadata' ->> 'role') = 'admin')
  with check (((select auth.jwt()) -> 'app_metadata' ->> 'role') = 'admin');

-- BUG-6 waitlist (exception: sign-up form): turn RLS on, allow insert only. No select policy,
-- so no client can read the list back.
alter table public.waitlist enable row level security;
create policy "waitlist: anyone can sign up" on public.waitlist
  for insert to anon, authenticated
  with check (true);

-- Hardening (found by red-team): RLS does not cover TRUNCATE, and the API roles never need
-- TRIGGER, REFERENCES or SELECT/UPDATE on sequences (USAGE stays: serial defaults need nextval).
-- Not reachable through PostgREST today, so this is defense in depth, not a live exploit.
revoke truncate, trigger, references on all tables in schema public from anon, authenticated;
-- keep USAGE: serial/bigserial defaults call nextval(), which needs it
revoke select, update on all sequences in schema public from anon, authenticated;
alter default privileges in schema public revoke truncate, trigger, references on tables from anon, authenticated;
alter default privileges in schema public revoke select, update on sequences from anon, authenticated;

commit;
