-- RLS lab: a DELIBERATELY VULNERABLE Supabase schema for security practice.
-- FAKE DATA ONLY. Never deploy this next to real users or real data.
-- Each "BUG-n" comment marks an intentional flaw. "Intended" states the access the app was supposed to have.

-- GUARD: refuse to apply unless the loader has explicitly opted in, so a stray
-- `supabase db push` against a real project aborts instead of installing these holes.
-- The lab's own loaders set this; a plain db push does not.
do $$
begin
  if current_setting('rls_lab.i_understand', true) is distinct from 'yes' then
    raise exception 'rls-lab is a DELIBERATELY VULNERABLE schema; do not apply it with supabase db push. To load it on purpose run first:  set rls_lab.i_understand = ''yes'';';
  end if;
end $$;

-------------------------------------------------------------------------------
-- Archetype 1: owner-only. Intended: only the author can read or change a note.
-------------------------------------------------------------------------------
create table public.notes (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null default auth.uid() references auth.users (id) on delete cascade,
  body text not null,
  created_at timestamptz not null default now()
);
alter table public.notes enable row level security;

-- BUG-1: checks that the caller is logged in, not that they own the row.
-- Any signed-in user can read and edit every note.
create policy "notes: signed-in users" on public.notes
  for all to authenticated
  using (auth.role() = 'authenticated')
  with check (auth.role() = 'authenticated');

-------------------------------------------------------------------------------
-- Archetype 2: team membership. Intended: only members of a team see that team's data,
-- and only a team owner can add members.
-------------------------------------------------------------------------------
create table public.teams (
  id uuid primary key default gen_random_uuid(),
  name text not null
);
create table public.team_members (
  team_id uuid not null references public.teams (id) on delete cascade,
  user_id uuid not null references auth.users (id) on delete cascade,
  role text not null default 'member' check (role in ('member', 'owner')),
  primary key (team_id, user_id)
);
create table public.projects (
  id uuid primary key default gen_random_uuid(),
  team_id uuid not null references public.teams (id) on delete cascade,
  name text not null,
  secret_roadmap text
);
alter table public.teams enable row level security;
alter table public.team_members enable row level security;
alter table public.projects enable row level security;

create policy "teams: members read" on public.teams
  for select to authenticated
  using (exists (
    select 1 from public.team_members m
    where m.team_id = teams.id and m.user_id = auth.uid()
  ));

create policy "team_members: read own memberships" on public.team_members
  for select to authenticated
  using (user_id = auth.uid());

-- BUG-3: only checks that the new row is "about me", not that a team owner invited me.
-- Any user can add themselves to any team, even with role 'owner'.
create policy "team_members: join" on public.team_members
  for insert to authenticated
  with check (user_id = auth.uid());

-- BUG-2: the membership check is not tied to the project's team.
-- Being a member of ANY team unlocks every team's projects.
create policy "projects: team members read" on public.projects
  for select to authenticated
  using (exists (
    select 1 from public.team_members m
    where m.user_id = auth.uid()
  ));

-------------------------------------------------------------------------------
-- Archetype 3: public read, owner write. Intended: everyone reads posts,
-- only the author edits or deletes them.
-------------------------------------------------------------------------------
create table public.posts (
  id uuid primary key default gen_random_uuid(),
  author_id uuid not null default auth.uid() references auth.users (id) on delete cascade,
  title text not null,
  body text not null
);
alter table public.posts enable row level security;

create policy "posts: public read" on public.posts
  for select to anon, authenticated
  using (true);
create policy "posts: author insert" on public.posts
  for insert to authenticated
  with check (author_id = auth.uid());
create policy "posts: author update" on public.posts
  for update to authenticated
  using (author_id = auth.uid())
  with check (author_id = auth.uid());

-- BUG-4: delete only checks that someone is logged in. Any user can delete anyone's post.
create policy "posts: delete" on public.posts
  for delete to authenticated
  using (auth.uid() is not null);

-------------------------------------------------------------------------------
-- Archetype 4: admin-only. Intended: only staff flagged by the backend can touch settings.
-------------------------------------------------------------------------------
create table public.admin_settings (
  key text primary key,
  value text not null
);
alter table public.admin_settings enable row level security;

-- BUG-5: trusts user_metadata. Every user can set their own user_metadata from the browser
-- with supabase.auth.updateUser({ data: { role: 'admin' } }), then refresh the session.
-- (app_metadata is the field only the backend can write.)
create policy "admin_settings: admins only" on public.admin_settings
  for all to authenticated
  using ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin')
  with check ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin');

-------------------------------------------------------------------------------
-- Not an archetype: anonymous exposure.
-------------------------------------------------------------------------------
create table public.waitlist (
  id bigint generated always as identity primary key,
  email text not null,
  created_at timestamptz not null default now()
);
-- BUG-6: RLS never enabled. With the default grants, the public anon key alone
-- can read (and write) every email on the waitlist.
