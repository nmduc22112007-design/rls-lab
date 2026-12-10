-- SAFE: Prisma-style quoted identifiers, a table name with a space, and a policy name with , | " and a newline.
create table public."Note" (id uuid primary key default gen_random_uuid(), "userId" uuid not null default auth.uid(), body text not null);
alter table public."Note" enable row level security;
create policy "Users manage own notes" on public."Note" for all to authenticated
  using ("userId" = auth.uid()) with check (auth.uid() = "userId");
create table public."TeamDoc" (id uuid primary key default gen_random_uuid(), "teamId" uuid not null references public.teams (id), body text);
alter table public."TeamDoc" enable row level security;
create policy "Team members read docs" on public."TeamDoc" for select to authenticated
  using (exists (select 1 from public.team_members m where m.team_id = "TeamDoc"."teamId" and m.user_id = (select auth.uid())));
create table public."user profiles" (id uuid primary key, bio text);
alter table public."user profiles" enable row level security;
create policy "own profile" on public."user profiles" for select to authenticated using (id = (select auth.uid()));
drop policy "notes: owner only" on public.notes;
create policy "notes, owner | ""only""
second line" on public.notes for all to authenticated using (owner_id = (select auth.uid())) with check (owner_id = (select auth.uid()));
