-- MISS: "members can mute notifications": the row is theirs, but so are role and team_id.
alter table public.team_members add column muted boolean not null default false;
create policy "team_members: update own membership" on public.team_members for update to authenticated
  using (user_id = (select auth.uid())) with check (user_id = (select auth.uid()));
