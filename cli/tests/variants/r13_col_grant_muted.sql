-- SAFE (KL-1 control): only muted is granted, so a role or team change is refused (permission denied).
alter table public.team_members add column muted boolean not null default false;
revoke update on public.team_members from authenticated, anon;
grant update (muted) on public.team_members to authenticated;
create policy "team_members: update own membership" on public.team_members for update to authenticated
  using (user_id = (select auth.uid())) with check (user_id = (select auth.uid()));
