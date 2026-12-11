-- MISS (KL-1): table-level UPDATE revoked, but the column grant lists role: bob sets role = owner on his own row.
alter table public.team_members add column muted boolean not null default false;
revoke update on public.team_members from authenticated, anon;
grant update (muted, role) on public.team_members to authenticated;
create policy "team_members: update own membership" on public.team_members for update to authenticated
  using (user_id = (select auth.uid())) with check (user_id = (select auth.uid()));
