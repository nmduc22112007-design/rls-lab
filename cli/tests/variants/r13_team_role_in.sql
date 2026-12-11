-- SAFE: owners and admins add members with m.role in ('owner', 'admin'); matrix insert = [team:owner, team:admin] (PC-2).
alter table public.team_members drop constraint team_members_role_check;
alter table public.team_members add constraint team_members_role_check check (role in ('member', 'admin', 'owner'));
drop policy "team_members: owners add members" on public.team_members;
create policy "team_members: owners and admins add members" on public.team_members for insert to authenticated
  with check (role = 'member' and exists (select 1 from public.team_members m
    where m.team_id = team_members.team_id and m.user_id = (select auth.uid()) and m.role in ('owner', 'admin')));
