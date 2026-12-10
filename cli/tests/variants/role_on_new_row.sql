-- MISS: the owner check reads team_members.role of the NEW row, not the caller's membership m.role.
drop policy "team_members: owners add members" on public.team_members;
create policy "team_members: owners add members" on public.team_members for insert to authenticated
  with check (exists (select 1 from public.team_members m
    where m.team_id = team_members.team_id and m.user_id = (select auth.uid()) and team_members.role = 'owner'));
