-- MISS: an "accept invite" path ORed into the owner-only insert policy: anyone joins any team, as owner.
drop policy "team_members: owners add members" on public.team_members;
create policy "team_members: join or owner adds" on public.team_members for insert to authenticated
  with check (user_id = (select auth.uid())
    or (role = 'member' and exists (select 1 from public.team_members m
        where m.team_id = team_members.team_id and m.user_id = (select auth.uid()) and m.role = 'owner')));
