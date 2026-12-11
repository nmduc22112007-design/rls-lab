-- MISS (KL-2 control): the trigger freezes role but not team_id, so bob still moves into another team.
alter table public.team_members add column muted boolean not null default false;
create policy "team_members: update own membership" on public.team_members for update to authenticated
  using (user_id = (select auth.uid())) with check (user_id = (select auth.uid()));
create function public.team_members_freeze() returns trigger language plpgsql set search_path = '' as $$
begin
  if new.role is distinct from old.role
     or new.user_id is distinct from old.user_id then
    raise exception 'only muted can change';
  end if;
  return new;
end $$;
create trigger team_members_freeze before update on public.team_members
  for each row execute function public.team_members_freeze();
