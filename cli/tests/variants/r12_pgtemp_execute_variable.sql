-- MISS: the query text sits in a variable and is glued together before EXECUTE; team_members has no schema.
create schema if not exists private;
grant usage on schema private to authenticated;
create function private.is_member(p_team uuid) returns boolean language plpgsql stable security definer
  set search_path = public as $$
declare
  ok boolean;
  q text := 'select exists (select 1 from ' || 'team_members m where m.team_id = $1 and m.user_id = auth.uid())';
begin
  execute q into ok using p_team;
  return ok;
end $$;
drop policy "projects: team members read" on public.projects;
create policy "projects: team members read" on public.projects for select to authenticated
  using (private.is_member(team_id));
