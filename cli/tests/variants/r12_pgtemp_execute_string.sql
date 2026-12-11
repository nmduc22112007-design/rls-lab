-- MISS (red-team round 6), exploit run in PGlite: the unqualified name is only inside the EXECUTE string.
create schema if not exists private;
grant usage on schema private to authenticated;
create function private.is_member(p_team uuid) returns boolean language plpgsql stable security definer
  set search_path = public as $$
declare ok boolean;
begin
  execute 'select exists (select 1 from team_members where team_id = $1 and user_id = auth.uid())' into ok using p_team;
  return ok;
end $$;
drop policy "projects: team members read" on public.projects;
create policy "projects: team members read" on public.projects for select to authenticated
  using (private.is_member(team_id));
