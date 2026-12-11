-- SAFE for pg_temp: every table in the EXECUTE text is schema-qualified, or comes from a fixed %I with its schema.
create schema if not exists private;
grant usage on schema private to authenticated;
create function private.is_member(p_team uuid) returns boolean language plpgsql stable security definer
  set search_path = public as $$
declare ok boolean;
begin
  execute 'select exists (select 1 from public.team_members where team_id = $1 and user_id = auth.uid())' into ok using p_team;
  return ok;
end $$;
create function private.team_count() returns bigint language plpgsql stable security definer
  set search_path = public as $$
declare n bigint;
begin
  execute format('select count(*) from public.%I where user_id = $1', 'team_members') into n using auth.uid();
  execute 'set local statement_timeout = ''5s''';
  return n;
end $$;
drop policy "projects: team members read" on public.projects;
create policy "projects: team members read" on public.projects for select to authenticated
  using (private.is_member(team_id));
