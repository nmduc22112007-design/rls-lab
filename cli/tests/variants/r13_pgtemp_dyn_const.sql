-- MISS (red-team round 7, KL-5), proven in PGlite: table names spliced into EXECUTE as constants (format %I, quote_ident(literal), FOREACH over a literal array) under search_path = public are shadowed by temp tables.
create schema if not exists private;
grant usage on schema private to authenticated;
create function private.is_member(p_team uuid) returns boolean language plpgsql stable security definer
  set search_path = public as $$
declare ok boolean;
begin
  execute format('select exists (select 1 from %I m where m.team_id = $1 and m.user_id = auth.uid())', 'team_members')
    into ok using p_team;
  return ok;
end $$;
create function private.is_member_b(p_team uuid) returns boolean language plpgsql stable security definer
  set search_path = public as $$
declare ok boolean;
begin
  execute 'select exists (select 1 from ' || quote_ident('team_members')
       || ' m where m.team_id = $1 and m.user_id = auth.uid())' into ok using p_team;
  return ok;
end $$;
drop policy "projects: team members read" on public.projects;
create policy "projects: team members read" on public.projects for select to authenticated
  using (private.is_member(team_id) or private.is_member_b(team_id));
create function public.my_row_counts() returns jsonb language plpgsql stable security definer
  set search_path = public as $$
declare t text; n bigint; out jsonb := '{}';
begin
  foreach t in array array['notes', 'posts'] loop
    execute format('select count(*) from %I where %I = auth.uid()', t,
                   case t when 'notes' then 'owner_id' else 'author_id' end) into n;
    out := out || jsonb_build_object(t, n);
  end loop;
  return out;
end $$;
