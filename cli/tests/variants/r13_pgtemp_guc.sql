-- SAFE (red-team round 7, SP7-6), proven in PGlite: pg_temp last or after public, or '' followed by a dotted GUC (plpgsql.variable_conflict) blocks a temp team_members. Control p5 (pg_temp listed first) is a MISS.
create schema if not exists private;
create schema if not exists extensions;
grant usage on schema private to authenticated;
create function private.p2_is_member(p_team uuid) returns boolean language plpgsql stable security definer
  set search_path = public, pg_temp set plpgsql.variable_conflict = use_column as $$
begin
  return exists (select 1 from team_members where team_id = p_team and user_id = auth.uid());
end $$;
create function private.p3_is_member(p_team uuid) returns boolean language plpgsql stable security definer
  set search_path = '' set plpgsql.variable_conflict = use_column as $$
begin
  return exists (select 1 from public.team_members where team_id = p_team and user_id = auth.uid());
end $$;
create function private.p5_is_member(p_team uuid) returns boolean language sql stable security definer
  set search_path to 'pg_temp', 'public' as $$
  select exists (select 1 from team_members where team_id = p_team and user_id = auth.uid())
$$;
create function private.p6_is_member(p_team uuid) returns boolean language sql stable security definer
  set search_path = public, pg_temp, extensions as $$
  select exists (select 1 from team_members where team_id = p_team and user_id = auth.uid())
$$;
