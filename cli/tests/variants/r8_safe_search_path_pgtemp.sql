-- SAFE: pg_temp listed last, an empty search_path with qualified names, or no table names at all.
create schema if not exists private;
create function private.is_member_a(p_team uuid) returns boolean language sql stable security definer
  set search_path = public, pg_temp as $$
  select exists (select 1 from team_members where team_id = p_team and user_id = auth.uid())
$$;
create function private.is_member_b(p_team uuid) returns boolean language sql stable security definer
  set search_path = '' as $$
  select exists (select 1 from public.team_members where team_id = p_team and user_id = auth.uid())
$$;
create function private.is_member_c(p_team uuid) returns boolean language plpgsql stable security definer
  set search_path = public as $$
declare v_ok boolean;
begin
  select exists (select 1 from public.team_members m where m.team_id = p_team and m.user_id = auth.uid()) into v_ok;
  return coalesce(v_ok, false);
end $$;
create function private.now_utc() returns timestamptz language sql stable security definer
  set search_path = public as $$ select now() at time zone 'utc' $$;
