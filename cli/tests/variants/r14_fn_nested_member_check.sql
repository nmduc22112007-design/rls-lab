-- SAFE (real-world eval, round 7): a signed-in guard followed by a membership helper, and a definer RPC whose only
-- check is the definer RPC it calls first (it raises before the update runs). Shapes seen in open-source CRMs.
create schema if not exists private;
grant usage on schema private to authenticated;
create function private.is_member(p_team uuid) returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.team_members m where m.team_id = p_team and m.user_id = auth.uid())
$$;
create function public.rename_project(p_id uuid, p_name text) returns void language plpgsql security definer
  set search_path = '' as $$
declare v_team uuid;
begin
  if auth.uid() is null then raise exception 'unauthorized'; end if;
  select team_id into v_team from public.projects where id = p_id;
  if v_team is null or not private.is_member(v_team) then raise exception 'not found'; end if;
  update public.projects set name = p_name where id = p_id;
end $$;
create function public.rename_project_and_touch(p_id uuid, p_name text) returns void language plpgsql security definer
  set search_path = '' as $$
begin
  perform public.rename_project(p_id, p_name);
  update public.projects set name = trim(name) where id = p_id;
end $$;
