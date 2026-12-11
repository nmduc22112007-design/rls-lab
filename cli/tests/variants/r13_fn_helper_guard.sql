-- SAFE (FN-1, PGlite): definer RPCs guarded by private.is_admin() (app_metadata) or filtered by private.my_team_ids(); anon and mallory got forbidden or 0 rows.
-- Admin dashboard RPC: guarded by an app_metadata helper, then lists users. Only admins get rows.
create schema if not exists private;
grant usage on schema private to authenticated;
create function private.is_admin() returns boolean language sql stable set search_path = '' as $$
  select coalesce((select auth.jwt()) -> 'app_metadata' ->> 'role', '') = 'admin'
$$;
create function public.admin_list_users() returns table(id uuid, email text)
  language plpgsql stable security definer set search_path = '' as $$
begin
  if not private.is_admin() then
    raise exception 'forbidden' using errcode = '42501';
  end if;
  return query select u.id, u.email::text from auth.users u order by u.email;
end $$;
create function public.admin_all_notes() returns setof public.notes
  language plpgsql stable security definer set search_path = '' as $$
begin
  if not private.is_admin() then
    raise exception 'forbidden';
  end if;
  return query select * from public.notes;
end $$;
-- Definer RPC filtered through the recommended private.my_team_ids() helper (which reads auth.uid()).
create schema if not exists private;
grant usage on schema private to authenticated;
create function private.my_team_ids() returns setof uuid language sql stable security definer set search_path = '' as $$
  select team_id from public.team_members where user_id = (select auth.uid())
$$;
create function public.my_team_projects() returns setof public.projects language sql stable security definer
  set search_path = '' as $$
  select p.* from public.projects p where p.team_id in (select private.my_team_ids())
$$;
