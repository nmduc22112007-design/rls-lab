-- MISS (red-team round 4, under-rated): definer RPC returns every auth.users row; the only "check" is that the caller is signed in.
create function public.get_all_users() returns table (id uuid, email text) language plpgsql stable security definer
  set search_path = '' as $$
begin
  if auth.uid() is null then
    raise exception 'not authenticated';
  end if;
  return query select u.id, u.email from auth.users u order by u.email;
end $$;
