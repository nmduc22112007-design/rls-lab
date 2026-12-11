-- MISS (FN-1 control): the helper's only check is a forgeable user_metadata role, or that the caller is signed in; any signed-in user passes.
create schema if not exists private;
grant usage on schema private to authenticated;
create function private.is_admin_meta() returns boolean language sql stable set search_path = '' as $$
  select coalesce((select auth.jwt()) -> 'user_metadata' ->> 'role', '') = 'admin'
$$;
create function private.signed_in() returns boolean language sql stable set search_path = '' as $$
  select auth.uid() is not null
$$;
create function public.meta_admin_notes() returns setof public.notes
  language plpgsql stable security definer set search_path = '' as $$
begin
  if not private.is_admin_meta() then
    raise exception 'forbidden';
  end if;
  return query select * from public.notes;
end $$;
create function public.signed_in_notes() returns setof public.notes
  language plpgsql stable security definer set search_path = '' as $$
begin
  if not private.signed_in() then
    raise exception 'forbidden';
  end if;
  return query select * from public.notes;
end $$;
