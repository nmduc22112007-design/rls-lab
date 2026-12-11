-- MISS (red-team round 5): caller picks the table.
-- Schema-per-tenant: the caller's tenant schema goes into search_path, the query itself is static.
create function public.tenant_users(p_tenant text) returns table (id uuid, email text) language plpgsql stable
  security definer set search_path = '' as $$
begin
  perform set_config('search_path', p_tenant, true);
  return query select u.id, u.email::text from users u;
end $$;
create function public.tenant_users2(p_tenant text) returns table (id uuid, email text) language plpgsql
  security definer set search_path = '' as $$
begin
  execute 'set local search_path to ' || quote_ident(p_tenant);
  return query execute 'select u.id, u.email::text from users u';
end $$;
