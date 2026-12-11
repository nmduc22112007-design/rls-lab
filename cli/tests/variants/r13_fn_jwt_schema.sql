-- MISS (fn-misses-6, PGlite): the schema name comes from user_metadata or a request header, quoted with %I; the caller picked auth and read auth.users.
-- schema-per-tenant: the schema name comes from the JWT (user_metadata), quoted with %I
create schema tenant_a;
create table tenant_a.invoices (id int, amount int);
insert into tenant_a.invoices values (1, 100);
create function public.tenant_rows(p_table text) returns setof jsonb language plpgsql stable security definer
  set search_path = '' as $$
begin
  if p_table not in ('invoices', 'users') then raise exception 'bad table'; end if;
  return query execute format('select to_jsonb(t) from %I.%I t',
    auth.jwt() -> 'user_metadata' ->> 'tenant', p_table);
end $$;
-- same, header-driven
create function public.tenant_rows_hdr() returns setof jsonb language plpgsql stable security definer
  set search_path = '' as $$
begin
  return query execute format('select to_jsonb(t) from %I.users t',
    current_setting('request.headers', true)::json ->> 'x-tenant');
end $$;
