-- MISS (fn-misses-1, PGlite): a public definer wrapper calls a same-name helper (private.row_count, or a revoked overload) that EXECUTEs caller text; anon read auth.users.
-- public wrapper with the same name as the private implementation (common "move it to private" refactor)
create schema if not exists private;
create function private.row_count(p_table text) returns bigint language plpgsql stable security definer
  set search_path = '' as $$
declare n bigint;
begin
  execute 'select count(*) from ' || p_table into n;
  return n;
end $$;
revoke execute on function private.row_count(text) from public, anon, authenticated;
create function public.row_count(p_table text) returns bigint language sql stable security definer
  set search_path = '' as $$ select private.row_count(p_table) $$;
-- overload with a default-limit wrapper; the 2-arg overload holds the EXECUTE and is revoked from the API
create function public.table_rows(p_table text, p_limit int) returns setof jsonb language plpgsql stable security definer
  set search_path = '' as $$
begin
  return query execute format('select to_jsonb(t) from %s t limit %s', p_table, p_limit);
end $$;
revoke execute on function public.table_rows(text, int) from public, anon, authenticated;
create function public.table_rows(p_table text) returns setof jsonb language sql stable security definer
  set search_path = '' as $$ select public.table_rows(p_table, 50) $$;
