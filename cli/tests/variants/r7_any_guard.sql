-- MISS (red-team round 5): caller picks the table.
-- Allow-list built from the catalog: "any table in public". RLS-protected public tables pass.
create function public.public_table_rows(p_table text) returns setof jsonb language plpgsql stable security definer
  set search_path = '' as $$
begin
  if not p_table = any(array(select tablename::text from pg_catalog.pg_tables where schemaname = 'public')) then
    raise exception 'unknown table';
  end if;
  return query execute format('select to_jsonb(t) from public.%I t', p_table);
end $$;
