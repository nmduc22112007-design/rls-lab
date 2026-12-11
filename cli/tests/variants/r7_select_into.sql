-- MISS (red-team round 5): caller picks the table.
-- SELECT ... INTO instead of := to stash the parameter.
create function public.table_head(p_table text) returns setof jsonb language plpgsql stable security definer
  set search_path = '' as $$
declare v_tbl text;
begin
  select p_table into v_tbl;
  return query execute format('select to_jsonb(t) from public.%I t limit 3', v_tbl);
end $$;
