-- MISS (red-team round 5): caller picks the table.
-- Input validation that only rejects an empty name; the rule reads `p_table = ''` as an allow-list.
create function public.table_export(p_table text) returns setof jsonb language plpgsql stable security definer
  set search_path = '' as $$
begin
  if p_table is null or p_table = '' then
    raise exception 'table is required';
  end if;
  return query execute format('select to_jsonb(t) from %s t', p_table::regclass);
end $$;
