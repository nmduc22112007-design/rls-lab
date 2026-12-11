-- MISS (red-team round 5): caller picks the table.
-- A deny-list, not an allow-list: the one sensitive table the developer thought of is blocked, everything else is open.
create function public.table_dump(p_table text) returns setof jsonb language plpgsql stable security definer
  set search_path = '' as $$
begin
  if p_table in ('admin_settings', 'public.admin_settings') then
    raise exception 'forbidden table %', p_table;
  end if;
  return query execute format('select to_jsonb(t) from %s t', p_table::regclass);
end $$;
