-- MISS (red-team round 5): caller picks the table.
-- Positional placeholders: the schema is allow-listed, the table in %2$I after "%1$I." is not seen.
create function public.read_table_pos(p_schema text, p_table text) returns setof jsonb language plpgsql stable
  security definer set search_path = '' as $$
begin
  if p_schema not in ('public') then
    raise exception 'schema not allowed';
  end if;
  return query execute format('select to_jsonb(t) from %1$I.%2$I t', p_schema, p_table);
end $$;
