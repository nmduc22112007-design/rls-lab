-- MISS (red-team round 5): caller picks the table.
-- Schema and table split: the schema is allow-listed, the table is not.
create function public.read_table(p_schema text, p_table text) returns setof jsonb language plpgsql stable
  security definer set search_path = '' as $$
begin
  if p_schema not in ('public') then
    raise exception 'schema not allowed';
  end if;
  return query execute 'select to_jsonb(t) from ' || quote_ident(p_schema) || '.' || quote_ident(p_table) || ' t';
end $$;
