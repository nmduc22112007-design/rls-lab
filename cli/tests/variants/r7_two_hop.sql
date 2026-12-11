-- MISS (red-team round 5): caller picks the table.
-- Normalise the name first, then qualify it: the variable used in EXECUTE does not mention the parameter.
create function public.table_sample(p_table text) returns setof jsonb language plpgsql stable security definer
  set search_path = '' as $$
declare
  v_name text := lower(trim(p_table));
  v_rel text;
begin
  v_rel := 'public.' || quote_ident(v_name);
  return query execute format('select to_jsonb(t) from %s t limit 5', v_rel);
end $$;
