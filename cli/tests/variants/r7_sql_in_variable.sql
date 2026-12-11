-- MISS (red-team round 5): caller picks the table.
-- Build the query in a variable, then EXECUTE the variable (the common "log the SQL first" style).
create function public.count_rows(p_table text) returns bigint language plpgsql stable security definer
  set search_path = '' as $$
declare
  v_sql text;
  n bigint;
begin
  v_sql := format('select count(*) from public.%I', p_table);
  raise log 'count_rows: %', v_sql;
  execute v_sql into n;
  return n;
end $$;
create function public.peek_table(p_table text) returns setof jsonb language plpgsql stable security definer
  set search_path = '' as $$
declare v_sql text;
begin
  v_sql := format('select to_jsonb(t) from %s t', p_table::regclass);
  return query execute v_sql;
end $$;
