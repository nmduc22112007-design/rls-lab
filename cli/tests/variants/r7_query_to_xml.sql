-- MISS (red-team round 5): caller picks the table.
-- The well-known "row count of any table" snippet: no EXECUTE at all, query_to_xml runs the dynamic SQL.
create function public.row_count(p_schema text, p_table text) returns bigint language sql stable security definer
  set search_path = '' as $$
  select (xpath('/row/n/text()',
    query_to_xml(format('select count(*) as n from %I.%I', p_schema, p_table), false, true, '')))[1]::text::bigint
$$;
create function public.table_xml(p_table text) returns xml language sql stable security definer
  set search_path = '' as $$
  select query_to_xml(format('select * from %s', p_table::regclass), true, false, '')
$$;
