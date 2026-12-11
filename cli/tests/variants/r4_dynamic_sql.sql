-- MISS: dynamic SQL built from caller input, callable as /rest/v1/rpc/<name>: SQL injection.
-- search_notes filters by auth.uid(), so the old rules called it LOW; p_term = $x$%' or true or body like '$x$ escapes the filter.
create function public.search_notes(p_term text) returns setof public.notes language plpgsql stable security definer
  set search_path = '' as $$
begin
  return query execute 'select * from public.notes where owner_id = auth.uid() and body ilike ''%' || p_term || '%''';
end $$;
-- invoker: the injection runs with the caller's rights (RLS still applies), but any table it can read is open
create function public.count_rows(p_table text) returns bigint language plpgsql stable security invoker
  set search_path = '' as $$
declare n bigint;
begin
  execute format('select count(*) from public.%s', p_table) into n;
  return n;
end $$;
