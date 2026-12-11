-- SAFE (red-team round 4): Table name validated through regclass: the documented safe way to splice a table name with %s.
create function public.row_count(p_table text) returns bigint language plpgsql stable security invoker
  set search_path = '' as $$
declare n bigint;
begin
  execute format('select count(*) from %s', p_table::regclass) into n;
  return n;
end $$;
