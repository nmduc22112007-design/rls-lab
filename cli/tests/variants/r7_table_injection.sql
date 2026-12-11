-- MISS (red-team round 5): plain %s table name in a definer RPC; the hint must ask for an allow-list, not ::regclass.
-- Original: plain %s table name.
create function public.row_count(p_table text) returns bigint language plpgsql stable security definer
  set search_path = '' as $$
declare n bigint;
begin
  execute format('select count(*) from %s', p_table) into n;
  return n;
end $$;
