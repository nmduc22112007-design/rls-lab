-- MISS (FN-5 control): length(p_table) not in (...) limits the length, not the name; any five-letter table passes.
create function public.count_rows(p_table text) returns bigint language plpgsql stable security definer
  set search_path = '' as $$
declare n bigint;
begin
  if length(p_table) not in (5) then
    raise exception 'unknown table';
  end if;
  execute format('select count(*) from public.%I', p_table) into n;
  return n;
end $$;
