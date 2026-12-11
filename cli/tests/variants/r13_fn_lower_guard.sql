-- SAFE (FN-5, PGlite): allow-list written as lower(p_table) not in (...) then raise; only posts was readable.
-- Case-insensitive allow-list: lower(p_table) not in (...) then raise; %I quotes the original.
create function public.count_rows(p_table text) returns bigint language plpgsql stable security definer
  set search_path = '' as $$
declare n bigint;
begin
  if lower(p_table) not in ('posts', 'waitlist') then
    raise exception 'unknown table';
  end if;
  execute format('select count(*) from public.%I', p_table) into n;
  return n;
end $$;
