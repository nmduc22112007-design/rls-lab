-- SAFE: the caller picks from a fixed list, picks only a column, or runs with their own rights.
create function public.public_rows(p_table text) returns bigint language plpgsql stable security definer
  set search_path = '' as $$
declare n bigint;
begin
  if p_table not in ('posts', 'teams') then
    raise exception 'unknown table %', p_table;
  end if;
  execute format('select count(*) from public.%I', p_table) into n;
  return n;
end $$;
create function public.posts_sorted(p_col text) returns setof public.posts language plpgsql stable security definer
  set search_path = '' as $$
begin
  return query execute format('select * from public.posts where author_id = auth.uid() order by %I', p_col);
end $$;
create function public.my_rows(p_table text) returns bigint language plpgsql stable security invoker
  set search_path = '' as $$
declare n bigint;
begin
  execute format('select count(*) from %s', p_table::regclass) into n;
  return n;
end $$;
