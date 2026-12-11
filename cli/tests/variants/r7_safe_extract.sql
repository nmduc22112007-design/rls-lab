-- SAFE (red-team round 5).
-- SAFE: the caller picks a timestamp COLUMN of the caller's own notes; the table is fixed.
create function public.my_notes_by_year(p_col text) returns table (y int, n bigint) language plpgsql stable
  security definer set search_path = '' as $$
begin
  if p_col not in ('created_at') then raise exception 'bad column'; end if;
  return query execute format(
    'select extract(year from %I)::int, count(*) from public.notes where owner_id = auth.uid() group by 1', p_col);
end $$;
create function public.my_notes_by_bucket(p_col text) returns table (y int, n bigint) language plpgsql stable
  security definer set search_path = '' as $$
begin
  return query execute
    'select extract(year from ' || quote_ident(p_col) || ')::int, count(*) from public.notes where owner_id = auth.uid() group by 1';
end $$;
