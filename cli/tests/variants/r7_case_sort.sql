-- MISS (red-team round 5): caller picks the table.
-- case p_table when ... picks a page size, not a guard; the table itself is unrestricted.
create function public.latest_rows(p_table text) returns setof jsonb language plpgsql stable security definer
  set search_path = '' as $$
declare v_limit int;
begin
  v_limit := case p_table when 'posts' then 50 when 'notes' then 20 else 10 end;
  return query execute format('select to_jsonb(t) from public.%I t limit $1', p_table) using v_limit;
end $$;
