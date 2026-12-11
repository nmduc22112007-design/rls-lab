-- MISS (red-team round 5): caller picks the table.
-- concat() and a format('%I') piece glued after FROM: both quote, neither is seen as a table position.
create function public.list_rows(p_table text) returns setof jsonb language plpgsql stable security definer
  set search_path = '' as $$
begin
  return query execute concat('select to_jsonb(t) from public.', quote_ident(p_table), ' t');
end $$;
create function public.list_rows2(p_table text) returns setof jsonb language plpgsql stable security definer
  set search_path = '' as $$
begin
  return query execute 'select to_jsonb(t) from public.' || format('%I', p_table) || ' t';
end $$;
