-- SAFE (red-team round 4): quote_literal wrapped in coalesce: the classic NULL-safe idiom (same as quote_nullable).
create function public.notes_where(p_col text, p_val text) returns setof public.notes language plpgsql stable
  security invoker set search_path = '' as $$
begin
  return query execute 'select * from public.notes where ' || quote_ident(p_col)
                       || ' is not distinct from ' || coalesce(quote_literal(p_val), 'NULL');
end $$;
