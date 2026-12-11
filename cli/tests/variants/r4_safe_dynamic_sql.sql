-- SAFE: dynamic SQL with identifiers and values quoted (%I, %L, quote_ident, quote_literal) or passed with USING.
create function public.count_rows_safe(p_table text) returns bigint language plpgsql stable security invoker
  set search_path = '' as $$
declare n bigint;
begin
  execute format('select count(*) from public.%I', p_table) into n;
  return n;
end $$;
create function public.search_notes_safe(p_term text) returns setof public.notes language plpgsql stable
  security invoker set search_path = '' as $$
begin
  return query execute 'select * from public.notes where body ilike $1' using '%' || p_term || '%';
end $$;
create function public.notes_by(p_col text, p_val text) returns setof public.notes language plpgsql stable
  security invoker set search_path = '' as $$
begin
  return query execute 'select * from public.notes where ' || quote_ident(p_col) || ' = ' || quote_literal(p_val);
end $$;
