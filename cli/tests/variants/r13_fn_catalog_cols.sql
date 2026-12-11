-- SAFE (FN-4, PGlite): column list from information_schema built with string_agg(quote_ident()); every piece is quoted.
-- Column list built from the catalog with quote_ident, then spliced: every piece is quoted.
create function public.my_notes_export() returns setof jsonb language plpgsql stable security definer
  set search_path = '' as $$
declare v_cols text;
begin
  select string_agg(quote_ident(column_name), ', ' order by ordinal_position) into v_cols
    from information_schema.columns where table_schema = 'public' and table_name = 'notes';
  return query execute 'select to_jsonb(x) from (select ' || v_cols || ' from public.notes where owner_id = auth.uid()) x';
end $$;
