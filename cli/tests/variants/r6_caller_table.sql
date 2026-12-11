-- MISS: SECURITY DEFINER RPCs that let the caller name the table. The name is quoted (%I, quote_ident, ::regclass),
-- so there is no injection, but the query runs with the owner's rights: anon passes 'auth.users' and reads it.
create function public.table_rows(p_table text) returns bigint language plpgsql stable security definer
  set search_path = '' as $$
declare n bigint;
begin
  execute format('select count(*) from %s', p_table::regclass) into n;
  return n;
end $$;
create function public.export_table(p_schema text, p_table text) returns setof jsonb language plpgsql stable
  security definer set search_path = '' as $$
begin
  return query execute format('select to_jsonb(t) from %I.%I t', p_schema, p_table);
end $$;
-- search_path = public: an unqualified name resolves in public, so any table there is readable past its RLS
create function public.first_row(p_table text) returns jsonb language plpgsql stable security definer
  set search_path = public as $$
declare r jsonb;
begin
  execute 'select to_jsonb(t) from ' || quote_ident(p_table) || ' t limit 1' into r;
  return r;
end $$;
