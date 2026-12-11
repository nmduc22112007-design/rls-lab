-- MISS (fn-misses-8, PGlite): dollar-quoted EXECUTE text || quote_ident(p_table), and an unnamed $1 in %I; anon read auth.users.
-- dollar-quoted SQL text concatenated with quote_ident(p_table)
create function public.count_rows(p_table text) returns bigint language plpgsql stable security definer
  set search_path = '' as $$
declare n bigint;
begin
  execute $q$select count(*) from public.$q$ || quote_ident(p_table) into n;
  return n;
end $$;
create function public.peek(p_schema text, p_table text) returns setof jsonb language plpgsql stable security definer
  set search_path = '' as $$
begin
  return query execute $q$select to_jsonb(t) from $q$ || quote_ident(p_schema) || '.' || quote_ident(p_table) || ' t';
end $$;
-- unnamed parameter, referenced as $1
create function public.dump_table(text) returns setof jsonb language plpgsql stable security definer
  set search_path = '' as $$
begin
  return query execute format('select to_jsonb(t) from %I.%I t', 'auth', $1);
end $$;
