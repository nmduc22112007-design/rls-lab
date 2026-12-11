-- MISS (fn-misses-5, PGlite): UNION built with string_agg(format('%I')) over a registry users can insert into; mallory added notes and read every note. No injection.
-- UNION built with string_agg over a registry users can write; every name is %I-quoted
create table public.search_sources (table_name text primary key);
alter table public.search_sources enable row level security;
create policy "search_sources: read" on public.search_sources for select to anon, authenticated using (true);
create policy "search_sources: users add" on public.search_sources for insert to authenticated with check (true);
insert into public.search_sources values ('posts');
create function public.search_union(q text) returns setof jsonb language plpgsql stable security definer
  set search_path = '' as $$
declare v_sql text;
begin
  select string_agg(format('select to_jsonb(x) as j from public.%I x', table_name), ' union all ')
    into v_sql from public.search_sources;
  return query execute 'select j from (' || v_sql || ') s where j::text ilike $1' using '%' || q || '%';
end $$;
