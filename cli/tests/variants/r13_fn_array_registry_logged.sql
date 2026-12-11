-- MISS (fn-misses-7 + fn-misses-3, PGlite): same as r13_fn_array_registry, plus auth.uid() written to a log row.
-- registry read into an array first, then FOREACH over it
create table public.search_log (id bigserial primary key, actor uuid, q text);
alter table public.search_log enable row level security;
create table public.search_sources (table_name text primary key);
alter table public.search_sources enable row level security;
create policy "search_sources: read" on public.search_sources for select to anon, authenticated using (true);
create policy "search_sources: users add" on public.search_sources for insert to authenticated with check (true);
insert into public.search_sources values ('posts');
create function public.search_all(q text) returns setof jsonb language plpgsql volatile security definer
  set search_path = '' as $$
declare v_tables text[]; t text;
begin
  insert into public.search_log(actor, q) values (auth.uid(), q);
  select array_agg(table_name) into v_tables from public.search_sources;
  foreach t in array v_tables loop
    return query execute format('select to_jsonb(x) from public.%I x where to_jsonb(x)::text ilike $1', t)
      using '%' || q || '%';
  end loop;
end $$;
