-- MISS (red-team round 6), exploit run in PGlite.
-- MISS?: no caller-chosen name at all: the RPC searches every table listed in a registry that users can write.
create table public.search_sources (table_name text primary key, label text);
alter table public.search_sources enable row level security;
create policy "search_sources: read" on public.search_sources for select to anon, authenticated using (true);
create policy "search_sources: users add" on public.search_sources for insert to authenticated with check (true);
insert into public.search_sources values ('posts', 'Posts');
create function public.search_everything(q text) returns setof jsonb language plpgsql stable security definer
  set search_path = '' as $$
declare r record;
begin
  for r in select s.table_name from public.search_sources s loop
    return query execute format('select to_jsonb(t) from public.%I t where to_jsonb(t)::text ilike $1', r.table_name)
      using '%' || q || '%';
  end loop;
end $$;
