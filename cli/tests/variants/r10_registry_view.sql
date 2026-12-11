-- MISS (red-team round 6), exploit run in PGlite.
-- MISS?: the allow-list is read through a view (only enabled rows); the table behind it is writable by users.
create table public.report_defs (slug text primary key, table_name text not null, enabled boolean default true);
alter table public.report_defs enable row level security;
create policy "report_defs: read" on public.report_defs for select to anon, authenticated using (true);
create policy "report_defs: users add" on public.report_defs for insert to authenticated with check (true);
insert into public.report_defs (slug, table_name) values ('posts', 'posts');
create view public.exportable_tables with (security_invoker = true) as
  select table_name from public.report_defs where enabled;
create function public.export_report(p_table text) returns setof jsonb language plpgsql stable security definer
  set search_path = '' as $$
begin
  if p_table not in (select e.table_name from public.exportable_tables e) then
    raise exception 'not exportable';
  end if;
  return query execute format('select to_jsonb(t) from public.%I t', p_table);
end $$;
