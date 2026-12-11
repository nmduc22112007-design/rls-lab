-- MISS (KL-4): no table-level INSERT on the registry, but insert (slug, table_name) is granted: mallory adds admin_settings.
create table public.report_defs (slug text primary key, table_name text not null);
alter table public.report_defs enable row level security;
revoke insert, update on public.report_defs from anon, authenticated;
grant insert (slug, table_name) on public.report_defs to authenticated;
create policy "report_defs: read" on public.report_defs for select to anon, authenticated using (true);
create policy "report_defs: suggest" on public.report_defs for insert to authenticated with check (true);
insert into public.report_defs values ('posts', 'posts');
create function public.export_report(p_table text) returns setof jsonb language plpgsql stable security definer
  set search_path = '' as $$
begin
  if p_table not in (select d.table_name from public.report_defs d) then
    raise exception 'not exportable';
  end if;
  return query execute format('select to_jsonb(t) from public.%I t', p_table);
end $$;
