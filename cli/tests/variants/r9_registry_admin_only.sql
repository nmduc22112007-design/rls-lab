-- LOW (red-team round 6): the registry is writable only by app admins (app_metadata).
-- FALSE ALARM? the registry is writable only by admins (app_metadata, which users cannot set).
create table public.report_defs (slug text primary key, table_name text not null);
alter table public.report_defs enable row level security;
create policy "report_defs: read" on public.report_defs for select to anon, authenticated using (true);
create policy "report_defs: admins manage" on public.report_defs for all to authenticated
  using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin')
  with check ((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');
insert into public.report_defs values ('posts', 'posts');
create function public.export_report(p_table text) returns setof jsonb language plpgsql stable security definer
  set search_path = '' as $$
begin
  if p_table not in (select d.table_name from public.report_defs d) then
    raise exception 'not exportable';
  end if;
  return query execute format('select to_jsonb(t) from public.%I t', p_table);
end $$;
