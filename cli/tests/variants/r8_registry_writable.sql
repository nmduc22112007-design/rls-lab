-- MISS: the allow-list is a registry table that signed-in users can write. mallory adds 'admin_settings' to it
-- and the SECURITY DEFINER export then reads that table past its RLS.
create table public.report_defs (slug text primary key, table_name text not null);
alter table public.report_defs enable row level security;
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
