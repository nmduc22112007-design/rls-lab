-- MISS (red-team round 6), exploit run in PGlite.
-- MISS?: report_defs is locked down (RLS on, read-only policy) but a SECURITY DEFINER "suggest" RPC inserts into it
-- for any signed-in user. The export RPC trusts the registry.
create table public.report_defs (slug text primary key, table_name text not null, created_by uuid);
alter table public.report_defs enable row level security;
create policy "report_defs: read" on public.report_defs for select to anon, authenticated using (true);
insert into public.report_defs (slug, table_name) values ('posts', 'posts');
create function public.suggest_report(p_slug text, p_table text) returns void language plpgsql security definer
  set search_path = '' as $$
begin
  if auth.uid() is null then raise exception 'sign in'; end if;
  insert into public.report_defs (slug, table_name, created_by) values (p_slug, p_table, auth.uid());
end $$;
create function public.export_report(p_table text) returns setof jsonb language plpgsql stable security definer
  set search_path = '' as $$
begin
  if p_table not in (select d.table_name from public.report_defs d) then
    raise exception 'not exportable';
  end if;
  return query execute format('select to_jsonb(t) from public.%I t', p_table);
end $$;
