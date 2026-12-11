-- SAFE (red-team round 5).
-- SAFE: the table name comes from an admin-maintained registry (RLS on, read-only for API roles).
create table public.tags (id bigint generated always as identity primary key, name text not null);
alter table public.tags enable row level security;
create policy "tags: public read" on public.tags for select to anon, authenticated using (true);
insert into public.tags (name) values ('sql'), ('rls');
create table public.report_defs (slug text primary key, table_name text not null);
alter table public.report_defs enable row level security;
create policy "report_defs: read" on public.report_defs for select to anon, authenticated using (true);
insert into public.report_defs values ('post-count', 'posts'), ('tag-count', 'tags');
create function public.run_report(p_report text) returns bigint language plpgsql stable security definer
  set search_path = '' as $$
declare v_table text; n bigint;
begin
  v_table := (select d.table_name from public.report_defs d where d.slug = p_report);
  if v_table is null then raise exception 'unknown report'; end if;
  execute format('select count(*) from public.%I', v_table) into n;
  return n;
end $$;
create function public.export_public(p_table text) returns setof jsonb language plpgsql stable security definer
  set search_path = '' as $$
begin
  if p_table not in (select d.table_name from public.report_defs d) then
    raise exception 'not exportable';
  end if;
  return query execute format('select to_jsonb(t) from public.%I t', p_table);
end $$;
