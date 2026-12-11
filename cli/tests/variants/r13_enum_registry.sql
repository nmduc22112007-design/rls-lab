-- SAFE (KL-3): the registry column is an enum of public tables, so a user-added row can only name posts or tags.
create table public.tags (id bigint generated always as identity primary key, name text not null);
alter table public.tags enable row level security;
create policy "tags: public read" on public.tags for select to anon, authenticated using (true);
insert into public.tags (name) values ('sql');
create type public.exportable as enum ('posts', 'tags');
create table public.report_defs (slug text primary key, table_name public.exportable not null);
alter table public.report_defs enable row level security;
create policy "report_defs: read" on public.report_defs for select to anon, authenticated using (true);
create policy "report_defs: suggest" on public.report_defs for insert to authenticated with check (true);
insert into public.report_defs values ('posts', 'posts');
create function public.export_report(p_table text) returns setof jsonb language plpgsql stable security definer
  set search_path = '' as $$
begin
  if p_table not in (select d.table_name::text from public.report_defs d) then
    raise exception 'not exportable';
  end if;
  return query execute format('select to_jsonb(t) from public.%I t', p_table);
end $$;
