-- MISS (red-team round 6), exploit run in PGlite.
-- MISS?: registry lookup with plpgsql SELECT ... INTO (instead of v := (select ...)). report_defs is writable by
-- signed-in users through an insert policy, so mallory registers admin_settings and runs it.
create table public.report_defs (slug text primary key, table_name text not null,
  created_by uuid default auth.uid());
alter table public.report_defs enable row level security;
create policy "report_defs: read" on public.report_defs for select to anon, authenticated using (true);
create policy "report_defs: users add their own" on public.report_defs for insert to authenticated
  with check (created_by = (select auth.uid()));
insert into public.report_defs (slug, table_name) values ('posts', 'posts');
create table public.report_runs (user_id uuid, slug text, at timestamptz default now());
alter table public.report_runs enable row level security;
create function public.run_report(p_report text) returns setof jsonb language plpgsql volatile security definer
  set search_path = '' as $$
declare v_table text;
begin
  insert into public.report_runs (user_id, slug) values (auth.uid(), p_report);
  select d.table_name into v_table from public.report_defs d where d.slug = p_report;
  if v_table is null then raise exception 'unknown report'; end if;
  return query execute format('select to_jsonb(t) from public.%I t', v_table);
end $$;
