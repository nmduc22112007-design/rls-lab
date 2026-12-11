-- HIGH (red-team round 6): users write their own registry rows (the export cannot see an enum or CHECK).
-- control: registry rows are per-owner and the lookup filters by owner. Still exploitable (mallory adds her own row).
create table public.my_reports (owner_id uuid not null default auth.uid(), table_name text not null);
alter table public.my_reports enable row level security;
create policy "my_reports: own" on public.my_reports for all to authenticated
  using (owner_id = auth.uid()) with check (owner_id = auth.uid());
create function public.export_mine(p_table text) returns setof jsonb language plpgsql stable security definer
  set search_path = '' as $$
begin
  if p_table not in (select r.table_name from public.my_reports r where r.owner_id = auth.uid()) then
    raise exception 'not yours';
  end if;
  return query execute format('select to_jsonb(t) from public.%I t', p_table);
end $$;
