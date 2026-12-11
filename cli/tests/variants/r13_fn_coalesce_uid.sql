-- MISS (fn-misses-3, PGlite): auth.uid() only as a coalesce default or in an audit-log insert; mallory read every note.
-- "defaults to me": the parameter overrides auth.uid()
create function public.get_notes(p_user uuid default null) returns setof public.notes language sql stable
  security definer set search_path = '' as $$
  select * from public.notes where owner_id = coalesce(p_user, auth.uid()) $$;
-- audit log mentions auth.uid(), the read does not filter by it
create table public.rpc_log (id bigserial primary key, actor uuid, at timestamptz default now());
alter table public.rpc_log enable row level security;
create function public.export_notes() returns setof public.notes language plpgsql security definer
  set search_path = '' as $$
begin
  insert into public.rpc_log(actor) values (auth.uid());
  return query select * from public.notes;
end $$;
