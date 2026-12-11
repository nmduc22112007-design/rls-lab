-- MISS (fn-misses-5 control): a stored filter expression read with SELECT INTO and spliced with %s; the owner writes it, so it stays SQL injection.
create table public.saved_filters (id int primary key, owner_id uuid, expr text);
alter table public.saved_filters enable row level security;
create policy "sf: own" on public.saved_filters for all to authenticated using (owner_id = auth.uid()) with check (owner_id = auth.uid());
create function public.k_filter(p_id int) returns setof public.posts language plpgsql stable security definer set search_path = '' as $$
declare v text; begin
  select expr into v from public.saved_filters where id = p_id and owner_id = auth.uid();
  return query execute format('select * from public.posts where %s', v); end $$;
