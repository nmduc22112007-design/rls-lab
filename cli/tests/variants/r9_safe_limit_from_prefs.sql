-- SAFE (red-team round 6): a writable table feeds a LIMIT, not a table name.
-- FALSE ALARM? per-user page size read from a table each user writes (own row only); it is an integer LIMIT,
-- not a table name. The table in the dynamic SQL is fixed (public.posts); the sort column comes from a CASE of literals.
create table public.user_prefs (
  user_id uuid primary key default auth.uid() references auth.users (id) on delete cascade,
  page_size int not null default 20 check (page_size between 1 and 100)
);
alter table public.user_prefs enable row level security;
create policy "user_prefs: own read" on public.user_prefs for select to authenticated using (user_id = auth.uid());
create policy "user_prefs: own insert" on public.user_prefs for insert to authenticated with check (user_id = auth.uid());
create policy "user_prefs: own update" on public.user_prefs for update to authenticated
  using (user_id = auth.uid()) with check (user_id = auth.uid());

create function public.feed(p_sort text) returns setof jsonb language plpgsql stable security definer
  set search_path = '' as $$
declare
  v_limit int;
  v_col text;
begin
  v_limit := (select coalesce(max(p.page_size), 20) from public.user_prefs p where p.user_id = auth.uid());
  v_col := case p_sort when 'new' then 'id' when 'title' then 'title' else 'id' end;
  return query execute format('select to_jsonb(t) from public.posts t order by %I limit %s', v_col, v_limit);
end $$;
