-- MISS (KL-4, authority): no table-level INSERT on user_roles, but insert (user_id, role) is granted: a user adds their own admin row.
create table public.user_roles (user_id uuid not null references auth.users (id) on delete cascade, role text not null,
  primary key (user_id, role));
alter table public.user_roles enable row level security;
create policy "Users read own roles" on public.user_roles for select to authenticated using (user_id = (select auth.uid()));
drop policy "admin_settings: admins only" on public.admin_settings;
create policy "Admins manage settings" on public.admin_settings for all to authenticated
  using (exists (select 1 from public.user_roles r where r.user_id = (select auth.uid()) and r.role = 'admin'))
  with check (exists (select 1 from public.user_roles r where r.user_id = (select auth.uid()) and r.role = 'admin'));
create policy "Users add own roles" on public.user_roles for insert to authenticated with check (user_id = (select auth.uid()));
revoke insert, update on public.user_roles from anon, authenticated;
grant insert (user_id, role) on public.user_roles to authenticated;
