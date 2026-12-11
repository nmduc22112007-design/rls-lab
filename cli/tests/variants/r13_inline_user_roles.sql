-- SAFE: admin decided inline from a user_roles table users can only read (PC-1; same check as has_role(), no helper).
create table public.user_roles (user_id uuid not null references auth.users (id) on delete cascade, role text not null,
  primary key (user_id, role));
alter table public.user_roles enable row level security;
create policy "Users read own roles" on public.user_roles for select to authenticated using (user_id = (select auth.uid()));
drop policy "admin_settings: admins only" on public.admin_settings;
create policy "Admins manage settings" on public.admin_settings for all to authenticated
  using (exists (select 1 from public.user_roles r where r.user_id = (select auth.uid()) and r.role = 'admin'))
  with check (exists (select 1 from public.user_roles r where r.user_id = (select auth.uid()) and r.role = 'admin'));
