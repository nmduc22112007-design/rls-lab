-- SAFE: admin from a user_roles table via has_role() (Lovable style), the #>> path form, and a custom access token claim.
create type public.app_role as enum ('admin', 'user');
create table public.user_roles (id uuid primary key default gen_random_uuid(),
  user_id uuid references auth.users (id) on delete cascade not null, role public.app_role not null, unique (user_id, role));
alter table public.user_roles enable row level security;
create policy "Users can view their own roles" on public.user_roles for select to authenticated using (auth.uid() = user_id);
create function public.has_role(_user_id uuid, _role public.app_role) returns boolean language sql stable security definer
  set search_path = public as $$ select exists (select 1 from public.user_roles where user_id = _user_id and role = _role) $$;
drop policy "admin_settings: admins only" on public.admin_settings;
create policy "Admins can read settings" on public.admin_settings for select to authenticated using (public.has_role(auth.uid(), 'admin'));
create policy "Admins can write settings" on public.admin_settings for insert to authenticated
  with check ((auth.jwt() #>> '{app_metadata,role}') = 'admin');
create policy "Admins can update settings" on public.admin_settings for update to authenticated
  using ((auth.jwt() ->> 'user_role') = 'admin') with check ((auth.jwt() ->> 'user_role') = 'admin');
create policy "Admins can delete settings" on public.admin_settings for delete to authenticated
  using ((auth.jwt() ->> 'user_role') = 'admin');
