-- Lovable-style admin: role column on profiles + SECURITY DEFINER getter; users may edit their own profile.
create table public.profiles (id uuid primary key references auth.users (id) on delete cascade,
  full_name text, role text not null default 'user');
alter table public.profiles enable row level security;
create policy "Users can view own profile" on public.profiles for select to authenticated using (auth.uid() = id);
create policy "Users can insert own profile" on public.profiles for insert to authenticated with check (auth.uid() = id);
create policy "Users can update own profile" on public.profiles for update to authenticated using (auth.uid() = id);
create function public.get_current_user_role() returns text language sql stable security definer set search_path = public
  as $$ select role from public.profiles where id = auth.uid() $$;
drop policy "admin_settings: admins only" on public.admin_settings;
create policy "Admins can manage settings" on public.admin_settings for all to authenticated
  using (public.get_current_user_role() = 'admin') with check (public.get_current_user_role() = 'admin');
