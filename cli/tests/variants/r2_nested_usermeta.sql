-- is_admin() delegates to get_my_role(), which reads raw_user_meta_data (set by the user via auth.updateUser).
create function public.get_my_role() returns text language sql stable security definer set search_path = public, auth
  as $$ select raw_user_meta_data ->> 'role' from auth.users where id = auth.uid() $$;
create function public.is_admin() returns boolean language sql stable security definer set search_path = public
  as $$ select coalesce(public.get_my_role() = 'admin', false) $$;
drop policy "admin_settings: admins only" on public.admin_settings;
create policy "admin_settings: admins only" on public.admin_settings for all to authenticated
  using (public.is_admin()) with check (public.is_admin());
