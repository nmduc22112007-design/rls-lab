-- MISS: "owner or admin" where the admin helper reads raw_user_meta_data, which users set via auth.updateUser().
create function public.is_admin() returns boolean language sql stable security definer set search_path = public, auth
  as $$ select coalesce((select raw_user_meta_data ->> 'role' from auth.users where id = auth.uid()) = 'admin', false) $$;
drop policy "notes: owner only" on public.notes;
create policy "notes: owner or admin" on public.notes for all to authenticated
  using (owner_id = (select auth.uid()) or public.is_admin())
  with check (owner_id = (select auth.uid()) or public.is_admin());
