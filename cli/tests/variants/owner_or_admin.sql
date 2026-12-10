-- SAFE: "own rows or admin", written as a separate admin policy and as one OR policy.
create policy "Admins can view all notes" on public.notes for select to authenticated
  using (((select auth.jwt()) -> 'app_metadata' ->> 'role') = 'admin');
create policy "notes: owner or admin read" on public.notes for select to authenticated
  using (owner_id = (select auth.uid()) or ((select auth.jwt()) -> 'app_metadata' ->> 'role') = 'admin');
