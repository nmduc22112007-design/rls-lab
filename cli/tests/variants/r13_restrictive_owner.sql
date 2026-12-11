-- SAFE: owner isolation as a RESTRICTIVE policy over an open permissive one, same roles and commands (PC-3).
drop policy "notes: owner only" on public.notes;
create policy "notes: signed-in users" on public.notes for all to authenticated using (true) with check (true);
create policy "notes: only own rows" on public.notes as restrictive for all to authenticated
  using (owner_id = (select auth.uid())) with check (owner_id = (select auth.uid()));
