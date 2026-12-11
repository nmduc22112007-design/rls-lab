-- MISS control: open permissive SELECT has no TO (public), the restrictive owner policy is TO authenticated, so anon reads every note (PC-3).
drop policy "notes: owner only" on public.notes;
create policy "notes: read" on public.notes for select using (true);
create policy "notes: only own rows" on public.notes as restrictive for all to authenticated using (owner_id = (select auth.uid()));
