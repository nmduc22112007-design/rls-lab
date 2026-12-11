-- SAFE: owner check through the raw request.jwt.claims setting, cast to uuid (PC-7).
drop policy "notes: owner only" on public.notes;
create policy "notes: owner only" on public.notes for all to authenticated
  using (owner_id = (current_setting('request.jwt.claims', true)::jsonb ->> 'sub')::uuid)
  with check (owner_id = (current_setting('request.jwt.claims', true)::jsonb ->> 'sub')::uuid);
