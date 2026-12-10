-- "public notes" written as CASE instead of OR, inside the FOR ALL policy.
alter table public.notes add column is_public boolean not null default false;
drop policy "notes: owner only" on public.notes;
create policy "notes: owner or public" on public.notes for all to authenticated
  using (case when is_public then true else owner_id = (select auth.uid()) end)
  with check (owner_id = (select auth.uid()));
