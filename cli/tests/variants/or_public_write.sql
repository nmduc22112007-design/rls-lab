-- MISS: "publish a note" added with OR inside a FOR ALL policy: any user reads, edits and deletes public notes.
alter table public.notes add column is_public boolean not null default false;
drop policy "notes: owner only" on public.notes;
create policy "notes: owner or public" on public.notes for all to authenticated
  using (owner_id = (select auth.uid()) or is_public)
  with check (owner_id = (select auth.uid()));
