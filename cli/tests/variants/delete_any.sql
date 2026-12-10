-- MISS (was only MEDIUM): any signed-in user deletes everyone's rows.
drop policy "posts: author delete" on public.posts;
create policy "Authenticated users can delete posts" on public.posts for delete to authenticated using (auth.uid() is not null);
drop policy "notes: owner only" on public.notes;
create policy "notes: owner read" on public.notes for select to authenticated using (owner_id = (select auth.uid()));
create policy "notes: owner insert" on public.notes for insert to authenticated with check (owner_id = (select auth.uid()));
create policy "notes: owner update" on public.notes for update to authenticated using (owner_id = (select auth.uid()));
create policy "notes: any signed-in user deletes" on public.notes for delete to authenticated using (true);
