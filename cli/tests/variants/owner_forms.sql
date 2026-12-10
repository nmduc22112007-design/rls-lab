-- SAFE: owner checks spelled through text casts, the JWT sub claim (third-party auth) and IN.
drop policy "notes: owner only" on public.notes;
create policy "notes: owner only" on public.notes for all to authenticated
  using ((select auth.jwt()->>'sub') = owner_id::text) with check ((select auth.jwt()->>'sub') = owner_id::text);
drop policy "posts: author update" on public.posts;
create policy "posts: author update" on public.posts for update to authenticated
  using (auth.uid()::text = author_id::text) with check (auth.uid()::text = author_id::text);
drop policy "posts: author delete" on public.posts;
create policy "posts: author delete" on public.posts for delete using (author_id in (select auth.uid()));
