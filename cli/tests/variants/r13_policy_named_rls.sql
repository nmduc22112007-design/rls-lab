-- MISS (R7-ROB-5): a policy named "(rls)" opens notes to anon; it must not be read as the RLS marker row.
create policy "(rls)" on public.notes for select to anon, authenticated using (true);
