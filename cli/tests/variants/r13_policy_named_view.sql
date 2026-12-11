-- MISS (R7-ROB-5): a policy named "(view)" opens notes to anon; it must not be read as a definer view.
create policy "(view)" on public.notes for select to anon, authenticated using (true);
