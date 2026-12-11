-- MISS: 'signed in' as auth.jwt() is not null / auth.role() is not null with no TO: the anon key's JWT passes both (PC-8).
create table public.feedback (id bigint generated always as identity primary key, body text not null);
alter table public.feedback enable row level security;
create policy "Signed-in users read feedback" on public.feedback for select using (auth.jwt() is not null);
create policy "Signed-in users read feedback 2" on public.feedback for select using ((select auth.role()) is not null);
