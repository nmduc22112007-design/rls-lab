-- FALSE ALARM without a matrix (third sample): an UPDATE or DELETE with a WHERE clause also has to pass the select
-- policies, and Supabase rejects one without a WHERE. So an always-true update/delete only reaches rows the caller
-- can already read. Here select is owner-only, so a stranger reaches nothing: report low, not high.
create table public.sessions (id uuid primary key, owner_id uuid, status text);
alter table public.sessions enable row level security;
create policy "owner reads" on public.sessions for select using (owner_id = (select auth.uid()));
create policy "anyone updates" on public.sessions for update using (true) with check (true);
create policy "anyone deletes" on public.sessions for delete to authenticated using (true);
-- no select policy at all: nothing is reachable
create table public.jobs (id bigint generated always as identity primary key, state text);
alter table public.jobs enable row level security;
create policy "workers update" on public.jobs for update to authenticated using (true);
-- select open only to authenticated: anon reaches nothing, a signed-in stranger reaches every row
create table public.board (id uuid primary key, body text);
alter table public.board enable row level security;
create policy "members read" on public.board for select to authenticated using (true);
create policy "anyone edits" on public.board for update using (true) with check (true);
