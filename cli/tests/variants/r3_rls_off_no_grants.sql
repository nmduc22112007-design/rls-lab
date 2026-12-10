-- Project created with "Grant API access to new tables automatically" off (the default seen when creating a project on 2026-12-10):
-- a table without RLS that the API roles hold no grants on. Not reachable today -> LOW, not HIGH.
create table public.audit_log (id bigint generated always as identity primary key, note text);
revoke all on public.audit_log from anon, authenticated;
-- Signed-in users only: RLS off with a grant to authenticated -> HIGH, but not "anon key".
create table public.staff_notes (id bigint generated always as identity primary key, note text);
revoke all on public.staff_notes from anon, authenticated;
grant select on public.staff_notes to authenticated;
