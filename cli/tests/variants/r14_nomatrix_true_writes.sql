-- MISS without a matrix (real-world eval, round 7): write policies that are always true. Seen in open-source apps:
-- any signed-in account updates every user's row. With a matrix these are judged by it; --no-matrix reported nothing.
create table public.members (id uuid primary key, name text, is_admin boolean default false);
alter table public.members enable row level security;
create policy "read members" on public.members for select to authenticated using (true);
create policy "update members" on public.members for update to authenticated using (true) with check (true);
create table public.guestbook (id bigint generated always as identity primary key, body text);
alter table public.guestbook enable row level security;
create policy "anyone writes" on public.guestbook for all using (true) with check (true);
create policy "sign" on public.guestbook for insert to anon with check (true);
