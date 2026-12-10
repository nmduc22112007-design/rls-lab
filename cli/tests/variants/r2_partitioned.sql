-- Partitioned audit log: RLS enabled on the partitions only, parent left without RLS.
create table public.activity (id bigint generated always as identity, owner_id uuid not null default auth.uid(),
  at timestamptz not null default now(), detail text) partition by range (at);
create table public.activity_2026 partition of public.activity for values from ('2026-01-01') to ('2027-01-01');
alter table public.activity_2026 enable row level security;
create policy "activity: owner" on public.activity_2026 for select to authenticated using (owner_id = (select auth.uid()));
