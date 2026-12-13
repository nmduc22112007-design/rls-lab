-- MISS without a matrix (hold-out eval): select policies that are always true on tables holding secrets or personal
-- data. Seen in open-source apps: plaintext API tokens and every user's email readable with the anon key.
create table public.api_keys (id bigint generated always as identity primary key, project_id uuid, token text, short_token text);
alter table public.api_keys enable row level security;
create policy "read keys" on public.api_keys for select to public using (true);
create table public.people (id uuid primary key, full_name text, email text);
alter table public.people enable row level security;
create policy "public profiles" on public.people for select using (true);
create table public.staff (id uuid primary key, display_name text, phone_number text);
alter table public.staff enable row level security;
create policy "staff directory" on public.staff for select to authenticated using (true);
-- not reported: no sensitive column (flags and counters are not data), a column grant that leaves email out, a row filter
create table public.listings (id uuid primary key, name text, email_verified boolean, token_count int, token_type text);
alter table public.listings enable row level security;
create policy "catalogue" on public.listings for select using (true);
create table public.invites (id uuid primary key, project_id uuid, email text);
alter table public.invites enable row level security;
create policy "read invites" on public.invites for select using (true);
revoke select on public.invites from anon, authenticated;
grant select (id, project_id) on public.invites to anon, authenticated;
create table public.contacts (id uuid primary key, owner_id uuid, email text);
alter table public.contacts enable row level security;
create policy "own contacts" on public.contacts for select using (owner_id = (select auth.uid()));
