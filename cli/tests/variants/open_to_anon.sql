-- MISS: policies without a TO clause apply to PUBLIC, so the anon key passes them too.
create table public.profiles (id uuid primary key references auth.users (id) on delete cascade, display_name text, phone text);
alter table public.profiles enable row level security;
create policy "Profiles are viewable by authenticated users" on public.profiles for select using (true);
create policy "Users can update own profile" on public.profiles for update to authenticated
  using (id = (select auth.uid())) with check (id = (select auth.uid()));
create policy "Enable read access for all users" on public.notes for select using (true);
