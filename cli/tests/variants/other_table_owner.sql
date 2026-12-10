-- MISS: the owner check is on another table (nb.owner_id): anyone who owns one notebook reads every note.
create table public.notebooks (id uuid primary key default gen_random_uuid(),
  owner_id uuid not null default auth.uid() references auth.users (id) on delete cascade, title text not null);
alter table public.notebooks enable row level security;
create policy "notebooks: owner only" on public.notebooks for all to authenticated
  using (owner_id = (select auth.uid())) with check (owner_id = (select auth.uid()));
alter table public.notes add column notebook_id uuid references public.notebooks (id) on delete cascade;
create policy "notes: readable in my notebooks" on public.notes for select to authenticated
  using (exists (select 1 from public.notebooks nb where nb.owner_id = (select auth.uid())));
