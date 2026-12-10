-- SAFE: text owner columns compared the way the Supabase Storage docs write it: (select auth.uid()::text).
create table public.documents (id uuid primary key default gen_random_uuid(),
  owner_id text not null default (auth.uid())::text, title text not null);
alter table public.documents enable row level security;
create policy "Users manage own documents" on public.documents for all to authenticated
  using (owner_id = (select auth.uid()::text)) with check (owner_id = (select auth.uid()::text));
insert into auth.users (id, email) values ('11111111-1111-1111-1111-111111111111','alice@example.test'),('44444444-4444-4444-4444-444444444444','mallory@example.test');
insert into public.documents (owner_id, title) values ('11111111-1111-1111-1111-111111111111', 'FAKE alice doc');
