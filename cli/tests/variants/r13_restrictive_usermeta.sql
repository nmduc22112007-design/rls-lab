-- MISS: tenant isolation in a RESTRICTIVE policy that reads user_metadata, which users edit with auth.updateUser (PC-4).
create table public.docs (id uuid primary key default gen_random_uuid(), tenant_id uuid not null, body text not null);
alter table public.docs enable row level security;
create policy "docs: signed-in read" on public.docs for select to authenticated using (true);
create policy "docs: tenant isolation" on public.docs as restrictive for all to authenticated
  using (tenant_id = (((select auth.jwt()) -> 'user_metadata' ->> 'tenant_id'))::uuid);
