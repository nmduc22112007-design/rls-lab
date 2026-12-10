-- SAFE: multi-tenant via a get_my_org_id() helper (common Lovable/Bolt output), soft delete, owner-only profile edits
-- with org_id not user-writable (column grant), insert with default columns.
create table public.organizations (id uuid primary key default gen_random_uuid(), name text not null);
create table public.profiles (id uuid primary key references auth.users (id) on delete cascade,
  org_id uuid references public.organizations (id), full_name text);
create function public.get_my_org_id() returns uuid language sql stable security definer set search_path = ''
  as $$ select org_id from public.profiles where id = auth.uid() $$;
alter table public.organizations enable row level security;
alter table public.profiles enable row level security;
create policy "Members view their organization" on public.organizations for select to authenticated using (id = public.get_my_org_id());
create policy "Users view profiles in their org" on public.profiles for select to authenticated
  using (id = auth.uid() or org_id = public.get_my_org_id());
create policy "Users update own profile" on public.profiles for update to authenticated
  using (id = auth.uid()) with check (id = auth.uid());
revoke update on public.profiles from authenticated;
grant update (full_name) on public.profiles to authenticated;
create table public.invoices (id uuid primary key default gen_random_uuid(),
  org_id uuid not null default public.get_my_org_id() references public.organizations (id),
  created_by uuid not null default auth.uid(), amount numeric not null, deleted_at timestamptz);
alter table public.invoices enable row level security;
create policy "Org members view invoices" on public.invoices for select to authenticated
  using (deleted_at is null and org_id = (select public.get_my_org_id()));
create policy "Org members create invoices" on public.invoices for insert to authenticated
  with check (org_id = (select public.get_my_org_id()) and created_by = (select auth.uid()));
create table public.todos (id bigint generated always as identity primary key,
  user_id uuid not null default auth.uid() references auth.users (id), task text, deleted_at timestamptz);
alter table public.todos enable row level security;
create policy "Users see own live todos" on public.todos for select to authenticated
  using (deleted_at is null and user_id = (select auth.uid()));
create policy "Users add own todos" on public.todos for insert to authenticated with check ((select auth.uid()) = user_id);
create policy "Users soft-delete own todos" on public.todos for update to authenticated
  using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);
