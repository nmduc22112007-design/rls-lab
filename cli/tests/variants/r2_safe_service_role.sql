-- SAFE: owner reads; writes only from the backend. The extra "service role" policies are redundant but harmless:
-- auth.role() / the role claim come from the signed JWT, which is never service_role for anon/authenticated callers.
create table public.orders (id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id), total numeric not null);
alter table public.orders enable row level security;
create policy "Users can view their own orders" on public.orders for select to authenticated using (auth.uid() = user_id);
create policy "Service role can manage orders" on public.orders for all using (auth.role() = 'service_role');
create table public.subscriptions (id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id), plan text not null);
alter table public.subscriptions enable row level security;
create policy "Users can view own subscription" on public.subscriptions for select to authenticated using ((select auth.uid()) = user_id);
create policy "Service role manages subscriptions" on public.subscriptions for all
  using ((auth.jwt() ->> 'role') = 'service_role') with check ((auth.jwt() ->> 'role') = 'service_role');
insert into auth.users (id, email) values ('11111111-1111-1111-1111-111111111111','alice@example.test'),('44444444-4444-4444-4444-444444444444','mallory@example.test');
insert into public.orders (user_id, total) values ('11111111-1111-1111-1111-111111111111', 42);
insert into public.subscriptions (user_id, plan) values ('11111111-1111-1111-1111-111111111111', 'pro');
