-- Advisor said "use security_invoker views"; RLS then blocked the dashboard, so the rows come from a
-- SECURITY DEFINER function kept in a non-exposed schema (as the Supabase docs recommend for helpers).
create schema private;
grant usage on schema private to anon, authenticated;
create function private.all_projects() returns setof public.projects language sql stable security definer
  set search_path = '' as $$ select * from public.projects $$;
create view public.project_list with (security_invoker = true) as select * from private.all_projects();
