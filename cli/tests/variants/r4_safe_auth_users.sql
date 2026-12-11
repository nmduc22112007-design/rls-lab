-- SAFE: auth.users read only for the caller's own row.
create view public.my_account with (security_invoker = true) as
  select id, email from auth.users where id = auth.uid();
create function public.my_email() returns text language sql stable security definer
  set search_path = '' as $$ select email from auth.users where id = (select auth.uid()) $$;
