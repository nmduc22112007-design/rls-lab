-- SAFE (red-team round 4): "Current user" view over auth.users, filtered to the caller. Needs owner rights because
-- anon/authenticated have no SELECT on auth.users, so security_invoker would fail.
create view public.me as
  select id, email from auth.users where id = auth.uid();
grant select on public.me to authenticated;
-- the r4_safe_auth_users "safe" variant, for comparison
create view public.my_account with (security_invoker = true) as
  select id, email from auth.users where id = auth.uid();
