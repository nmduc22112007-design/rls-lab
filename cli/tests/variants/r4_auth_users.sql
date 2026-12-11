-- MISS: auth.users exposed through the API. A view without security_invoker reads it with the owner's rights
-- (every account's email), and a definer RPC turns any email into a user id (account enumeration).
create view public.user_directory as
  select id, email, raw_user_meta_data ->> 'full_name' as full_name from auth.users;
grant select on public.user_directory to anon, authenticated;
create function public.find_user(p_email text) returns uuid language sql stable security definer
  set search_path = '' as $$ select id from auth.users where email = p_email $$;
