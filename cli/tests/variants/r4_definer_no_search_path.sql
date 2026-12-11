-- MISS (low): SECURITY DEFINER without a fixed search_path. Unqualified names resolve through the caller's
-- search_path, so a role that can create objects in a schema on that path can make it run their code as the owner.
create schema if not exists private;
create function private.is_alpha_owner() returns boolean language sql stable security definer as $$
  select exists (select 1 from public.team_members where user_id = auth.uid() and role = 'owner')
$$;
