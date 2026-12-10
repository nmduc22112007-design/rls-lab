-- MISS: a SECURITY DEFINER RPC added to "fix" an RLS error returns any team's projects to anyone.
create function public.get_team_projects(p_team_id uuid) returns setof public.projects
  language sql stable security definer set search_path = public
  as $$ select * from public.projects where team_id = p_team_id $$;
