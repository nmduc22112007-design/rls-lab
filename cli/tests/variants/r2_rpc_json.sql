-- RPCs that return jsonb / a scalar, SECURITY DEFINER, no caller check.
create function public.get_team_projects_json(p_team_id uuid) returns jsonb language sql stable security definer
  set search_path = public as $$ select coalesce(jsonb_agg(p), '[]'::jsonb) from public.projects p where p.team_id = p_team_id $$;
create function public.get_setting(p_key text) returns text language sql stable security definer
  set search_path = public as $$ select value from public.admin_settings where key = p_key $$;
