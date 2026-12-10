-- MISS: a dashboard view created without security_invoker runs as its owner, so anon reads every team's roadmap.
create view public.project_overview as
  select p.id, p.name, p.secret_roadmap, t.name as team_name, p.team_id
  from public.projects p join public.teams t on t.id = p.team_id;
