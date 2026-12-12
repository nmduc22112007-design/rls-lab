-- MISS control (real-world eval, round 7): the same shapes, but the helpers only check that the caller is signed in,
-- so any account renames any team's project.
create function public.rename_any_project(p_id uuid, p_name text) returns void language plpgsql security definer
  set search_path = '' as $$
begin
  if auth.uid() is null then raise exception 'unauthorized'; end if;
  update public.projects set name = p_name where id = p_id;
end $$;
create function public.rename_any_project_and_touch(p_id uuid, p_name text) returns void language plpgsql security definer
  set search_path = '' as $$
begin
  perform public.rename_any_project(p_id, p_name);
  update public.projects set name = trim(name) where id = p_id;
end $$;
