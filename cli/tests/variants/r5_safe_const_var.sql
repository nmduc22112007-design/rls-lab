-- SAFE (red-team round 4): Query text held in a declared variable with an initializer; no caller input reaches it.
create function public.my_note_count() returns bigint language plpgsql stable security invoker
  set search_path = '' as $$
declare
  q constant text := 'select count(*) from public.notes where owner_id = auth.uid()';
  n bigint;
begin
  execute q into n;
  return n;
end $$;
