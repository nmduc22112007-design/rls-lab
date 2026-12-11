-- MISS (red-team round 4, under-rated): the RPC is a SQL wrapper; the dynamic SQL lives in a private helper it calls.
create schema if not exists private;
create function private.notes_matching(p_uid uuid, p_filter text) returns setof public.notes language plpgsql stable
  set search_path = '' as $$
begin
  return query execute 'select * from public.notes where owner_id = ''' || p_uid || ''' and ' || p_filter;
end $$;
create function public.filter_my_notes(p_filter text) returns setof public.notes language sql stable security definer
  set search_path = '' as $$ select * from private.notes_matching(auth.uid(), p_filter) $$;
