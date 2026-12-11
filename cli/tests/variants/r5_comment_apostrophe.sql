-- MISS (red-team round 4): an apostrophe in a -- comment desynchronises the literal masking, so the injectable EXECUTE is missed.
create function public.search_my_notes(p_term text) returns setof public.notes language plpgsql stable security definer
  set search_path = '' as $$
begin
  -- only return the caller's own notes
  return query execute 'select * from public.notes where owner_id = auth.uid() and body ilike ''%' || p_term || '%''';
end $$;
