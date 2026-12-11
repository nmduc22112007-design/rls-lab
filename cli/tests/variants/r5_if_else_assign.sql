-- MISS (red-team round 4): the variable is assigned twice (if/else); only the last (safe) assignment is inspected.
create function public.list_notes_sorted(p_sort text) returns setof public.notes language plpgsql stable security definer
  set search_path = '' as $$
declare q text;
begin
  if p_sort is not null then
    q := 'select * from public.notes where owner_id = auth.uid() order by ' || p_sort;
  else
    q := 'select * from public.notes where owner_id = auth.uid() order by created_at desc';
  end if;
  return query execute q;
end $$;
