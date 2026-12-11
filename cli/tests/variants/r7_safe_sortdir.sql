-- SAFE (red-team round 5).
-- SAFE: sort direction is validated against a fixed list before it is spliced in with %s.
create function public.my_notes_sorted(p_dir text) returns setof public.notes language plpgsql stable
  security definer set search_path = '' as $$
begin
  if p_dir not in ('asc', 'desc') then raise exception 'bad direction'; end if;
  return query execute format('select * from public.notes where owner_id = auth.uid() order by created_at %s', p_dir);
end $$;
create function public.my_posts_sorted(p_asc boolean) returns setof public.posts language plpgsql stable
  security definer set search_path = '' as $$
declare v_dir text := case when p_asc then 'asc' else 'desc' end;
begin
  return query execute format('select * from public.posts where author_id = auth.uid() order by title %s', v_dir);
end $$;
