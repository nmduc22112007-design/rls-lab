-- SAFE (red-team round 7, FN-2/FN-3), proven in PGlite: RAISE ... USING ERRCODE and the arguments of generate_series/unnest are not relations; temp tables named errcode, p_to, p_dates change nothing.
create function public.delete_my_note(p_id uuid) returns void language plpgsql security definer
  set search_path = public as $$
begin
  delete from public.notes where id = p_id and owner_id = auth.uid();
  if not found then
    raise exception 'note not found' using errcode = 'P0002', hint = 'check the id';
  end if;
end $$;
create function public.my_note_days(p_from date, p_to date) returns table(day date, n bigint)
  language sql stable security definer set search_path = public as $$
  select d::date, (select count(*) from public.notes n where n.owner_id = auth.uid() and n.created_at::date = d::date)
  from generate_series(p_from, p_to, interval '1 day') d
$$;
create function public.add_my_notes(p_bodies text[], p_dates timestamptz[]) returns void
  language sql security definer set search_path = public as $$
  insert into public.notes (owner_id, body, created_at)
  select auth.uid(), b, d from unnest(p_bodies, p_dates) as x(b, d)
$$;
