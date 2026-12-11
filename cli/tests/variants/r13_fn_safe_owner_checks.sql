-- SAFE (fn-misses-2/3 verify, PGlite): insert owned by auth.uid(), an invoker helper that filters by auth.uid(), a coalesce default that is then checked; mallory saw only her own rows.
-- safe: definer insert owned by caller
create function public.create_note(p_body text) returns void language plpgsql security definer
  set search_path = '' as $$
begin
  insert into public.notes(owner_id, body) values (auth.uid(), p_body);
end $$;
-- safe: definer calls invoker helper that filters by auth.uid()
create function public.my_notes_impl() returns setof public.notes language sql stable
  set search_path = '' as $$ select * from public.notes where owner_id = auth.uid() $$;
create function public.my_notes() returns setof public.notes language sql stable
  security definer set search_path = '' as $$ select * from public.my_notes_impl() $$;
-- safe-ish: coalesce default but then checks equality
create function public.get_notes2(p_user uuid default null) returns setof public.notes language plpgsql stable
  security definer set search_path = '' as $$
begin
  if coalesce(p_user, auth.uid()) <> auth.uid() then raise exception 'forbidden'; end if;
  return query select * from public.notes where owner_id = coalesce(p_user, auth.uid());
end $$;
