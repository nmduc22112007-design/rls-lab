-- MISS (fn-misses-2, PGlite): definer RPCs read notes through a security_invoker view or an invoker helper; mallory got alice's notes.
-- definer RPC that reads through a security_invoker view: inside the definer, "invoker" is the owner
create view public.notes_feed with (security_invoker = true) as select id, owner_id, body from public.notes;
grant select on public.notes_feed to authenticated;
create function public.latest_notes(p_limit int default 20) returns setof public.notes_feed language sql stable
  security definer set search_path = '' as $$ select * from public.notes_feed order by id desc limit p_limit $$;
-- definer RPC that delegates the read to a plain (invoker) helper: the helper runs with the owner's rights too
create function public.notes_by_owner_impl(p_owner uuid) returns setof public.notes language sql stable
  set search_path = '' as $$ select * from public.notes where owner_id = p_owner $$;
create function public.notes_by_owner(p_owner uuid) returns setof public.notes language sql stable
  security definer set search_path = '' as $$ select * from public.notes_by_owner_impl(p_owner) $$;
