-- SAFE (red-team round 4): lookalikes that must stay quiet.
create function public.j_revoked(p text) returns bigint language plpgsql security definer set search_path = '' as $$
declare n bigint; begin execute 'select count(*) from public.notes where body = ''' || p || ''''; return n; end $$;
revoke execute on function public.j_revoked(text) from public, anon, authenticated;
create function public.j_using(p text) returns setof public.notes language plpgsql stable set search_path = '' as $$
begin return query execute 'select * from public.notes where body ilike $1' using '%' || p || '%'; end $$;
create function public.j_grant() returns void language plpgsql security invoker set search_path = '' as $$
begin
  grant execute on function public.j_using(text) to authenticated;
  create trigger notes_touch before update on public.notes for each row execute function public.j_noop();
end $$;
create function public.j_noop() returns trigger language plpgsql set search_path = '' as $$ begin return new; end $$;
