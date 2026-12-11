-- MISS (round 7 verify): a definer RPC that only logs auth.uid() through a helper, or stores it in a variable, still returns every note to anon.
create schema if not exists private;
grant usage on schema private to anon, authenticated;
create table public.rpc_log (id bigint generated always as identity primary key, uid uuid, at timestamptz default now());
alter table public.rpc_log enable row level security;
create function private.log_call() returns void language plpgsql security invoker set search_path = '' as $$
begin
  insert into public.rpc_log (uid) values (auth.uid());
end $$;
create function private.current_uid() returns uuid language sql stable set search_path = '' as $$ select auth.uid() $$;
create function public.all_notes_logged() returns setof public.notes language plpgsql stable security definer set search_path = '' as $$
begin
  perform private.log_call();
  return query select * from public.notes;
end $$;
create function public.all_notes_uid() returns setof public.notes language plpgsql stable security definer set search_path = '' as $$
declare me uuid := private.current_uid();
begin
  raise notice 'caller %', me;
  return query select * from public.notes;
end $$;
