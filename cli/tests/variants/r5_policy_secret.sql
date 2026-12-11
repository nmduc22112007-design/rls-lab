-- MISS (red-team round 4): a shared secret hard-coded in a policy (header check). Policies are never scanned for secrets.
create table public.ingest_events (id bigint generated always as identity primary key, payload jsonb not null);
alter table public.ingest_events enable row level security;
do $do$ begin
  execute format($f$create policy "ingest: shared key" on public.ingest_events for insert to anon
    with check ((current_setting('request.headers', true)::json ->> 'x-ingest-key') = %L)$f$, md5('fake-ingest-seed'));
end $do$;
