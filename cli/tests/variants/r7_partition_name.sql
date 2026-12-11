-- MISS (red-team round 5, borderline): a definer RPC creates a table whose name ends with caller text.
create table public.events (id bigint generated always as identity, at timestamptz not null, primary key (id, at)) partition by range (at);
create function public.h_partition_name(p_month text) returns void language plpgsql security definer set search_path = '' as $$
begin
  execute format('create table public.%I partition of public.events for values from (%L) to (%L)',
    'events_' || p_month, (p_month || '_01')::date, (p_month || '_01')::date + 31);
end $$;
