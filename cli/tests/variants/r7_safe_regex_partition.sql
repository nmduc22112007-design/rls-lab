-- SAFE (red-team round 5).
-- SAFE: monthly partitions of an events table; the month is checked with a regex, rows filtered by auth.uid().
create table public.events (id bigint generated always as identity, user_id uuid not null, at timestamptz not null,
  kind text not null, primary key (id, at)) partition by range (at);
create table public.events_2026_11 partition of public.events for values from ('2026-11-01') to ('2026-12-01');
create table public.events_2026_12 partition of public.events for values from ('2026-12-01') to ('2027-01-01');
alter table public.events enable row level security;
alter table public.events_2026_11 enable row level security;
alter table public.events_2026_12 enable row level security;
insert into public.events (user_id, at, kind) values
  ('44444444-4444-4444-4444-444444444444', '2026-12-02', 'login'),
  ('11111111-1111-1111-1111-111111111111', '2026-12-03', 'login');
create function public.my_events(p_month text) returns setof jsonb language plpgsql stable security definer
  set search_path = '' as $$
begin
  if p_month !~ '^\d{4}_\d{2}$' then
    raise exception 'bad month';
  end if;
  return query execute format('select to_jsonb(e) from public.%I e where e.user_id = auth.uid()', 'events_' || p_month);
end $$;
create function public.event_kinds(p_table text) returns setof text language plpgsql stable security definer
  set search_path = '' as $$
begin
  if p_table <> all (array['events_2026_11', 'events_2026_12']) then
    raise exception 'unknown partition';
  end if;
  return query execute format('select distinct kind from public.%I where user_id = auth.uid()', p_table);
end $$;
