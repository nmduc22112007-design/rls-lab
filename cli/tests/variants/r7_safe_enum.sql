-- SAFE (red-team round 5).
-- SAFE: the table parameter is an enum, so PostgREST/Postgres reject anything but the listed values.
create table public.tags (id bigint generated always as identity primary key, name text not null);
alter table public.tags enable row level security;
create policy "tags: public read" on public.tags for select to anon, authenticated using (true);
insert into public.tags (name) values ('sql'), ('rls');
create type public.public_feed as enum ('posts', 'tags');
create function public.feed_count(p_feed public.public_feed) returns bigint language plpgsql stable security definer
  set search_path = '' as $$
declare n bigint;
begin
  execute format('select count(*) from public.%I', p_feed) into n;
  return n;
end $$;
