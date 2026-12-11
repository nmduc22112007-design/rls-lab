-- SAFE (red-team round 5): guards and column-only identifiers that must stay quiet.
-- h_insert_col binds author_id to auth.uid() and events has RLS on, so nothing else in the file is reported either.
create function public.h_any(p_table text) returns bigint language plpgsql stable security definer set search_path = '' as $$
declare n bigint; allowed constant text[] := array['posts', 'teams'];
begin
  if not (p_table = any (allowed)) then raise exception 'no'; end if;
  execute format('select count(*) from public.%I', p_table) into n; return n;
end $$;
create function public.h_case(p_table text) returns bigint language plpgsql stable security definer set search_path = '' as $$
declare n bigint;
begin
  case p_table when 'posts', 'teams' then null; else raise exception 'no'; end case;
  execute format('select count(*) from public.%I', p_table) into n; return n;
end $$;
create function public.h_regclass(p_table text) returns bigint language plpgsql stable security definer set search_path = '' as $$
declare n bigint;
begin
  if p_table::regclass not in ('public.posts'::regclass) then raise exception 'no'; end if;
  execute format('select count(*) from %s', p_table::regclass) into n; return n;
end $$;
create function public.h_set_col(p_id uuid, p_col text, p_val text) returns void language plpgsql security definer set search_path = '' as $$
begin
  execute format('update public.posts set %I = $1 where id = $2 and author_id = auth.uid()', p_col) using p_val, p_id;
end $$;
create function public.h_insert_col(p_col text, p_val text) returns void language plpgsql security definer set search_path = '' as $$
begin
  execute format('insert into public.posts (author_id, title, body, %I) values (auth.uid(), ''t'', ''b'', $1)', p_col) using p_val;
end $$;
create function public.h_select_into(p_col text) returns text language plpgsql stable security definer set search_path = '' as $$
declare r text;
begin
  execute format('select %I::text from public.posts where author_id = auth.uid() limit 1', p_col) into r; return r;
end $$;
create table public.events (id bigint generated always as identity, at timestamptz not null, primary key (id, at)) partition by range (at);
alter table public.events enable row level security;
create function public.ensure_partition(p_at timestamptz) returns void language plpgsql security definer set search_path = '' as $$
declare v_name text := 'events_' || to_char(p_at, 'YYYY_MM');
begin
  execute format('create table if not exists public.%I partition of public.events for values from (%L) to (%L)',
    v_name, date_trunc('month', p_at), date_trunc('month', p_at) + interval '1 month');
end $$;
