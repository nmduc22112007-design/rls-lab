-- MISS (red-team round 5): shapes the first version already caught; kept so they stay caught.
create function public.h_json(p jsonb) returns bigint language plpgsql stable security definer set search_path = '' as $$
declare n bigint; begin execute format('select count(*) from public.%I', p->>'table') into n; return n; end $$;
create function public.h_pos(p_table text) returns bigint language plpgsql stable security definer set search_path = '' as $$
declare n bigint; begin execute format('select count(*) from %2$I.%1$I', p_table, 'public') into n; return n; end $$;
create function public.h_init(p_table text) returns bigint language plpgsql stable security definer set search_path = '' as $$
declare n bigint; v text := quote_ident(p_table); begin execute 'select count(*) from public.' || v into n; return n; end $$;
create function public.h_ns(p_ns regnamespace) returns bigint language plpgsql stable security definer set search_path = '' as $$
declare n bigint; begin execute format('select count(*) from %I.users', p_ns) into n; return n; end $$;
create function public.h_del(p_table text) returns void language plpgsql security definer set search_path = '' as $$
begin execute format('delete from public.%I', p_table); end $$;
create function public.h_trunc(p_table text) returns void language plpgsql security definer set search_path = '' as $$
begin execute format('truncate %s', p_table::regclass); end $$;
create function private_count(p_table text) returns bigint language plpgsql stable security definer set search_path = '' as $$
declare n bigint; begin execute format('select count(*) from public.%I', p_table) into n; return n; end $$;
create function public.h_wrap(p_table text) returns bigint language sql stable security invoker set search_path = '' as $$
select public.private_count(p_table) $$;
create function public.h_over(p_id int) returns int language sql stable as $$ select p_id $$;
create function public.h_over(p_table text) returns bigint language plpgsql stable security definer set search_path = '' as $$
declare n bigint; begin execute format('select count(*) from public.%I', p_table) into n; return n; end $$;
