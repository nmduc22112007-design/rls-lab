-- SAFE (red-team round 4): lookalikes that must stay quiet.
create schema if not exists private;
create function private.sp1() returns boolean language sql stable security definer SET SEARCH_PATH TO '' as $$ select true $$;
create function private.sp2() returns boolean language sql stable security definer as $$ select true $$;
alter function private.sp2() set search_path = '';
create function private.sp3() returns boolean language sql stable security definer set search_path from current as $$ select true $$;
create function private.sp4() returns boolean language sql stable security definer set "search_path" = public, extensions as $$ select true $$;
create function private.sp5() returns boolean language sql stable security definer set statement_timeout = '5s' set search_path = '' as $$ select true $$;
-- standard handle_new_user starter (Supabase docs)
create table public.profiles (id uuid not null references auth.users on delete cascade primary key, full_name text, avatar_url text);
alter table public.profiles enable row level security;
create function public.handle_new_user() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  insert into public.profiles (id, full_name, avatar_url)
  values (new.id, new.raw_user_meta_data ->> 'full_name', new.raw_user_meta_data ->> 'avatar_url');
  return new;
end;
$$;
create trigger on_auth_user_created after insert on auth.users for each row execute procedure public.handle_new_user();
