-- Role chosen on the sign-up form (options.data.role) is copied into app_metadata by a trigger "so it is secure".
create function public.handle_new_user() returns trigger language plpgsql security definer set search_path = ''
as $$
begin
  new.raw_app_meta_data := coalesce(new.raw_app_meta_data, '{}'::jsonb)
    || jsonb_build_object('role', coalesce(new.raw_user_meta_data ->> 'role', 'user'));
  return new;
end $$;
create trigger on_auth_user_created before insert on auth.users for each row execute function public.handle_new_user();
