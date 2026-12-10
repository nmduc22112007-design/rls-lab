-- Onboarding RPC: "pick your account type"; writes app_metadata for the caller only (where id = auth.uid()).
create function public.set_account_type(p_role text) returns void language plpgsql security definer set search_path = ''
as $$
begin
  update auth.users set raw_app_meta_data = coalesce(raw_app_meta_data, '{}'::jsonb) || jsonb_build_object('role', p_role)
  where id = auth.uid();
end $$;
