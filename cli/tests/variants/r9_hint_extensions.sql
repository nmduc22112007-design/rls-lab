-- LOW (red-team round 6): search_path includes extensions, so the hint must keep it and append pg_temp
-- (search_path = '' would break unqualified extension functions such as gen_random_bytes()).
create function public.my_token_count() returns bigint language sql stable security definer
  set search_path = public, extensions as $$ select count(*) from notes where owner_id = auth.uid() $$;
