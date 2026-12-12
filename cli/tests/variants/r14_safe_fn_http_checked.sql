-- SAFE (real-world eval, round 7): the same HTTP call behind an ownership check.
create function public.delete_my_file(path text) returns bigint language plpgsql security definer
  set search_path = '' as $$
begin
  if split_part(path, '/', 1) <> auth.uid()::text then raise exception 'forbidden'; end if;
  return net.http_post(url := 'http://kong:8000/storage/v1/object/files/' || path);
end $$;
