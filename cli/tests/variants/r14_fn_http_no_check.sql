-- MISS (real-world eval, round 7): a definer RPC anyone can call sends an HTTP request with the project's
-- privileged key (here: delete any Storage object). It reads no table, so it was reported low.
create function public.delete_file(bucket text, path text) returns bigint language plpgsql security definer
  set search_path = '' as $$
begin
  return net.http_post(url := 'http://kong:8000/storage/v1/object/' || bucket || '/' || path,
                       headers := jsonb_build_object('Authorization', 'Bearer ' ||
                         (select decrypted_secret from vault.decrypted_secrets where name = 'service_key')));
end $$;
create function public.ping_webhook() returns bigint language plpgsql security definer set search_path = '' as $$
begin
  return net.http_post(url := 'https://hooks.example.test/ping');
end $$;
