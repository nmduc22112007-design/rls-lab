-- MISS: secrets hard-coded in function source. Function source is visible to every database role, in dumps,
-- and in the migration files in git. Fake values; the JWT payload is {"role":"service_role"}.
create schema if not exists private;
create function private.admin_headers() returns jsonb language sql stable set search_path = '' as $$
  select jsonb_build_object('Authorization', 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.ZmFrZS1zaWduYXR1cmUtZm9yLXRlc3Rz')
$$;
create function private.mail_config() returns jsonb language plpgsql stable set search_path = '' as $$
declare api_key text := '3f9c2a7b8e1d4c6a9b0e2f4d6a8c1e3b';
begin
  return jsonb_build_object('key', api_key);
end $$;
