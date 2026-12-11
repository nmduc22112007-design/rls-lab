-- MISS (red-team round 7, SP7-2 / FN-6 controls): real-looking secrets with slashes, $, hyphens and colons. The lookalike exemptions must not hide them. Fake values.
create schema if not exists private;
do $do$ begin
  -- secret access key with slashes and no file extension
  execute format($f$create function private.c1_aws() returns text language plpgsql stable
    set search_path = '' as $b$
declare aws_secret_access_key text := %L;
begin return aws_secret_access_key; end $b$ $f$, repeat('aB3d/', 8));
end $do$;
create function private.c2_db() returns text language plpgsql stable set search_path = '' as $$
declare db_password text := 'P@ss$word1234567';
begin return db_password; end $$;
create function private.c3_smtp() returns text language plpgsql stable set search_path = '' as $$
declare smtp_password text := 'Summer-2024-Secret-Pw';
begin return smtp_password; end $$;
create function private.c4_redis() returns text language plpgsql stable set search_path = '' as $$
declare redis_password text := 'redis:pass:w0rd1234secret';
begin return redis_password; end $$;
create function private.c5_conn() returns text language plpgsql stable set search_path = '' as $$
declare conn_key text := 'admin:s3cr3tpassw0rd';
begin return conn_key; end $$;
