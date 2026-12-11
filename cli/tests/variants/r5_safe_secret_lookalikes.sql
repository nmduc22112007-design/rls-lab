-- SAFE (red-team round 4): lookalikes that must stay quiet.
create schema if not exists private;
-- 1 vault lookup by name (the remedy the hint recommends)
create function private.v1_vault() returns text language plpgsql stable set search_path = '' as $$
declare secret_name text := 'resend_api_key_prod2';
begin
  return (select 'x' where secret_name is not null);
end $$;
-- 2 hash of a token compared (sha256 hex of a fake value)
create function private.v2_hash(p text) returns boolean language sql stable set search_path = '' as $$
  select p = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' and 'token_type' = 'token_type'
$$;
-- 3 bcrypt-shaped hash literal (built at definition time, fake)
-- 4 jsonb with token_type / expires_in / uuid
create function private.v4_json() returns jsonb language sql stable set search_path = '' as $$
  select jsonb_build_object('token_type', 'bearer', 'token_id', 'd7bed83c-44a0-4a4f-925f-efc384ea1e50',
                            'auth_provider', 'google-oauth2-v2', 'auth_url', 'https://example.test/oauth2/v1/authorize')
$$;
-- 5 stripe publishable key and publishable sb key
create function private.v5_pk() returns jsonb language sql stable set search_path = '' as $$
  select jsonb_build_object('publishable_key', 'pk_' || 'live_51abcDEF', 'apikey', 'sb_publishable_FAKEfakeFAKE0000')
$$;
-- 6 password reset token column name compared to an id
create function private.v6(p uuid) returns boolean language sql stable set search_path = '' as $$
  select exists (select 1 from auth.users u where u.id = p and u.email <> 'password_reset@example.test')
$$;
do $d$ begin
  execute format('create function private.v3_bcrypt(p text) returns boolean language plpgsql stable set search_path = %L as %L',
    '', 'declare password_hash text := ' || quote_literal('$2a$10$' || repeat('Abc123xyz', 6)) || '; begin return p = password_hash; end');
end $d$;
