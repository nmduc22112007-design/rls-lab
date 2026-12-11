-- SAFE (red-team round 7, SP7-2 / FN-6 / SP7-3 / SP7-4): values held in *_key / *token* names that are not credentials: storage paths, cache and i18n keys, config names, a regex, a MIME type, an upper-case uuid, a Stripe price id, a timestamp; a crypto call with the key from Vault; a placeholder key in a comment. Must stay below medium.
create schema if not exists private;
-- f1 storage object key with a default avatar path
create function private.f1(avatar_key text) returns text language sql stable set search_path = '' as $$
  select coalesce(avatar_key, 'defaults/avatar-01.png')
$$;
-- f2 storage key variable
create function private.f2() returns text language plpgsql stable set search_path = '' as $$
declare object_key text := 'public/onboarding/step1.webp';
begin return object_key; end $$;
-- f3 config row keyed by an upper-case name
create function private.f3() returns text language sql stable set search_path = '' as $$
  select v.value from (values ('S3_BUCKET_REGION_EU1', 'eu-west-1')) v(key, value) where v.key = 'S3_BUCKET_REGION_EU1'
$$;
-- f4 i18n key
create function private.f4() returns jsonb language sql stable set search_path = '' as $$
  select jsonb_build_object('i18n_key', 'Onboarding.Step2.Title')
$$;
-- f5 cache key with colons
create function private.f5() returns text language plpgsql stable set search_path = '' as $$
declare cache_key text := 'leaderboard:v2:weekly';
begin return cache_key; end $$;
-- f8 password policy regex
create function private.f8(p text) returns boolean language plpgsql stable set search_path = '' as $$
declare password_regex text := '^(?=.*[A-Z])(?=.*\d).{8,}$';
begin return p ~ password_regex; end $$;
-- f9 a uuid in upper case
create function private.f9() returns text language plpgsql stable set search_path = '' as $$
declare tenant_key text := 'D7BED83C-44A0-4A4F-925F-EFC384EA1E50';
begin return tenant_key; end $$;
-- f10 Stripe price id (public)
create function private.f10() returns jsonb language sql stable set search_path = '' as $$
  select jsonb_build_object('price_key', 'price_1NfakeFAKEfake01')
$$;
-- f12 mime / content-type
create function private.f12() returns jsonb language sql stable set search_path = '' as $$
  select jsonb_build_object('token', 'application/vnd.api+json;v=2')
$$;
-- FN-6 timestamp, object path with @2x, colon cache key
create function private.s1() returns jsonb language plpgsql stable set search_path = '' as $$
declare
  token_expires_at timestamptz := '2026-12-31T23:59:59Z';
  default_avatar_key text := 'avatars/default-avatar@2x.png';
  cache_key text := 'notes:list:v2:page1';
begin
  return jsonb_build_object('e', token_expires_at, 'a', default_avatar_key, 'c', cache_key);
end $$;
-- HMAC with the key read from Vault (the remedy), not a literal
create function private.k1(p text) returns text language plpgsql stable set search_path = '' as $$
begin
  return encode(extensions.hmac(p, (select decrypted_secret from vault.decrypted_secrets where name = 'hmac'), 'sha256'), 'hex');
end $$;
-- placeholder key in a doc comment
create function private.k2() returns text language plpgsql stable set search_path = '' as $$
begin
  -- set the key in Vault, e.g. sk_live_xxxxxxxxxxxxxxxxxxxx
  return (select decrypted_secret from vault.decrypted_secrets where name = 'stripe');
end $$;
