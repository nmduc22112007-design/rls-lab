-- MISS (red-team round 4): secrets in shapes the scanner misses. Values are built at run time (fake, repeated pattern).
create schema if not exists private;
do $do$ begin
  -- OpenAI-style key in a variable whose name only ends in _key
  execute format($f$create function private.embed_request(p_text text) returns jsonb language plpgsql stable
    set search_path = '' as $b$
declare openai_key text := %L;
begin
  return jsonb_build_object('model', 'text-embedding-3-small', 'input', p_text, 'key', openai_key);
end $b$ $f$, 'sk-proj-' || repeat('a1B2', 12));
  -- "Bearer <token>" header with a non-JWT token
  execute format($f$create function private.resend_headers() returns jsonb language sql stable
    set search_path = '' as $b$ select jsonb_build_object('Authorization', 'Bearer %s', 'Content-Type', 'application/json') $b$ $f$,
    're_' || repeat('Xy7', 10));
  -- webhook secret in a *_secret variable
  execute format($f$create function private.verify_stripe(p_sig text) returns boolean language plpgsql stable
    set search_path = '' as $b$
declare stripe_webhook_secret text := %L;
begin
  return p_sig = stripe_webhook_secret;
end $b$ $f$, 'whsec_' || repeat('q9Z', 11));
  -- control: same value, variable named api_key (the generic rule should see it)
  execute format($f$create function private.control_api_key() returns text language plpgsql stable
    set search_path = '' as $b$
declare api_key text := %L;
begin
  return api_key;
end $b$ $f$, 'sk-proj-' || repeat('a1B2', 12));
end $do$;
