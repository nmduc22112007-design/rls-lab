-- MISS (red-team round 7, SP7-4): a Stripe webhook secret left in a comment of the function source. prosrc keeps comments and every role can read it. Fake value, built at run time.
create schema if not exists private;
do $do$ begin
  execute format($f$create function private.stripe_call() returns text language plpgsql stable
    set search_path = '' as $b$
begin
  -- old: %s
  return (select decrypted_secret from vault.decrypted_secrets where name = 'stripe');
end $b$ $f$, 'whsec_' || repeat('q9Z', 12));
end $do$;
