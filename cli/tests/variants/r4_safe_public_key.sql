-- SAFE: the anon JWT and the publishable key are public by design (they ship in the frontend bundle).
-- The anon JWT payload is {"role":"anon"}.
create schema if not exists private;
create function private.edge_headers() returns jsonb language sql stable set search_path = '' as $$
  select jsonb_build_object('Authorization', 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoiYW5vbiJ9.ZmFrZS1zaWduYXR1cmUtZm9yLXRlc3Rz',
                            'apikey', 'sb_publishable_FAKEfakeFAKEfake0000', 'token_type', 'bearer')
$$;
