-- MISS (red-team round 7, SP7-3): an encryption / HMAC key passed positionally to pgp_sym_decrypt() and hmac(). Whoever reads the function source can decrypt the column or forge signatures. Fake values.
create schema if not exists private;
create function private.read_ssn(p_id uuid) returns text language plpgsql stable set search_path = '' as $$
begin
  return (select extensions.pgp_sym_decrypt(n.body::bytea, 'Fake9Passphrase2024xyz') from public.notes n where n.id = p_id);
end $$;
create function private.sign_payload(p text) returns text language plpgsql stable set search_path = '' as $$
begin
  return encode(extensions.hmac(p, '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08', 'sha256'), 'hex');
end $$;
