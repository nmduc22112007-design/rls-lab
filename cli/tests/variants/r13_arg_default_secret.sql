-- MISS (SP7-5): the API key is the DEFAULT of an argument: anon reads it from the catalog and calls the RPC with it.
create function public.send_mail(p_to text, p_api_key text default 'FakeMailKey1234567890abcdefXYZ') returns text
  language sql stable set search_path = '' as $$ select p_to || p_api_key $$;
