-- SAFE (red-team round 4): Optional filters appended one by one, every value quoted: the usual "search with optional filters" RPC.
create function public.search_my_notes(p_term text default null, p_since timestamptz default null)
returns setof public.notes language plpgsql stable security invoker set search_path = '' as $$
declare
  v_sql text;
begin
  v_sql := 'select * from public.notes where owner_id = auth.uid()';
  if p_term is not null then
    v_sql := v_sql || ' and body ilike ' || quote_literal('%' || p_term || '%');
  end if;
  if p_since is not null then
    v_sql := v_sql || ' and created_at >= ' || quote_literal(p_since);
  end if;
  return query execute v_sql || ' order by created_at desc';
end $$;
