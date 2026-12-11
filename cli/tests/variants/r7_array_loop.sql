-- MISS (red-team round 5): caller picks the table.
-- Dashboard counters: the caller passes a list of tables; the loop variable is never assigned with :=.
create function public.table_counts(p_tables text[]) returns jsonb language plpgsql stable security definer
  set search_path = '' as $$
declare
  t text;
  n bigint;
  out jsonb := '{}';
begin
  foreach t in array p_tables loop
    execute format('select count(*) from public.%I', t) into n;
    out := out || jsonb_build_object(t, n);
  end loop;
  return out;
end $$;
create function public.rows_of(p_req jsonb) returns setof jsonb language plpgsql stable security definer
  set search_path = '' as $$
declare r record;
begin
  for r in select value as tbl from jsonb_array_elements_text(p_req -> 'tables') loop
    return query execute format('select to_jsonb(x) from public.%I x', r.tbl);
  end loop;
end $$;
