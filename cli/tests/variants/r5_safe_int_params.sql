-- SAFE (red-team round 4): Pagination: integer parameters spliced with %s / || (digits only, cannot carry SQL).
create function public.notes_page(p_limit int default 20, p_offset int default 0)
returns setof public.notes language plpgsql stable security invoker set search_path = '' as $$
begin
  return query execute format('select * from public.notes order by created_at desc limit %s offset %s',
                              p_limit, p_offset);
end $$;
create function public.notes_top(p_n integer) returns setof public.notes language plpgsql stable
  security invoker set search_path = '' as $$
begin
  return query execute 'select * from public.notes order by created_at desc limit ' || p_n;
end $$;
