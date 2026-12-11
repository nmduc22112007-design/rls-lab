-- SAFE (red-team round 5).
-- SAFE: the caller passes a kind; a CASE maps it to a fixed table name, anything else raises.
create table public.tags (id bigint generated always as identity primary key, name text not null);
alter table public.tags enable row level security;
create policy "tags: public read" on public.tags for select to anon, authenticated using (true);
insert into public.tags (name) values ('sql'), ('rls');
create function public.search_public(p_kind text, p_q text) returns setof jsonb language plpgsql stable security definer
  set search_path = '' as $$
declare v_table text;
begin
  v_table := case p_kind when 'post' then 'posts' when 'tag' then 'tags' end;
  if v_table is null then
    raise exception 'unknown kind %', p_kind;
  end if;
  return query execute format('select to_jsonb(t) from public.%I t where to_jsonb(t)::text ilike $1', v_table)
    using '%' || p_q || '%';
end $$;
