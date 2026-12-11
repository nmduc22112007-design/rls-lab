-- SAFE for pg_temp (red-team round 6): FOR UPDATE SKIP LOCKED, cursors, CTE column lists.
-- Every table below is schema-qualified, so a temporary table cannot shadow anything.
create table public.jobs (
  id bigint generated always as identity primary key,
  owner_id uuid not null default auth.uid(),
  payload text not null,
  status text not null default 'queued',
  updated_at timestamptz not null default now()
);
alter table public.jobs enable row level security;
create policy "jobs: own" on public.jobs for select to authenticated using (owner_id = auth.uid());
insert into public.jobs (owner_id, payload) values
  ('44444444-4444-4444-4444-444444444444', 'FAKE job 1'), ('44444444-4444-4444-4444-444444444444', 'FAKE job 2');

-- 1. job queue: FOR UPDATE SKIP LOCKED
create function public.claim_job() returns bigint language plpgsql security definer set search_path = public as $$
declare v_id bigint;
begin
  select j.id into v_id from public.jobs j
   where j.owner_id = auth.uid() and j.status = 'queued'
   order by j.id
   for update skip locked
   limit 1;
  update public.jobs set status = 'running', updated_at = now() where id = v_id;
  return v_id;
end $$;

-- 2. FOR UPDATE OF alias / NOWAIT
create function public.cancel_job(p_id bigint) returns text language plpgsql security definer set search_path = public as $$
declare v_status text;
begin
  select j.status into v_status from public.jobs j where j.id = p_id and j.owner_id = auth.uid()
   for update of j nowait;
  update public.jobs set status = 'cancelled' where id = p_id and owner_id = auth.uid();
  return v_status;
end $$;

-- 3. cursor FETCH ... FROM
create function public.first_job_payload() returns text language plpgsql security definer set search_path = public as $$
declare
  c cursor for select j.payload from public.jobs j where j.owner_id = auth.uid() order by j.id;
  v text;
begin
  open c;
  fetch next from c into v;
  close c;
  return v;
end $$;

-- 4. CTE with a column list
create function public.job_rank() returns setof bigint language sql stable security definer set search_path = public as $$
  with ranked(id, n) as (select j.id, row_number() over (order by j.id) from public.jobs j where j.owner_id = auth.uid())
  select ranked.id from ranked where ranked.n = 1
$$;

-- 5. substring/trim with nested calls
create function public.job_prefix(p_id bigint) returns text language sql stable security definer set search_path = public as $$
  select substring(lower(j.payload) from 1 for 4) || trim(from j.status)
  from public.jobs j where j.id = p_id and j.owner_id = auth.uid()
$$;

-- 6. extract over an expression, is distinct from
create function public.job_age(p_id bigint) returns double precision language sql stable security definer set search_path = public as $$
  select extract(epoch from now() - j.updated_at) from public.jobs j
  where j.id = p_id and j.owner_id is not distinct from auth.uid()
$$;
