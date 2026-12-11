-- MISS (red-team round 4, under-rated): definer RPC reads auth.identities (stand-in for the real Supabase table: provider data incl. email).
-- rlscheck only knows auth.users, so it says "reads no table" (low). Rows are seeded by the exploit script.
create table if not exists auth.identities (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null,
  provider text not null,
  identity_data jsonb not null
);
create function public.get_linked_accounts(p_user uuid) returns setof jsonb language sql stable security definer
  set search_path = '' as $$ select identity_data from auth.identities where user_id = p_user $$;
