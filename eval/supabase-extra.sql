-- Extra Supabase stand-ins for the real-world evaluation (eval/run.mjs), applied after test/supabase-shim.sql.
-- Only what open-source migrations commonly touch; enough to create their objects, not to run them.
-- Do NOT run this on a real Supabase project.

create role supabase_admin nologin;
create role authenticator nologin;
create role supabase_auth_admin nologin;
create role supabase_storage_admin nologin;
create role dashboard_user nologin;
create role pgsodium_keyiduser nologin;

create schema extensions;
create schema storage;
create schema realtime;
create schema graphql_public;
create schema vault;
create schema net;
create schema cron;
create schema supabase_functions;
grant usage on schema extensions, storage to anon, authenticated, service_role;

alter table auth.users
  add column instance_id uuid, add column aud varchar(255), add column role varchar(255),
  add column encrypted_password varchar(255), add column email_confirmed_at timestamptz,
  add column confirmed_at timestamptz, add column last_sign_in_at timestamptz, add column phone text,
  add column created_at timestamptz default now(), add column updated_at timestamptz default now(),
  add column banned_until timestamptz, add column deleted_at timestamptz, add column is_anonymous boolean default false,
  add column is_sso_user boolean default false;
create table auth.identities (id uuid primary key, user_id uuid references auth.users, provider text,
  identity_data jsonb, email text, created_at timestamptz, updated_at timestamptz);
create table auth.sessions (id uuid primary key, user_id uuid references auth.users, created_at timestamptz);
create function auth.email() returns text language sql stable as $$ select auth.jwt() ->> 'email' $$;

create table storage.buckets (id text primary key, name text not null, owner uuid, public boolean default false,
  file_size_limit bigint, allowed_mime_types text[], avif_autodetection boolean default false,
  created_at timestamptz default now(), updated_at timestamptz default now());
create table storage.objects (id uuid primary key, bucket_id text references storage.buckets, name text,
  owner uuid, owner_id text, metadata jsonb, user_metadata jsonb, path_tokens text[], version text,
  created_at timestamptz default now(), updated_at timestamptz default now(), last_accessed_at timestamptz);
alter table storage.objects enable row level security;
create function storage.foldername(name text) returns text[] language sql immutable as
  $$ select (string_to_array(name, '/'))[1:array_length(string_to_array(name, '/'), 1) - 1] $$;
create function storage.filename(name text) returns text language sql immutable as
  $$ select (string_to_array(name, '/'))[array_length(string_to_array(name, '/'), 1)] $$;
create function storage.extension(name text) returns text language sql immutable as
  $$ select reverse(split_part(reverse(name), '.', 1)) $$;

create table vault.secrets (id uuid primary key, name text unique, description text, secret text,
  created_at timestamptz default now());
create view vault.decrypted_secrets as select *, secret as decrypted_secret from vault.secrets;
create function vault.create_secret(new_secret text, new_name text default null, new_description text default '')
  returns uuid language sql as $$ select null::uuid $$;
create function net.http_post(url text, body jsonb default '{}', params jsonb default '{}',
  headers jsonb default '{}', timeout_milliseconds int default 5000) returns bigint language sql as $$ select 0::bigint $$;
create function net.http_get(url text, params jsonb default '{}', headers jsonb default '{}',
  timeout_milliseconds int default 5000) returns bigint language sql as $$ select 0::bigint $$;
create function cron.schedule(job_name text, schedule text, command text) returns bigint language sql as $$ select 0::bigint $$;
create function cron.schedule(schedule text, command text) returns bigint language sql as $$ select 0::bigint $$;
create function cron.unschedule(job_name text) returns boolean language sql as $$ select true $$;

-- Preinstalled on every Supabase project (eval/run.mjs loads the PGlite builds).
create extension if not exists "uuid-ossp" schema extensions;
create extension if not exists pgcrypto schema extensions;
-- pgvector is not in PGlite: a domain keeps vector columns and signatures; operators and hnsw indexes still fail.
create domain extensions.vector as real[];
create domain extensions.halfvec as real[];
create publication supabase_realtime;
-- pg_jsonschema (used in CHECK constraints)
create function extensions.jsonb_matches_schema(schema json, instance jsonb) returns boolean language sql immutable as $$ select true $$;
create function extensions.json_matches_schema(schema json, instance json) returns boolean language sql immutable as $$ select true $$;
-- moddatetime (updated_at triggers)
create function extensions.moddatetime() returns trigger language plpgsql as $$ begin return new; end $$;
