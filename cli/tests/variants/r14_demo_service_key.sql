-- SAFE (real-world eval, round 7): the local Supabase CLI's well-known service_role key (iss supabase-demo) in
-- a function. It does not work against a hosted project, so it is reported low, not high. Fake signature.
create schema if not exists private;
do $do$ begin
  execute format($f$create function private.local_headers() returns jsonb language sql stable set search_path = '' as
    $b$ select jsonb_build_object('Authorization', %L) $b$ $f$,
    'Bearer ' || 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9' || '.' ||
    'eyJpc3MiOiJzdXBhYmFzZS1kZW1vIiwicm9sZSI6InNlcnZpY2Vfcm9sZSIsImV4cCI6MTk4MzgxMjk5Nn0' || '.' || 'ZmFrZS1zaWduYXR1cmUtZm9yLXRlc3Rz');
end $do$;
