-- Audit step 1: export what the anon key and signed-in users can reach in schema public.
-- Read-only. Run it in the Supabase SQL Editor and send the result as CSV.
--   policy rows      : every RLS policy
--   "(rls)" rows     : whether RLS is on; false = reachable with no policy at all
--   "(grant ...)"    : table/sequence privileges of anon and authenticated
--   "(default ...)"  : privileges future objects will get automatically
--   "(function)" rows: user-written functions in non-system schemas (public ones are callable as
--                      /rest/v1/rpc/<name>). object = schema.name(args), detail = definer|invoker;SET options,
--                      roles = API roles allowed to execute, using_expr = source, check_expr = return type,
--                      permissive = kind (f function, p procedure)
--   "(view)" rows    : views and materialized views in public; detail = invoker|definer|materialized,
--                      roles = API roles allowed to select, using_expr = definition.
--                      Only invoker views apply the caller's RLS.
select tablename::text  as object,
       policyname::text as kind,
       cmd::text        as detail,
       roles::text      as roles,
       qual::text       as using_expr,
       with_check::text as check_expr,
       permissive::text as permissive
from pg_policies
where schemaname = 'public'
union all
select relname::text, '(rls)', relrowsecurity::text, null, null, null, null
from pg_class
where relnamespace = 'public'::regnamespace and relkind in ('r', 'p')
union all
select c.relname::text, '(grant ' || a.grantee::regrole::text || ')',
       string_agg(distinct a.privilege_type, ',' order by a.privilege_type), null, null, null, null
from pg_class c, aclexplode(c.relacl) a
where c.relnamespace = 'public'::regnamespace and c.relkind in ('r', 'p', 'S')
  and a.grantee in ('anon'::regrole, 'authenticated'::regrole)
group by c.relname, a.grantee
union all
select '(default ' || d.defaclobjtype::text || ')', '(grant ' || a.grantee::regrole::text || ')',
       string_agg(distinct a.privilege_type, ',' order by a.privilege_type), null, null, null, null
from pg_default_acl d, aclexplode(d.defaclacl) a
where d.defaclnamespace = 'public'::regnamespace
  and a.grantee in ('anon'::regrole, 'authenticated'::regrole)
  -- supabase_admin's defaults only cover objects the platform itself creates; yours are created as postgres
  and pg_get_userbyid(d.defaclrole) <> 'supabase_admin'
group by d.defaclobjtype, a.grantee
union all
select n.nspname::text || '.' || p.proname::text || '(' || pg_get_function_identity_arguments(p.oid) || ')', '(function)',
       -- after ';': the function's SET options (search_path=...), empty when it has none
       case when p.prosecdef then 'definer' else 'invoker' end || ';' || coalesce(array_to_string(p.proconfig, ' '), ''),
       '{' || concat_ws(',', case when has_function_privilege('anon', p.oid, 'execute') then 'anon' end,
                             case when has_function_privilege('authenticated', p.oid, 'execute') then 'authenticated' end) || '}',
       p.prosrc, coalesce(pg_get_function_result(p.oid), ''), p.prokind::text
from pg_proc p join pg_namespace n on n.oid = p.pronamespace
where n.nspname not like 'pg\_%' and n.nspname not in ('information_schema', 'auth', 'storage', 'extensions',
        'graphql', 'graphql_public', 'realtime', 'vault', 'pgsodium', 'pgsodium_masks', 'net', 'cron',
        'supabase_functions', 'supabase_migrations', 'pgbouncer', '_realtime', '_analytics', 'pgtle')
  and p.prokind in ('f', 'p')
  and not exists (select 1 from pg_depend e  -- skip functions that belong to an extension
                  where e.classid = 'pg_proc'::regclass and e.objid = p.oid and e.deptype = 'e')
union all
select c.relname::text, '(view)',
       case when c.relkind = 'm' then 'materialized'
            when exists (select 1 from pg_options_to_table(c.reloptions)
                         where option_name = 'security_invoker' and option_value in ('true', 'on', '1', 'yes')) then 'invoker'
            else 'definer' end,
       '{' || concat_ws(',', case when has_table_privilege('anon', c.oid, 'select') then 'anon' end,
                             case when has_table_privilege('authenticated', c.oid, 'select') then 'authenticated' end) || '}',
       pg_get_viewdef(c.oid), null, null
from pg_class c
where c.relnamespace = 'public'::regnamespace and c.relkind in ('v', 'm')
order by 1, 2;
