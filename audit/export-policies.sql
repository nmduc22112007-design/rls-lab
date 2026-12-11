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
--   "(function args)": object as in "(function)", detail = its arguments with their DEFAULT values (only
--                      functions that have defaults; the identity arguments in object drop them)
--   "(column)" rows  : columns of tables in public; detail = column, using_expr = type, check_expr = enum
--                      labels (also through a domain), permissive = the domain's CHECK constraints
--   "(check)" rows   : CHECK constraints of tables in public; detail = name, using_expr = definition
--   "(column grant ...)": column privileges of anon and authenticated (grant update (col) on ...);
--                      detail = column, using_expr = privileges
--   "(trigger)" rows : enabled user triggers on tables in public; detail = trigger name,
--                      using_expr = definition, check_expr = schema.function it runs
-- Only policy rows have PERMISSIVE or RESTRICTIVE in the permissive column, so a policy named like a marker
-- row (for example "(rls)") is still read as a policy. rlscheck skips "(...)" rows it does not know.
with fn as (  -- user-written functions in non-system schemas
  select p.*, n.nspname
  from pg_proc p join pg_namespace n on n.oid = p.pronamespace
  where n.nspname not like 'pg\_%' and n.nspname not in ('information_schema', 'auth', 'storage', 'extensions',
          'graphql', 'graphql_public', 'realtime', 'vault', 'pgsodium', 'pgsodium_masks', 'net', 'cron',
          'supabase_functions', 'supabase_migrations', 'pgbouncer', '_realtime', '_analytics', 'pgtle')
    and p.prokind in ('f', 'p')
    and not exists (select 1 from pg_depend e  -- skip functions that belong to an extension
                    where e.classid = 'pg_proc'::regclass and e.objid = p.oid and e.deptype = 'e')
)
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
select p.nspname::text || '.' || p.proname::text || '(' || pg_get_function_identity_arguments(p.oid) || ')', '(function)',
       -- after ';': the function's SET options (search_path=...), empty when it has none
       case when p.prosecdef then 'definer' else 'invoker' end || ';' || coalesce(array_to_string(p.proconfig, ' '), ''),
       '{' || concat_ws(',', case when has_function_privilege('anon', p.oid, 'execute') then 'anon' end,
                             case when has_function_privilege('authenticated', p.oid, 'execute') then 'authenticated' end) || '}',
       p.prosrc, coalesce(pg_get_function_result(p.oid), ''), p.prokind::text
from fn p
union all
select p.nspname::text || '.' || p.proname::text || '(' || pg_get_function_identity_arguments(p.oid) || ')',
       '(function args)', pg_get_function_arguments(p.oid), null, null, null, null
from fn p
where p.pronargdefaults > 0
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
union all
select c.relname::text, '(column)', a.attname::text, null, format_type(a.atttypid, a.atttypmod),
       (select string_agg(quote_literal(e.enumlabel), ',' order by e.enumsortorder) from pg_enum e
        where e.enumtypid = case when t.typtype = 'd' then t.typbasetype else t.oid end),
       (select string_agg(pg_get_constraintdef(k.oid), e'\n' order by k.conname) from pg_constraint k
        where k.contypid = t.oid and k.contype = 'c')
from pg_class c
join pg_attribute a on a.attrelid = c.oid and a.attnum > 0 and not a.attisdropped
join pg_type t on t.oid = a.atttypid
where c.relnamespace = 'public'::regnamespace and c.relkind in ('r', 'p')
union all
select c.relname::text, '(check)', k.conname::text, null, pg_get_constraintdef(k.oid), null, null
from pg_constraint k join pg_class c on c.oid = k.conrelid
where c.relnamespace = 'public'::regnamespace and c.relkind in ('r', 'p') and k.contype = 'c'
union all
select c.relname::text, '(column grant ' || x.grantee::regrole::text || ')', a.attname::text, null,
       string_agg(distinct x.privilege_type, ',' order by x.privilege_type), null, null
from pg_class c
join pg_attribute a on a.attrelid = c.oid and a.attnum > 0 and not a.attisdropped,
     aclexplode(a.attacl) x
where c.relnamespace = 'public'::regnamespace and c.relkind in ('r', 'p')
  and x.grantee in ('anon'::regrole, 'authenticated'::regrole)
group by c.relname, a.attname, x.grantee
union all
select c.relname::text, '(trigger)', g.tgname::text, null, pg_get_triggerdef(g.oid),
       n.nspname::text || '.' || p.proname::text, null
from pg_trigger g
join pg_class c on c.oid = g.tgrelid
join pg_proc p on p.oid = g.tgfoid
join pg_namespace n on n.oid = p.pronamespace
where c.relnamespace = 'public'::regnamespace and not g.tgisinternal and g.tgenabled <> 'D'
order by 1, 2, 3;
