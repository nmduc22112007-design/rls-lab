"""rlscheck against the lab and against red-team variants (cli/tests/variants/*.sql, applied on the fixed lab).
Every MISSED variant was proven exploitable in PGlite before it became a test; every SAFE one was proven to block
the attack. Run: python -m unittest discover -s cli/tests"""
import csv
import io
import re
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import rlscheck  # noqa: E402

HERE = Path(__file__).resolve().parent
LAB_MATRIX = HERE.parents[1] / 'audit' / 'access-matrix.toml'
ALL = ('select', 'insert', 'update', 'delete')


def analyze(name):
    matrix = HERE / 'variants' / f'{name}.toml'
    return rlscheck.analyze(rlscheck.load_export(HERE / 'fixtures' / f'{name}.csv'),
                            rlscheck.load_matrix(matrix if matrix.exists() else LAB_MATRIX))


def serious(findings):
    """(severity, table, commands) for everything at medium or above."""
    return {(f.severity, f.table, tuple(f.commands)) for f in findings
            if rlscheck.SEVERITIES.index(f.severity) <= rlscheck.SEVERITIES.index('medium')}


def text(findings, severity):
    return ' '.join(f.problem for f in findings if f.severity == severity)


def exit_code(*argv):
    with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
        return rlscheck.main([str(a) for a in argv])


class TempFiles(unittest.TestCase):
    def temp(self, suffix, content):
        f = tempfile.NamedTemporaryFile('wb', suffix=suffix, delete=False)
        f.write(content.encode('utf-8') if isinstance(content, str) else content)
        f.close()
        self.addCleanup(Path(f.name).unlink)
        return f.name


class VulnerableLab(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.findings = analyze('lab-vulnerable')

    def test_finds_exactly_the_six_manual_audit_bugs(self):
        self.assertEqual(serious(self.findings), {
            ('critical', 'admin_settings', ALL),    # BUG-5 user_metadata
            ('high', 'notes', ALL),                 # BUG-1 role instead of owner
            ('high', 'projects', ('select',)),      # BUG-2 membership not tied to team
            ('high', 'team_members', ('insert',)),  # BUG-3 self-join
            ('high', 'waitlist', ALL),              # BUG-6 RLS off
            ('high', 'posts', ('delete',)),         # BUG-4 delete not owner-bound
        })

    def test_explains_the_root_cause(self):
        by_table = {f.table: f.problem for f in self.findings if f.severity in ('critical', 'high')}
        self.assertIn('only checks that the caller is signed in', by_table['notes'])
        self.assertIn("not tied to this row's team", by_table['projects'])
        self.assertIn('user_metadata', by_table['admin_settings'])

    def test_flags_rls_blind_grants_and_sequences(self):
        low = text(self.findings, 'low')
        self.assertIn('TRUNCATE', low)
        self.assertIn('waitlist_id_seq', low)

    def test_exit_code_fails_build(self):
        self.assertEqual(exit_code(HERE / 'fixtures' / 'lab-vulnerable.csv', LAB_MATRIX), 1)


class FixedLab(unittest.TestCase):
    def test_nothing_at_medium_or_above(self):
        self.assertEqual(serious(analyze('lab-fixed')), set())

    def test_only_known_leftover_is_maintain_and_default_execute(self):
        low = text(analyze('lab-fixed'), 'low')
        self.assertIn('MAINTAIN', low)
        self.assertNotIn('TRUNCATE', low)
        self.assertNotIn('waitlist_id_seq', low)

    def test_exit_code_passes(self):
        self.assertEqual(exit_code(HERE / 'fixtures' / 'lab-fixed.csv', LAB_MATRIX), 0)
        self.assertEqual(exit_code(HERE / 'fixtures' / 'lab-fixed.csv', LAB_MATRIX, '--fail-on', 'low'), 1)


class SequenceUsage(unittest.TestCase):
    """Following the sequence hint (revoke select, update; keep USAGE) must clear the finding."""
    def test_usage_alone_is_not_reported(self):
        grants = [('seq_a', 'anon', {'USAGE'}), ('(default S)', 'authenticated', {'USAGE'})]
        self.assertEqual(rlscheck.grant_findings(grants), [])

    def test_select_update_still_reported(self):
        out = rlscheck.grant_findings([('seq_a', 'anon', {'SELECT', 'UPDATE', 'USAGE'})])
        self.assertIn('SELECT,UPDATE on seq_a', out[0].problem)


class RealSupabase(unittest.TestCase):
    """Exports taken on 2026-12-10 from a real Supabase project (Postgres 17.12, "grant API access to new tables"
    on) after the lab migration, then after fix.sql. They must read exactly like the PGlite fixtures."""
    def load(self, name):
        return rlscheck.load_export(HERE / 'real' / f'supabase-{name}.csv')

    def test_same_findings_as_pglite(self):
        matrix = rlscheck.load_matrix(LAB_MATRIX)
        for name in ('vulnerable', 'fixed'):
            with self.subTest(name):
                real = rlscheck.analyze(self.load(name), matrix)
                lab = rlscheck.analyze(rlscheck.load_export(HERE / 'fixtures' / f'lab-{name}.csv'), matrix)
                self.assertEqual([(f.severity, f.table, f.policy, f.commands, f.problem) for f in real],
                                 [(f.severity, f.table, f.policy, f.commands, f.problem) for f in lab])

    def test_exit_codes(self):
        self.assertEqual(exit_code(HERE / 'real' / 'supabase-vulnerable.csv', LAB_MATRIX), 1)
        self.assertEqual(exit_code(HERE / 'real' / 'supabase-fixed.csv', LAB_MATRIX), 0)


class MissedByV1(unittest.TestCase):
    """Round-1 red-team: exploitable variants the first version reported as clean (or too low). Exact match: no extra noise."""
    EXPECTED = {
        'view_definer': {('high', 'project_overview', ('select',))},
        'rpc_definer': {('high', 'get_team_projects()', ())},
        'or_admin_usermeta': {('critical', 'notes', ALL)},
        'open_to_anon': {('high', 'profiles', ('select',)), ('high', 'notes', ('select',))},
        'or_public_write': {('high', 'notes', ('select', 'update', 'delete'))},
        'or_self_join': {('high', 'team_members', ('insert',))},
        'member_self_update': {('high', 'team_members', ('update',))},
        'other_table_owner': {('high', 'notes', ('select',))},
        'role_on_new_row': {('high', 'team_members', ('insert',))},
        'delete_any': {('high', 'posts', ('delete',)), ('high', 'notes', ('delete',))},
    }

    def test_each_variant(self):
        for name, expected in self.EXPECTED.items():
            with self.subTest(name):
                self.assertEqual(serious(analyze(name)), expected)

    def test_messages_name_the_real_cause(self):
        self.assertIn('inside is_admin()', text(analyze('or_admin_usermeta'), 'critical'))
        anon = text(analyze('open_to_anon'), 'high')
        self.assertIn('anon key, no login', anon)
        self.assertIn('even without logging in', anon)
        self.assertIn('OR branch `is_public`', text(analyze('or_public_write'), 'high'))
        self.assertIn('OR branch `user_id = auth.uid()`', text(analyze('or_self_join'), 'high'))
        self.assertIn("caller's own membership role", text(analyze('role_on_new_row'), 'high'))
        self.assertIn('including role, team_id', text(analyze('member_self_update'), 'high'))


class MissedByV2(unittest.TestCase):
    """Round-2 red-team: exploitable variants the rewritten rules still missed. Exact match, no extra noise."""
    EXPECTED = {
        'r2_profile_role': {('high', 'profiles', ('insert',)), ('high', 'profiles', ('update',))},
        'r2_signup_trigger': {('critical', 'handle_new_user()', ())},
        'r2_rpc_json': {('high', 'get_setting()', ()), ('high', 'get_team_projects_json()', ())},
        'r2_rpc_set_role': {('critical', 'set_account_type()', ())},
        'r2_or_in_subselect': {('high', 'projects', ('select',))},
        'r2_case_when': {('high', 'notes', ('select', 'update', 'delete'))},
        'r2_invoker_view_definer_fn': {('high', 'project_list', ('select',))},
        'r2_nested_usermeta': {('critical', 'admin_settings', ALL)},
        'r2_partitioned': {('high', 'activity', ALL)},
        'r3_rls_off_no_grants': {('high', 'staff_notes', ('select',))},  # audit_log: no grants -> low only
    }

    def test_each_variant(self):
        for name, expected in self.EXPECTED.items():
            with self.subTest(name):
                self.assertEqual(serious(analyze(name)), expected)

    def test_taint_follows_nested_calls(self):
        self.assertIn('inside get_my_role()', text(analyze('r2_nested_usermeta'), 'critical'))


class DatabaseRules(unittest.TestCase):
    """Round 4: dynamic SQL, auth.users exposure, hard-coded secrets, SECURITY DEFINER without search_path.
    Exploits proven in PGlite: search_notes() leaked alice's notes to mallory; anon read every email through
    user_directory and resolved emails to ids through find_user()."""
    EXPECTED = {
        'r4_dynamic_sql': {('critical', 'search_notes()', ()), ('medium', 'count_rows()', ())},
        'r4_auth_users': {('critical', 'user_directory', ('select',)), ('high', 'find_user()', ())},
        'r4_secret_in_function': {('high', 'admin_headers()', ()), ('medium', 'mail_config()', ())},
        'r4_definer_no_search_path': set(),  # low only
    }
    SAFE = ['r4_safe_dynamic_sql', 'r4_safe_auth_users', 'r4_safe_public_key']

    def test_each_variant(self):
        for name, expected in self.EXPECTED.items():
            with self.subTest(name):
                self.assertEqual(serious(analyze(name)), expected)

    def test_safe_variants(self):
        for name in self.SAFE:
            with self.subTest(name):
                self.assertEqual(serious(analyze(name)), set())

    def test_dynamic_sql_message(self):
        high = text(analyze('r4_dynamic_sql'), 'critical')
        self.assertIn('SQL injection', high)
        self.assertIn("format('%I.%I')", ' '.join(f.hint for f in analyze('r4_dynamic_sql')))

    def test_secret_is_never_printed(self):
        findings = analyze('r4_secret_in_function')
        out = ' '.join(f.problem + f.hint for f in findings)
        self.assertIn('service_role', out)
        self.assertNotIn('ZmFrZS1zaWduYXR1cmUtZm9yLXRlc3Rz', out)
        self.assertNotIn('3f9c2a7b8e1d4c6a9b0e2f4d6a8c1e3b', out)

    def test_known_key_formats(self):
        # built at runtime so no key-shaped literal sits in the repo (push protection, secret scanners)
        for key in ('sk_' + 'live_' + 'a1B2' * 6, 'sb_' + 'secret_' + 'x9Y8' * 6, 'AKIA' + 'Q' * 16,
                    'ghp_' + 'z' * 36, '-----BEGIN ' + 'PRIVATE KEY-----'):
            with self.subTest(key[:6]):
                self.assertTrue(rlscheck.secrets_in(f"select '{key}'"), key[:6])
        for public in ('sb_publishable_abc123def456', 'sk_' + 'test_' + 'a1B2' * 6):
            with self.subTest(public[:6]):
                self.assertFalse([s for s in rlscheck.secrets_in(f"select '{public}'") if s[0] != 'low'], public[:6])

    def test_definer_without_search_path_is_low(self):
        low = text(analyze('r4_definer_no_search_path'), 'low')
        self.assertIn('is_alpha_owner()', ' '.join(f.table for f in analyze('r4_definer_no_search_path')))
        self.assertIn('search_path', low)

    def test_old_exports_without_function_config_stay_quiet(self):
        # exports made before the SET-options suffix existed ('definer', no ';') must not report every definer function
        old = re.sub(r'"(definer|invoker);[^"]*"', r'"\1"',
                     (HERE / 'fixtures' / 'r4_definer_no_search_path.csv').read_text(encoding='utf-8'))
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / 'old.csv'
            path.write_text(old, encoding='utf-8')
            findings = rlscheck.analyze(rlscheck.load_export(path), rlscheck.load_matrix(LAB_MATRIX))
        self.assertNotIn('search_path', ' '.join(f.problem for f in findings))


class RedTeamRound4(unittest.TestCase):
    """Bypasses and false alarms found by attacking the round-4 rules (scratch PoCs, then these variants).
    Tables the variants add are outside the lab matrix; that medium finding is an older rule, so it is left out."""
    MISSES = {
        'r5_comment_apostrophe': {('critical', 'search_my_notes()', ())},     # apostrophe in a -- comment
        'r5_if_else_assign': {('critical', 'list_notes_sorted()', ())},       # unsafe branch assigned first
        'r5_wrapper_helper': {('critical', 'filter_my_notes()', ())},         # RPC -> private helper with EXECUTE
        'r5_definer_trigger': {('critical', 'count_tag()', ())},              # definer trigger splices NEW
        'r5_signed_in_guard': {('critical', 'get_all_users()', ())},      # "auth.uid() is null" is not a filter
        'r5_auth_identities': {('critical', 'get_linked_accounts()', ())},
        'r5_secret_shapes': {('high', 'embed_request()', ()), ('high', 'resend_headers()', ()),
                             ('high', 'verify_stripe()', ()), ('high', 'control_api_key()', ())},
        'r5_policy_secret': {('high', 'ingest_events', ('insert',))},
    }
    SAFE = ['r5_safe_comment', 'r5_safe_const_var', 'r5_safe_incremental', 'r5_safe_int_params', 'r5_safe_me_view',
            'r5_safe_misc', 'r5_safe_regclass', 'r5_safe_search_path', 'r5_safe_secret_lookalikes',
            'r5_safe_wrapped_quote']

    @staticmethod
    def new_rules(findings):
        return serious([f for f in findings if 'not in the access matrix' not in f.problem])

    def test_misses_are_caught(self):
        for name, expected in self.MISSES.items():
            with self.subTest(name):
                self.assertEqual(self.new_rules(analyze(name)), expected)

    def test_lookalikes_stay_quiet(self):
        for name in self.SAFE:
            with self.subTest(name):
                self.assertEqual(self.new_rules(analyze(name)), set())

    def test_helper_points_to_its_rpc(self):
        low = text(analyze('r5_wrapper_helper'), 'low')
        self.assertIn('/rest/v1/rpc/filter_my_notes', low)

    def test_dynamic_sql_edge_cases(self):
        cases = {  # body -> spliced pieces expected (empty: safe)
            "begin execute format('select %s', quote_literal(a) || p_b); end": 1,  # prefix match no longer passes
            "begin execute 'x' || coalesce(quote_literal(p), 'NULL'); end": 0,
            "begin execute format('select %s', p::regclass); end": 0,
            "begin execute 'select ' || p; end": 1,
            "declare q text := 'select ' || p; begin execute q; end": 1,  # DECLARE initializer is followed
        }
        for body, n in cases.items():
            with self.subTest(body):
                self.assertEqual(len(rlscheck.dynamic_sql(body, 'p text, a text, p_b text')), n)
        self.assertEqual(rlscheck.dynamic_sql("begin execute 'limit ' || p; end", 'p integer'), [])

    def test_more_key_formats(self):
        for key in ('sk-' + 'proj-' + 'a1B2' * 6, 'whsec_' + 'q9Z' * 8, 're_' + 'Xy7' * 8,
                    'SG.' + 'ab12' * 5 + '.' + 'cd34' * 5):
            with self.subTest(key[:6]):
                self.assertTrue([s for s in rlscheck.secrets_in(f"select '{key}'") if s[0] == 'high'], key[:6])
        self.assertTrue(rlscheck.secrets_in("declare openai_key text := '" + 'a1B2' * 6 + "';"))
        for quiet in ("auth_url => 'https://example.test/oauth2/v1/authorize'",
                      "token_id := 'd7bed83c-44a0-4a4f-925f-efc384ea1e50';", "secret_name := 'resend_api_key_prod2';"):
            with self.subTest(quiet):
                self.assertFalse(rlscheck.secrets_in(quiet))


class Hints(unittest.TestCase):
    """Hints red-team round 2 applied in PGlite and found broken."""
    def hint(self, name, table):
        return ' '.join(f.hint for f in analyze(name) if f.table == table)

    def test_helper_called_by_policies_is_moved_not_revoked(self):
        h = self.hint('helper_functions', 'is_member_of()')
        self.assertIn('alter function public.is_member_of(_team_id uuid) set schema private', h)
        self.assertNotIn('revoke execute on function', h)

    def test_unused_rpc_revoke_names_the_signature(self):
        self.assertIn('revoke execute on function public.get_team_projects(p_team_id uuid)',
                      self.hint('rpc_definer', 'get_team_projects()'))

    def test_membership_table_hint_avoids_recursion(self):
        self.assertIn('private.my_team_ids()', self.hint('or_self_join', 'team_members'))

    def test_sequence_hint_keeps_usage(self):
        h = self.hint('lab-vulnerable', '(schema)')
        self.assertIn('revoke select, update on all sequences', h)
        self.assertIn('alter default privileges revoke execute on functions from public', h)


class SafePatterns(unittest.TestCase):
    """Correct policies the first version flagged HIGH. Function-based ones must surface as REVIEW, not as bugs."""
    SAFE = ['team_in_forms', 'owner_forms', 'helper_functions', 'owner_or_admin', 'admin_forms', 'odd_names',
            'service_role_only', 'r2_safe_starter', 'r2_safe_service_role', 'r2_safe_text_owner', 'r2_safe_org_helper']

    def test_nothing_at_medium_or_above(self):
        for name in self.SAFE:
            with self.subTest(name):
                self.assertEqual(serious(analyze(name)), set())

    def test_helpers_are_listed_for_review(self):
        review = {(f.table, f.policy) for f in analyze('helper_functions') if f.severity == 'review'}
        self.assertEqual(review, {('projects', 'projects: team members read'), ('teams', 'teams: members read'),
                                  ('team_members', 'team_members: owners add members')})
        self.assertIn('has_role()', text(analyze('admin_forms'), 'review'))


class BadInput(TempFiles):
    def test_matrix_errors_are_rejected(self):
        for bad in ['[tables.notes]\nselect = "owners"\n',          # unknown expectation
                    '[tables.notes]\nselect = "owner"\n',           # owner without owner_column
                    '[tables.notes]\nselct = "anyone"\n',           # typo must not silently mean "none"
                    '[tables]\nnotes = "owner"\n',                  # not a section
                    '[tables.notes]\nowner_column = 1\nselect = "owner"\n',
                    '[tables.notes]\nselect = []\n',
                    '[tables.notes]\nselect = true\n']:
            with self.subTest(bad), self.assertRaises(rlscheck.InputError):
                rlscheck.load_matrix(self.temp('.toml', bad))

    def test_lists_and_defaults(self):
        tables = rlscheck.load_matrix(self.temp('.toml', '[tables.notes]\nowner_column = "owner_id"\n'
                                                         'select = ["owner", "admin"]\n'
                                                         '[tables."public.waitlist"]\ninsert = "anyone"\n'))
        self.assertEqual(tables['notes']['select'], ['owner', 'admin'])
        self.assertEqual(tables['notes']['delete'], ['none'])
        self.assertIn('waitlist', tables)

    def test_export_errors_exit_2(self):
        header = 'object,kind,detail,roles,using_expr,check_expr,permissive\n'
        for content in ['a,b\n1,2\n', header, 'object,kind,café\n'.encode('cp1252')]:
            with self.subTest(content):
                self.assertEqual(exit_code(self.temp('.csv', content), LAB_MATRIX), 2)

    def test_semicolon_csv_with_bom_is_read(self):
        rows = (HERE / 'fixtures' / 'lab-vulnerable.csv').read_text(encoding='utf-8')
        out = io.StringIO()
        csv.writer(out, delimiter=';').writerows(csv.reader(io.StringIO(rows)))
        found = rlscheck.analyze(rlscheck.load_export(self.temp('.csv', '﻿' + out.getvalue())),
                                 rlscheck.load_matrix(LAB_MATRIX))
        self.assertEqual(serious(found), serious(analyze('lab-vulnerable')))


class Expressions(unittest.TestCase):
    def test_split_top_ignores_nested_and_quoted(self):
        self.assertEqual(rlscheck.split_top("((a = 1) OR (b = 'x OR y'))", 'OR'), ['a = 1', "b = 'x OR y'"])
        self.assertEqual(rlscheck.split_top('(EXISTS ( SELECT 1 WHERE (a OR b)))', 'OR'),
                         ['EXISTS ( SELECT 1 WHERE (a OR b))'])

    def test_norm_equivalent_spellings(self):
        for raw in ['(owner_id = ( SELECT auth.uid() AS uid))', '(owner_id IN ( SELECT auth.uid() AS uid))',
                    "(( SELECT (auth.jwt() ->> 'sub'::text)) = (owner_id)::text)",
                    '((auth.uid())::text = (owner_id)::text)']:
            with self.subTest(raw):
                self.assertRegex(rlscheck.norm(raw), r'owner_id = auth\.uid\(\)|auth\.uid\(\) = owner_id')


if __name__ == '__main__':
    unittest.main()


class CallerChosenTable(unittest.TestCase):
    """Quoting a table name stops injection, not the choice of table. PoC in PGlite: mallory cannot select
    auth.users, but table_rows('auth.users') counted 4 rows, export_table('auth', 'users') returned 4 emails,
    and first_row('admin_settings') read the admin-only table past its RLS."""

    def test_definer_rpcs_that_take_a_table_name(self):
        self.assertEqual(serious(analyze('r6_caller_table')),
                         {('high', 'table_rows()', ()), ('high', 'export_table()', ()), ('high', 'first_row()', ())})

    def test_allow_list_column_and_invoker_stay_quiet(self):
        self.assertEqual(serious(analyze('r6_safe_caller_table')), set())

    def test_message_names_the_parameter_and_the_fix(self):
        high = text(analyze('r6_caller_table'), 'high')
        self.assertIn('p_table', high)
        self.assertIn('auth.users', high)
        self.assertIn('allow-list', ' '.join(f.hint for f in analyze('r6_caller_table')))

    def test_injection_with_owner_rights_is_critical(self):
        self.assertIn("owner's rights", text(analyze('r4_dynamic_sql'), 'critical'))


class CallerChosenTableRedTeam(unittest.TestCase):
    """Round 5: two agents attacked the caller-chosen-table rule; every case was run in PGlite."""
    MISSES = {
        'r7_sql_in_variable': {'count_rows()', 'peek_table()'},        # query built in a variable first
        'r7_empty_check': {'table_export()'},                          # p = '' is validation, not a list
        'r7_blocklist': {'table_dump()'},                              # deny-list (in (...) then raise)
        'r7_any_guard': {'public_table_rows()'},                       # "list" read from pg_tables
        'r7_case_sort': {'latest_rows()'},                             # case p when ... picks a page size
        'r7_schema_guarded_only': {'read_table()'},                    # schema checked, table free
        'r7_positional': {'read_table_pos()'},                         # %1$I.%2$I
        'r7_array_loop': {'table_counts()', 'rows_of()'},              # foreach / for r in select
        'r7_select_into': {'table_head()'},
        'r7_two_hop': {'table_sample()'},
        'r7_concat_shapes': {'list_rows()', 'list_rows2()'},           # concat(), format('%I') after FROM
        'r7_tenant_search_path': {'tenant_users()', 'tenant_users2()'},
        'r7_query_to_xml': {'row_count()', 'table_xml()'},             # dynamic SQL without EXECUTE
        'r7_partition_name': {'h_partition_name()'},
        'r7_caught_shapes': {'h_json()', 'h_pos()', 'h_init()', 'h_ns()', 'h_del()', 'h_trunc()', 'private_count()',
                             'h_wrap()', 'h_over()'},
    }
    SAFE = ['r7_safe_case_map', 'r7_safe_enum', 'r7_safe_extract', 'r7_safe_held', 'r7_safe_lookup',
            'r7_safe_regex_partition', 'r7_safe_sortdir']

    @staticmethod
    def picked(findings):
        return {f.table for f in findings if f.problem.startswith(('caller chooses', 'SQL injection'))
                and rlscheck.SEVERITIES.index(f.severity) <= rlscheck.SEVERITIES.index('medium')}

    def test_misses_are_caught(self):
        for name, expected in self.MISSES.items():
            with self.subTest(name):
                self.assertEqual(self.picked(analyze(name)), expected)

    def test_guards_and_columns_stay_quiet(self):
        for name in self.SAFE:
            with self.subTest(name):
                self.assertEqual(self.picked(analyze(name)), set())

    def test_table_slot_injection_hint_asks_for_an_allow_list(self):
        (f,) = [f for f in analyze('r7_table_injection') if f.problem.startswith('SQL injection')]
        self.assertEqual(f.severity, 'critical')
        self.assertIn('allow-list', f.hint)
        self.assertNotIn('%s only with p::regclass', f.hint)


class LastTwoGaps(unittest.TestCase):
    """PoC in PGlite: mallory inserted 'admin_settings' into the writable registry and export_report() returned its
    secret rows; carol created a temporary team_members and is_member() let her read team Alpha's project."""

    def test_writable_registry_allow_list_is_high(self):
        found = [f for f in analyze('r8_registry_writable') if 'API roles can write' in f.problem]
        self.assertEqual({(f.severity, f.table) for f in found}, {('high', 'export_report()')})
        self.assertIn('report_defs: suggest', found[0].problem)

    def test_read_only_registry_stays_quiet(self):
        self.assertFalse([f for f in analyze('r7_safe_lookup') if 'API roles can write' in f.problem])

    def test_search_path_without_pg_temp_is_low(self):
        low = [f for f in analyze('r8_search_path_pgtemp') if 'pg_temp' in f.problem]
        self.assertEqual({(f.severity, f.table) for f in low}, {('low', 'is_member()')})
        self.assertIn('team_members', low[0].problem)

    def test_pg_temp_last_or_qualified_names_stay_quiet(self):
        self.assertFalse([f for f in analyze('r8_safe_search_path_pgtemp') if 'pg_temp' in f.problem])
        self.assertFalse([f for f in analyze('r5_safe_search_path') if 'pg_temp' in f.problem])


class LastTwoGapsRedTeam(unittest.TestCase):
    """Round 6: false alarms and a bad hint, each checked in PGlite."""

    def rows(self, v, words):
        return {(f.severity, f.table) for f in analyze(v) if any(w in f.problem for w in words)}

    def test_writable_value_outside_a_table_slot_is_quiet(self):
        self.assertFalse(self.rows('r9_safe_limit_from_prefs', ['API roles can write']))

    def test_admin_only_registry_is_low(self):
        self.assertEqual(self.rows('r9_registry_admin_only', ['API roles can write']), {('low', 'export_report()')})

    def test_owner_scoped_registry_is_still_high(self):
        self.assertEqual(self.rows('r9_registry_owner_scoped', ['API roles can write']), {('high', 'export_mine()')})

    def test_row_locks_cursors_and_cte_columns_are_not_tables(self):
        self.assertFalse(self.rows('r9_pgtemp_lookalikes', ['pg_temp']))

    def test_hint_keeps_extensions_in_the_path(self):
        f = [f for f in analyze('r9_hint_extensions') if 'pg_temp' in f.problem]
        self.assertEqual(len(f), 1)
        self.assertIn('search_path = public, extensions, pg_temp', f[0].hint)

    MISSES = {'r10_registry_select_into': ('high', 'run_report()', 'API roles can write'),
              'r10_registry_definer_writer': ('high', 'export_report()', 'API roles can write'),
              'r10_registry_view': ('high', 'export_report()', 'API roles can write'),
              'r10_registry_loop': ('high', 'search_everything()', 'API roles can write'),
              'r10_pgtemp_comma_join': ('low', 'is_member()', 'pg_temp'),
              'r10_pgtemp_helper': ('low', None, 'pg_temp'),
              'r10_pgtemp_merge_using': ('low', None, 'pg_temp')}

    def test_round_six_misses_are_caught(self):
        for v, (sev, table, word) in self.MISSES.items():
            with self.subTest(v):
                got = {(f.severity, f.table) for f in analyze(v) if word in f.problem}
                self.assertTrue(got, v)
                self.assertEqual({s for s, _ in got}, {sev})
                if table:
                    self.assertIn(table, {t for _, t in got})


class InvokerPolicyHelpers(unittest.TestCase):
    """PoC (red-team round 6, PGlite): an invoker policy helper read carol's temporary team_members."""

    def test_invoker_policy_helper_is_low(self):
        for v in ('r11_pgtemp_invoker_policy_helper', 'r11_pgtemp_invoker_no_set'):
            with self.subTest(v):
                got = [f for f in analyze(v) if 'pg_temp' in f.problem]
                self.assertEqual({(f.severity, f.table) for f in got}, {('low', 'is_member()')})
                self.assertIn('policy', got[0].problem)

    def test_qualified_or_unused_invoker_functions_stay_quiet(self):
        self.assertFalse([f for f in analyze('r11_safe_invoker_helpers') if 'pg_temp' in f.problem])


class ExecuteStrings(unittest.TestCase):
    """PoC (PGlite): a temporary team_members changed what is_member() saw through EXECUTE text."""

    def test_unqualified_table_in_execute_text_is_low(self):
        for v in ('r12_pgtemp_execute_string', 'r12_pgtemp_execute_variable'):
            with self.subTest(v):
                got = [f for f in analyze(v) if 'pg_temp' in f.problem]
                self.assertEqual({(f.severity, f.table) for f in got}, {('low', 'is_member()')})
                self.assertIn('team_members', got[0].problem)

    def test_qualified_execute_text_stays_quiet(self):
        self.assertFalse([f for f in analyze('r12_safe_execute_strings') if 'pg_temp' in f.problem])

