"""rlscheck against the lab and against red-team variants (cli/tests/variants/*.sql, applied on the fixed lab).
Every MISSED variant was proven exploitable in PGlite before it became a test; every SAFE one was proven to block
the attack. Run: python -m unittest discover -s cli/tests

Round numbers in the docstrings follow docs/writeup.md. Variant file names and their first-line comments use the
internal numbering, which counted the rules written between rounds 2 and 3 as a round: r2_ = round 2, r4_ = rules
written before round 3, r5_ = round 3, r6_ = rules written before round 4, r7_ = round 4, r8_-r12_ = round 5,
r13_ = round 6 (its files say "red-team round 7"). Unprefixed variants come from rounds 1 and 2; r3_ came from the
real project."""
import csv
import io
import re
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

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
    """Rules written before red-team round 3 (r4_): dynamic SQL, auth.users exposure, hard-coded secrets, SECURITY DEFINER without search_path.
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
    """Bypasses and false alarms found in red-team round 3 by attacking the r4_ rules (scratch PoCs, then these variants).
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
    """Red-team round 4: two agents attacked the caller-chosen-table rule; every case was run in PGlite."""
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
    """Red-team round 5: false alarms and a bad hint, each checked in PGlite."""

    def rows(self, v, words):
        return {(f.severity, f.table) for f in analyze(v) if any(w in f.problem for w in words)}

    def test_writable_value_outside_a_table_slot_is_quiet(self):
        self.assertFalse(self.rows('r9_safe_limit_from_prefs', ['API roles can write']))

    def test_admin_only_registry_is_low(self):
        self.assertEqual(self.rows('r9_registry_admin_only', ['API roles can write']), {('low', 'export_report()')})
        # the definer row names the registry, so a reader knows which list of tables to check
        self.assertEqual(self.rows('r9_registry_admin_only', ['every table named in report_defs']), {('low', 'export_report()')})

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
    """PoC (red-team round 5, PGlite): an invoker policy helper read carol's temporary team_members."""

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



class PolicyCoreRound13(unittest.TestCase):
    """Red-team round 6, policy core: each variant was run in PGlite (safe ones blocked the attack, misses leaked)."""

    @staticmethod
    def core(name):
        return serious([f for f in analyze(name) if 'not in the access matrix' not in f.problem])

    @staticmethod
    def ctx(spec, roles=frozenset({'authenticated'}), table='t', text_ids=False):
        return rlscheck.Ctx(table, spec, set(roles), text_ids)

    def test_safe_variants_stay_quiet(self):
        for name in ('r13_inline_user_roles', 'r13_team_role_in', 'r13_restrictive_owner', 'r13_join_membership',
                     'r13_any_array', 'r13_claims_sub'):
            with self.subTest(name):
                self.assertEqual(self.core(name), set())

    def test_inline_role_table_is_review_and_writable_role_table_is_high(self):  # PC-1
        self.assertIn('user_roles', text(analyze('r13_inline_user_roles'), 'review'))
        self.assertEqual(self.core('r13_inline_user_roles_writable'), {('high', 'user_roles', ('insert',))})
        self.assertIn('Admins manage settings', text(analyze('r13_inline_user_roles_writable'), 'high'))
        # a sub-select that binds the caller but checks no role or flag is still no admin check
        e = rlscheck.norm('(EXISTS ( SELECT 1 FROM profiles p WHERE (p.id = ( SELECT auth.uid() AS uid))))')
        self.assertEqual(rlscheck.check(e, ['admin'], self.ctx({})).severity, 'high')

    def test_role_list_matches_the_allowed_roles(self):  # PC-2
        spec = {'membership_table': 'team_members', 'team_column': 'team_id'}
        e = rlscheck.norm("(EXISTS ( SELECT 1 FROM team_members m WHERE ((m.team_id = t.team_id) AND "
                          "(m.user_id = ( SELECT auth.uid() AS uid)) AND "
                          "(m.role = ANY (ARRAY['owner'::text, 'admin'::text])))))")
        self.assertIsNone(rlscheck.check(e, ['team:owner', 'team:admin'], self.ctx(spec)))
        self.assertEqual(rlscheck.check(e, ['team:owner'], self.ctx(spec)).severity, 'high')

    def test_restrictive_policy_that_enforces_the_matrix_downgrades(self):  # PC-3
        info = text(analyze('r13_restrictive_owner'), 'info')
        self.assertIn('notes: only own rows', info)
        self.assertEqual(self.core('r13_restrictive_wrong_roles'), {('high', 'notes', ('select',))})

    def test_user_metadata_in_restrictive_policy_is_critical(self):  # PC-4
        self.assertEqual(self.core('r13_restrictive_usermeta'),
                         {('critical', 'docs', ('select', 'insert', 'update', 'delete'))})
        self.assertIn('restrictive policy', text(analyze('r13_restrictive_usermeta'), 'critical'))

    def test_any_array_membership_is_judged(self):  # PC-6
        self.assertEqual(self.core('r13_any_array_unbound'), {('high', 'projects', ('select',))})
        self.assertIn("not tied to this row's team", text(analyze('r13_any_array_unbound'), 'high'))
        self.assertNotIn('ARRAY()', ' '.join(f.problem for f in analyze('r13_any_array')))

    def test_text_id_hint_works_for_uuid_columns(self):  # PC-7
        p = rlscheck.check('(owner_id = auth.jwt())', ['owner'], self.ctx({'owner_column': 'owner_id'}, text_ids=True))
        self.assertIn('owner_id = (select auth.uid())', p.hint)
        self.assertIn("owner_id = (select auth.jwt()->>'sub')", p.hint)

    def test_not_null_jwt_or_role_lets_anon_through(self):  # PC-8
        got = [f for f in analyze('r13_jwt_not_null') if f.table == 'feedback' and f.severity == 'high']
        self.assertEqual(len(got), 2)
        self.assertIn('to authenticated', got[0].hint)
        for ok in ('(auth.uid() IS NOT NULL)', "(auth.role() = 'authenticated')"):
            with self.subTest(ok):
                self.assertIsNone(rlscheck.check(ok, ['authenticated'], self.ctx({}, roles={'public'})))


class FunctionsRound13(unittest.TestCase):
    """Red-team round 6, functions: each variant was run in PGlite (misses leaked rows, safe ones blocked the attack)."""

    @staticmethod
    def rows(name, fn=None, words=()):
        return {(f.severity, f.table) for f in analyze(name)
                if f.table.endswith('()') and (fn is None or f.table == fn) and all(w in f.problem for w in words)}

    @classmethod
    def worst(cls, name, fn):
        sev = [s for s, _ in cls.rows(name, fn)]
        return min(sev, key=rlscheck.SEVERITIES.index) if sev else None

    def test_same_name_helper_is_followed(self):  # fn-misses-1
        for fn in ('row_count()', 'table_rows()'):
            with self.subTest(fn):
                self.assertEqual(self.rows('r13_fn_same_name', fn, ['SQL injection']), {('critical', fn)})
        low = text(analyze('r13_fn_same_name'), 'low')
        self.assertIn('reached from /rest/v1/rpc/row_count', low)
        self.assertNotIn('not callable through the API', low)

    def test_reads_through_views_and_invoker_helpers(self):  # fn-misses-2
        for fn in ('latest_notes()', 'notes_by_owner()'):
            with self.subTest(fn):
                self.assertEqual(self.rows('r13_fn_via_view', fn, ['returns data from notes']), {('high', fn)})

    def test_auth_uid_as_default_or_log_is_no_check(self):  # fn-misses-3
        for fn in ('get_notes()', 'export_notes()'):
            with self.subTest(fn):
                got = [f for f in analyze('r13_fn_coalesce_uid') if f.table == fn and f.severity == 'high']
                self.assertEqual(len(got), 1)
                self.assertIn('it has no caller check', got[0].problem)
                self.assertNotIn('signed in', got[0].problem)

    def test_owner_checks_stay_low(self):  # fn-misses-2/3 false-alarm probes
        for fn in ('create_note()', 'my_notes()', 'get_notes2()'):
            with self.subTest(fn):
                self.assertEqual(self.worst('r13_fn_safe_owner_checks', fn), 'low')

    def test_quoted_names_and_search_path_auth(self):  # fn-misses-4
        got = self.rows('r13_fn_quoted_names', words=['returns data from'])
        self.assertEqual(got, {('critical', 'list_emails()'), ('critical', 'all_emails()'),
                               ('high', 'all_notes()'), ('high', 'user_id_by_email()')})

    def test_string_agg_registry(self):  # fn-misses-5
        for v in ('r13_fn_string_agg_writable', 'r13_fn_string_agg_readonly'):
            with self.subTest(v):
                self.assertFalse(self.rows(v, words=['SQL injection']))
        self.assertEqual(self.rows('r13_fn_string_agg_writable', words=['API roles can write']), {('high', 'search_union()')})
        self.assertFalse(self.rows('r13_fn_string_agg_readonly', words=['API roles can write']))
        self.assertEqual(self.rows('r13_fn_stored_filter', words=['SQL injection']), {('critical', 'k_filter()')})

    def test_schema_from_user_metadata_or_header(self):  # fn-misses-6
        for fn in ('tenant_rows()', 'tenant_rows_hdr()'):
            with self.subTest(fn):
                self.assertEqual(self.rows('r13_fn_jwt_schema', fn, ['caller chooses the table']), {('high', fn)})

    def test_array_registry(self):  # fn-misses-7
        for v in ('r13_fn_array_registry', 'r13_fn_array_registry_logged'):
            with self.subTest(v):
                self.assertEqual(self.rows(v, words=['API roles can write']), {('high', 'search_all()')})

    def test_dollar_quotes_and_unnamed_parameters(self):  # fn-misses-8
        for fn in ('count_rows()', 'peek()', 'dump_table()'):
            with self.subTest(fn):
                self.assertEqual(self.rows('r13_fn_dollar_quote', fn, ['caller chooses the table']), {('high', fn)})

    def test_caller_check_inside_a_helper(self):  # FN-1
        for fn in ('admin_list_users()', 'admin_all_notes()', 'my_team_projects()'):
            with self.subTest(fn):
                self.assertEqual(self.worst('r13_fn_helper_guard', fn), 'low')
        self.assertIn('is_admin()', text(analyze('r13_fn_helper_guard'), 'low'))
        self.assertEqual(self.worst('r13_fn_helper_guard_weak', 'meta_admin_notes()'), 'high')
        self.assertEqual(self.worst('r13_fn_helper_guard_weak', 'signed_in_notes()'), 'high')

    def test_quoted_catalog_column_list(self):  # FN-4 (2)
        self.assertFalse(self.rows('r13_fn_catalog_cols', words=['SQL injection']))

    def test_case_folded_allow_list(self):  # FN-5
        self.assertFalse(self.rows('r13_fn_lower_guard', words=['caller chooses the table']))
        self.assertEqual(self.rows('r13_fn_lower_guard_loose', words=['caller chooses the table']), {('high', 'count_rows()')})
        g = rlscheck._parse("if length(p) not in ('#0') then raise exception '#1'; end if;", 'p text')
        self.assertIn('p', g[2])

    def test_caller_table_rpc_has_no_reads_no_table_row(self):  # DOC-5
        self.assertNotIn('reads no table', ' '.join(f.problem for f in analyze('r6_caller_table')))


class PgTempRound13(unittest.TestCase):
    """Red-team round 6, pg_temp and relations: each variant was run in PGlite (misses were shadowed by a temporary
    table, safe ones were not)."""

    @staticmethod
    def pg(name, fn=None):
        return [f for f in analyze(name) if 'pg_temp' in f.problem and (fn is None or f.table == fn)]

    def test_raise_using_and_call_arguments_are_not_tables(self):  # FN-2, FN-3
        self.assertFalse(self.pg('r13_pgtemp_not_tables'))
        self.assertEqual(rlscheck.unqualified_relations('select * from generate_series(1, p_n) g, t2'), ['t2'])

    def test_user_path_hint_keeps_quotes(self):  # FN-7, SP7-7
        for fn in ('my_note_count()', 'p1_is_member()'):
            with self.subTest(fn):
                got = self.pg('r13_pgtemp_user_path', fn)
                self.assertEqual({f.severity for f in got}, {'low'})
                self.assertIn('search_path = "$user", public', got[0].hint)
                self.assertNotIn('= $user', got[0].hint)

    def test_own_temp_table(self):  # FN-7
        got = self.pg('r13_pgtemp_own_temp')
        self.assertEqual({(f.severity, f.table) for f in got}, {('low', 'dedupe_my_notes()')})
        self.assertIn('IF NOT EXISTS', got[0].problem)
        self.assertNotIn('public.staged_notes', got[0].hint)
        self.assertNotIn('public, pg_temp', got[0].hint)

    def test_dotted_guc_and_pg_temp_after_public(self):  # SP7-6
        got = self.pg('r13_pgtemp_guc')
        self.assertEqual({(f.severity, f.table) for f in got}, {('low', 'p5_is_member()')})
        self.assertNotIn('plpgsql', got[0].problem + got[0].hint)

    def test_helper_with_its_own_search_path(self):  # SP7-8
        got = self.pg('r13_pgtemp_helper_path')
        self.assertEqual({(f.severity, f.table) for f in got}, {('low', 'p4_is_member()')})
        self.assertIn('p4_helper', got[0].problem)
        self.assertIn('alter function private.p4_helper(p_team uuid) set search_path = public, pg_temp', got[0].hint)

    def test_policy_helper_matched_by_schema(self):  # FN-8
        self.assertFalse(self.pg('r13_pgtemp_name_clash'))

    def test_constant_names_in_execute(self):  # KL-5
        got = self.pg('r13_pgtemp_dyn_const')
        self.assertEqual({(f.severity, f.table) for f in got},
                         {('low', 'is_member()'), ('low', 'is_member_b()'), ('low', 'my_row_counts()')})
        self.assertIn('notes, posts', ' '.join(f.problem for f in got if f.table == 'my_row_counts()'))


class SecretsRound13(unittest.TestCase):
    """Red-team round 6, secrets: as anon, select prosrc from pg_proc returned each MISS value in PGlite. The SAFE
    variant holds public constants under *_key / *token* names. private.f7 (a literal compared directly to the input)
    is left out on purpose: that literal is the accepted token, so the finding is right."""

    @staticmethod
    def secrets(name):
        return {(f.severity, f.table) for f in analyze(name) if 'in its source' in f.problem
                or 'in a comment' in f.problem}

    def test_webhook_urls_and_json_headers(self):  # SP7-1
        self.assertEqual(self.secrets('r13_secret_in_url_json'),
                         {('high', 'notify_discord()'), ('high', 'notify_tg()'),
                          ('medium', 'call_hook()'), ('medium', 'call_hook2()')})
        self.assertNotIn('Fo7Fo7', ' '.join(f.problem for f in analyze('r13_secret_in_url_json')))
        self.assertTrue(rlscheck.secrets_in("select 'https://x.test/hook?token=" + 'Ab1' * 8 + "'"))
        self.assertTrue(rlscheck.secrets_in("select 'https://hooks.slack.com/services/T0FAKE000/B0FAKE000/" + 'Fa1' * 8 + "'"))

    def test_positional_crypto_key(self):  # SP7-3
        got = [f for f in analyze('r13_secret_crypto_key') if 'in its source' in f.problem]
        self.assertEqual({(f.severity, f.table) for f in got}, {('medium', 'read_ssn()'), ('medium', 'sign_payload()')})
        self.assertIn('pgp_sym_decrypt', ' '.join(f.problem for f in got))

    def test_key_in_comment(self):  # SP7-4
        got = [f for f in analyze('r13_secret_in_comment') if f.table == 'stripe_call()']
        self.assertEqual({f.severity for f in got}, {'high'})
        self.assertIn('in a comment', got[0].problem)

    def test_real_secrets_with_odd_shapes_stay_reported(self):  # SP7-2 / FN-6 controls
        self.assertEqual(self.secrets('r13_secret_shaped_values'),
                         {('medium', f) for f in ('c1_aws()', 'c2_db()', 'c3_smtp()', 'c4_redis()', 'c5_conn()')})

    def test_lookalikes_stay_quiet(self):  # SP7-2, FN-6
        self.assertEqual(serious(analyze('r13_safe_key_lookalikes')), set())


class ExportRound13(TempFiles):
    """Red-team round 6, export: rows for column grants, column types, CHECK constraints, triggers and argument
    defaults. Each MISS was exploited in PGlite and each SAFE one blocked the attack (role change refused, enum or
    CHECK rejected admin_settings). Exports made before these rows keep the old behaviour (RealSupabase)."""

    @staticmethod
    def rows(name, table, words=''):
        return [f for f in analyze(name) if f.table == table and words in f.problem]

    def test_column_grant_on_role(self):  # KL-1
        got = [f for f in self.rows('r13_col_grant_role', 'team_members') if f.severity == 'high']
        self.assertEqual(len(got), 1)
        self.assertIn('including role:', got[0].problem)
        self.assertIn('promote themselves', got[0].problem)
        self.assertNotIn('another team', got[0].problem)
        self.assertNotIn('team_members', {t for _, t, _ in serious(analyze('r13_col_grant_muted'))})

    def test_trigger_lock(self):  # KL-2
        got = self.rows('r13_trigger_lock', 'team_members')
        self.assertEqual({f.severity for f in got}, {'review'})
        self.assertIn('team_members_freeze', got[0].problem)
        partial = [f for f in self.rows('r13_trigger_partial', 'team_members') if f.severity == 'high']
        self.assertEqual(len(partial), 1)
        self.assertIn('including team_id:', partial[0].problem)
        self.assertNotIn('promote', partial[0].problem)
        update_of = [f for f in self.rows('r13_trigger_update_of', 'team_members') if f.severity == 'high']
        self.assertEqual(len(update_of), 1)
        self.assertIn('including role, team_id', update_of[0].problem)

    def test_registry_limited_by_enum_or_check(self):  # KL-3
        for name in ('r13_enum_registry', 'r13_check_registry'):
            with self.subTest(name):
                self.assertFalse(self.rows(name, 'export_report()', 'API roles can write'))
        for name in ('r13_check_length', 'r13_enum_sensitive'):
            with self.subTest(name):
                got = self.rows(name, 'export_report()', 'API roles can write')
                self.assertEqual({f.severity for f in got}, {'high'})
                self.assertNotIn('no column types', got[0].problem)
        self.assertIn('admin_settings', self.rows('r13_enum_sensitive', 'export_report()', 'API roles can write')[0].problem)

    def test_registry_writable_through_column_grant(self):  # KL-4
        got = self.rows('r13_col_grant_registry', 'export_report()', 'API roles can write')
        self.assertEqual({f.severity for f in got}, {'high'})
        self.assertIn('report_defs: suggest', got[0].problem)
        got = self.rows('r13_col_grant_authority', 'user_roles', 'admin access is decided')
        self.assertEqual({f.severity for f in got}, {'high'})

    def test_secret_in_argument_default(self):  # SP7-5
        got = self.rows('r13_arg_default_secret', 'send_mail()')
        self.assertEqual({f.severity for f in got}, {'medium'})
        self.assertIn('argument default', got[0].problem)
        self.assertNotIn('FakeMailKey1234567890', got[0].problem)

    def test_policy_named_like_a_marker_row(self):  # R7-ROB-5
        for name in ('r13_policy_named_rls', 'r13_policy_named_view'):
            with self.subTest(name):
                self.assertIn(('high', 'notes', ('select',)), serious(analyze(name)))
                self.assertFalse([f for f in analyze(name) if 'security_invoker' in f.hint])
                self.assertTrue(rlscheck.load_export(HERE / 'fixtures' / f'{name}.csv').rls['notes'])

    def test_unknown_marker_rows_are_not_policies(self):  # KL-6
        path = self.temp('.csv', 'object,kind,detail,roles,using_expr,check_expr,permissive\n'
                                 'notes,(rls),true,,,,\n'
                                 'notes,(future row),x,,,,\n'
                                 'notes,(rls),SELECT,{anon},true,,PERMISSIVE\n')
        ex = rlscheck.load_export(path)
        self.assertEqual([p.name for p in ex.policies], ['(rls)'])
        self.assertTrue(ex.rls['notes'])


class RobustnessRound13(TempFiles):
    """Red-team round 6, robustness: inputs from ordinary Windows tools or large real projects that crashed the run,
    got the export rejected, or took tens of seconds. In PGlite the MISS variants were exploitable (another user's
    notes, the anon key reading leaky), so rejecting or crashing hid a real hole."""

    def test_report_is_utf8_on_a_cp1252_pipe(self):  # R7-ROB-1
        buf = io.BytesIO()
        pipe = io.TextIOWrapper(buf, encoding='cp1252', newline='')
        with redirect_stdout(pipe), redirect_stderr(io.StringIO()):
            code = rlscheck.main([str(HERE / 'fixtures' / 'r13_vn_policy_name.csv'), str(LAB_MATRIX)])
            pipe.flush()
        self.assertEqual(code, 1)
        self.assertIn('| HIGH | notes | Người dùng xem ghi chú |', buf.getvalue().decode('utf-8'))

    def test_crash_while_rendering_exits_3(self):  # R7-ROB-1: never exit 1 on a crash
        with mock.patch.object(rlscheck, 'render', side_effect=RuntimeError('boom')):
            self.assertEqual(exit_code(HERE / 'fixtures' / 'lab-fixed.csv', LAB_MATRIX, '--fail-on', 'never'), 3)

    def test_large_function_source_is_read(self):  # R7-ROB-2
        rows = (HERE / 'fixtures' / 'lab-vulnerable.csv').read_text(encoding='utf-8')
        big = '"public.big()","(function)","invoker;search_path=","{}","select 1 /*' + 'x' * 200_000 + '*/","integer","f"\n'
        found = rlscheck.analyze(rlscheck.load_export(self.temp('.csv', (rows + big).encode())), rlscheck.load_matrix(LAB_MATRIX))
        self.assertLessEqual(serious(analyze('lab-vulnerable')), serious(found))

    def test_matrix_with_bom(self):  # R7-ROB-3: PowerShell 5.1 Set-Content -Encoding utf8, Notepad "UTF-8 with BOM"
        tables = rlscheck.load_matrix(self.temp('.toml', '\ufeff[tables.notes]\nselect = "anyone"\n'))
        self.assertEqual(tables['notes']['select'], ['anyone'])

    def test_utf16_export(self):  # R7-ROB-4: Windows PowerShell 5.1 "> export.csv" writes UTF-16LE with a BOM
        rows = (HERE / 'fixtures' / 'lab-vulnerable.csv').read_text(encoding='utf-8')
        for content in [rows.encode('utf-16'), '\ufeff'.encode('utf-16-be') + rows.encode('utf-16-be')]:
            with self.subTest(content[:2]):
                found = rlscheck.analyze(rlscheck.load_export(self.temp('.csv', content)), rlscheck.load_matrix(LAB_MATRIX))
                self.assertEqual(serious(found), serious(analyze('lab-vulnerable')))

    def test_many_tainted_variables_stay_fast(self):  # R7-ROB-6: was about 10 s
        start = time.perf_counter()
        got = [f for f in analyze('r13_many_tainted_vars') if f.table == 'big_fn()' and f.severity == 'critical']
        self.assertLess(time.perf_counter() - start, 3)
        self.assertTrue(got)


class EveryVariant(unittest.TestCase):
    """DOC-1/DOC-2: the README promises that every vulnerable variant gives exactly its expected findings at medium
    and above and every safe variant gives none. The rule-focused classes above filter by message, so this class pins
    the whole medium+ set of every variant they do not already pin exactly. A 'not in the access matrix' row stays in
    the set: it is what a user would see. A variant whose first line is "-- SAFE" must give nothing at medium+;
    each one ships a .toml for the tables it adds when the lab matrix does not cover them."""
    EXPECTED = {
        'r10_pgtemp_comma_join': set(),
        'r10_pgtemp_helper': set(),
        'r10_pgtemp_merge_using': {('high', 'prefs', ALL), ('medium', 'prefs', ())},
        'r10_registry_definer_writer': {('high', 'export_report()', ()), ('medium', 'report_defs', ())},
        'r10_registry_loop': {('high', 'search_everything()', ()), ('medium', 'search_sources', ())},
        'r10_registry_select_into': {('high', 'run_report()', ()), ('medium', 'report_defs', ()), ('medium', 'report_runs', ())},
        'r10_registry_view': {('high', 'export_report()', ()), ('medium', 'report_defs', ())},
        'r11_pgtemp_invoker_no_set': set(),
        'r11_pgtemp_invoker_policy_helper': set(),
        'r12_pgtemp_execute_string': set(),
        'r12_pgtemp_execute_variable': set(),
        'r13_any_array_unbound': {('high', 'projects', ('select',))},
        'r13_arg_default_secret': {('medium', 'send_mail()', ())},
        'r13_check_length': {('high', 'export_report()', ()), ('medium', 'report_defs', ())},
        'r13_col_grant_authority': {('high', 'user_roles', ('insert',))},
        'r13_col_grant_registry': {('high', 'export_report()', ()), ('medium', 'report_defs', ())},
        'r13_col_grant_role': {('high', 'team_members', ('update',))},
        'r13_enum_sensitive': {('high', 'export_report()', ()), ('medium', 'report_defs', ())},
        'r13_fn_array_registry': {('high', 'search_all()', ()), ('medium', 'search_sources', ())},
        'r13_fn_array_registry_logged': {('high', 'search_all()', ()), ('medium', 'search_log', ()), ('medium', 'search_sources', ())},
        'r13_fn_coalesce_uid': {('high', 'export_notes()', ()), ('high', 'get_notes()', ()), ('medium', 'rpc_log', ())},
        'r13_fn_dollar_quote': {('high', 'count_rows()', ()), ('high', 'dump_table()', ()), ('high', 'peek()', ())},
        'r13_fn_helper_guard_weak': {('high', 'meta_admin_notes()', ()), ('high', 'signed_in_notes()', ())},
        'r14_fn_nested_signed_in_only': {('high', 'rename_any_project()', ()), ('high', 'rename_any_project_and_touch()', ())},
        'r14_fn_http_no_check': {('high', 'delete_file()', ()), ('medium', 'ping_webhook()', ())},
        'r14_nomatrix_true_writes': {('medium', 'guestbook', ()), ('medium', 'members', ())},  # with the lab matrix: not in it
        'r16_nomatrix_true_writes_hidden': {('medium', t, ()) for t in ('board', 'jobs', 'sessions')},  # not in the lab matrix
        'r15_nomatrix_open_reads': {("medium", t, ()) for t in ('api_keys', 'contacts', 'invites', 'listings', 'people', 'staff')},  # not in the lab matrix
        'r13_fn_helper_log': {('high', 'all_notes_logged()', ()), ('high', 'all_notes_uid()', ()), ('medium', 'rpc_log', ())},
        'r13_fn_jwt_schema': {('high', 'tenant_rows()', ()), ('high', 'tenant_rows_hdr()', ())},
        'r13_fn_lower_guard_loose': {('high', 'count_rows()', ())},
        'r13_fn_quoted_names': {('critical', 'all_emails()', ()), ('critical', 'list_emails()', ()), ('high', 'all_notes()', ()), ('high', 'user_id_by_email()', ())},
        'r13_fn_same_name': {('critical', 'row_count()', ()), ('critical', 'table_rows()', ())},
        'r13_fn_stored_filter': {('critical', 'k_filter()', ()), ('medium', 'saved_filters', ())},
        'r13_fn_string_agg_writable': {('high', 'search_union()', ()), ('medium', 'search_sources', ())},
        'r13_fn_via_view': {('high', 'latest_notes()', ()), ('high', 'notes_by_owner()', ())},
        'r13_inline_user_roles_writable': {('high', 'user_roles', ('insert',))},
        'r13_jwt_not_null': {('high', 'feedback', ('select',))},
        'r13_many_tainted_vars': {('critical', 'big_fn()', ())},
        'r13_pgtemp_dyn_const': set(),
        'r13_pgtemp_helper_path': set(),
        'r13_pgtemp_own_temp': set(),
        'r13_pgtemp_user_path': set(),
        'r13_policy_named_rls': {('high', 'notes', ('select',))},
        'r13_policy_named_view': {('high', 'notes', ('select',))},
        'r13_restrictive_usermeta': {('critical', 'docs', ALL)},
        'r13_restrictive_wrong_roles': {('high', 'notes', ('select',))},
        'r13_secret_crypto_key': {('medium', 'read_ssn()', ()), ('medium', 'sign_payload()', ())},
        'r13_secret_in_comment': {('high', 'stripe_call()', ())},
        'r13_secret_in_url_json': {('high', 'notify_discord()', ()), ('high', 'notify_tg()', ()), ('medium', 'call_hook()', ()), ('medium', 'call_hook2()', ())},
        'r13_secret_shaped_values': {('medium', 'c1_aws()', ()), ('medium', 'c2_db()', ()), ('medium', 'c3_smtp()', ()), ('medium', 'c4_redis()', ()), ('medium', 'c5_conn()', ())},
        'r13_trigger_partial': {('high', 'team_members', ('update',))},
        'r13_trigger_update_of': {('high', 'team_members', ('update',))},
        'r13_vn_policy_name': {('high', 'notes', ('select',))},
        'r5_auth_identities': {('critical', 'get_linked_accounts()', ())},
        'r5_comment_apostrophe': {('critical', 'search_my_notes()', ())},
        'r5_definer_trigger': {('critical', 'count_tag()', ()), ('medium', 'note_tags', ())},
        'r5_if_else_assign': {('critical', 'list_notes_sorted()', ())},
        'r5_policy_secret': {('high', 'ingest_events', ('insert',)), ('medium', 'ingest_events', ())},
        'r5_secret_shapes': {('high', 'control_api_key()', ()), ('high', 'embed_request()', ()), ('high', 'resend_headers()', ()), ('high', 'verify_stripe()', ())},
        'r5_signed_in_guard': {('critical', 'get_all_users()', ())},
        'r5_wrapper_helper': {('critical', 'filter_my_notes()', ())},
        'r6_caller_table': {('high', 'export_table()', ()), ('high', 'first_row()', ()), ('high', 'table_rows()', ())},
        'r7_any_guard': {('high', 'public_table_rows()', ())},
        'r7_array_loop': {('high', 'rows_of()', ()), ('high', 'table_counts()', ())},
        'r7_blocklist': {('high', 'table_dump()', ())},
        'r7_case_sort': {('high', 'latest_rows()', ())},
        'r7_caught_shapes': {('high', 'h_del()', ()), ('high', 'h_init()', ()), ('high', 'h_json()', ()), ('high', 'h_ns()', ()), ('high', 'h_over()', ()), ('high', 'h_pos()', ()), ('high', 'h_trunc()', ()), ('high', 'h_wrap()', ()), ('high', 'private_count()', ())},
        'r7_concat_shapes': {('high', 'list_rows()', ()), ('high', 'list_rows2()', ())},
        'r7_empty_check': {('high', 'table_export()', ())},
        'r7_partition_name': {('high', 'events', ALL), ('high', 'h_partition_name()', ()), ('medium', 'events', ())},
        'r7_positional': {('high', 'read_table_pos()', ())},
        'r7_query_to_xml': {('high', 'row_count()', ()), ('high', 'table_xml()', ())},
        'r7_schema_guarded_only': {('high', 'read_table()', ())},
        'r7_select_into': {('high', 'table_head()', ())},
        'r7_sql_in_variable': {('high', 'count_rows()', ()), ('high', 'peek_table()', ())},
        'r7_table_injection': {('critical', 'row_count()', ())},
        'r7_tenant_search_path': {('high', 'tenant_users()', ()), ('high', 'tenant_users2()', ())},
        'r7_two_hop': {('high', 'table_sample()', ())},
        'r8_registry_writable': {('high', 'export_report()', ()), ('medium', 'report_defs', ())},
        'r8_search_path_pgtemp': set(),
        'r9_hint_extensions': set(),
        'r9_registry_admin_only': {('medium', 'report_defs', ())},
        'r9_registry_owner_scoped': {('high', 'export_mine()', ()), ('medium', 'my_reports', ())},
    }

    @staticmethod
    def variants():
        return {p.stem: p.read_text(encoding='utf-8').startswith('-- SAFE') for p in (HERE / 'variants').glob('*.sql')}

    def test_every_variant_is_pinned(self):
        pinned = set(self.EXPECTED) | set(MissedByV1.EXPECTED) | set(MissedByV2.EXPECTED) | set(DatabaseRules.EXPECTED)
        unpinned = {n for n, safe in self.variants().items() if not safe} - pinned
        self.assertEqual(unpinned, set(), 'add the exact medium+ set of each new variant to EveryVariant.EXPECTED')
        self.assertEqual(set(self.EXPECTED) - set(self.variants()), set())

    def test_vulnerable_variants_exact(self):
        for name, expected in self.EXPECTED.items():
            with self.subTest(name):
                self.assertEqual(serious(analyze(name)), expected)

    def test_safe_variants_report_nothing_at_medium_or_above(self):
        for name in sorted(n for n, safe in self.variants().items() if safe):
            with self.subTest(name):
                self.assertEqual(serious(analyze(name)), set())


class NoMatrix(unittest.TestCase):
    """--no-matrix (real-world evaluation): only the rules that do not need the matrix run."""

    def run_cli(self, *argv):
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            code = rlscheck.main([str(a) for a in argv])
        return code, out.getvalue()

    def test_matrix_free_rules_still_report(self):
        found = rlscheck.analyze(rlscheck.load_export(HERE / 'fixtures' / 'lab-vulnerable.csv'), {}, matrix=False)
        problems = ' '.join(f.problem for f in found)
        self.assertNotIn('not in the access matrix', problems)
        self.assertIn('user_metadata', problems)  # a matrix-free rule from the lab
        self.assertTrue(any(f.severity == 'critical' for f in found))

    def test_cli_flag(self):
        code, out = self.run_cli(HERE / 'fixtures' / 'lab-fixed.csv', '--no-matrix', '--fail-on', 'never')
        self.assertEqual(code, 0)
        self.assertIn('- Matrix: none', out)
        self.assertNotIn('not in the access matrix', out)

    def test_always_true_write_policies(self):  # real-world eval: splinter's rls_policy_always_true
        found = rlscheck.analyze(rlscheck.load_export(HERE / 'fixtures' / 'r14_nomatrix_true_writes.csv'), {}, matrix=False)
        got = {(f.severity, f.table, f.policy) for f in found if 'always true' in f.problem}
        self.assertEqual(got, {('medium', 'members', 'update members'), ('high', 'guestbook', 'anyone writes'),
                               ('low', 'guestbook', 'sign'), ('low', 'waitlist', 'waitlist: anyone can sign up')})

    def test_always_true_writes_only_reach_readable_rows(self):  # third sample: select policies apply to filtered writes
        found = rlscheck.analyze(rlscheck.load_export(HERE / 'fixtures' / 'r16_nomatrix_true_writes_hidden.csv'), {}, matrix=False)
        got = {(f.severity, f.table, f.policy) for f in found if 'always true' in f.problem}
        self.assertEqual(got, {('low', 'sessions', 'anyone updates'), ('low', 'sessions', 'anyone deletes'),
                               ('low', 'jobs', 'workers update'), ('medium', 'board', 'anyone edits'),
                               ('low', 'waitlist', 'waitlist: anyone can sign up')})
        low = next(f for f in found if f.policy == 'anyone updates')
        self.assertIn('select', low.problem)

    def test_open_reads_of_sensitive_columns(self):  # hold-out eval: the most common miss
        found = rlscheck.analyze(rlscheck.load_export(HERE / 'fixtures' / 'r15_nomatrix_open_reads.csv'), {}, matrix=False)
        got = {(f.severity, f.table, f.policy) for f in found if 'readable' in f.problem}
        self.assertEqual(got, {('high', 'api_keys', 'read keys'), ('medium', 'people', 'public profiles'),
                               ('low', 'staff', 'staff directory')})
        keys = next(f for f in found if f.table == 'api_keys' and 'readable' in f.problem)
        self.assertIn('short_token', keys.problem)
        self.assertIn('token', keys.problem)

    def test_matrix_or_flag_is_required(self):
        self.assertEqual(exit_code(HERE / 'fixtures' / 'lab-fixed.csv'), 2)
        self.assertEqual(exit_code(HERE / 'fixtures' / 'lab-fixed.csv', LAB_MATRIX, '--no-matrix'), 2)


class RealWorldRound14(unittest.TestCase):
    """False alarms and a miss found by running --no-matrix on open-source Supabase projects (docs/eval-plan.md)."""

    def worst(self, variant, table):
        sev = [f.severity for f in analyze(variant) if f.table == table]
        return min(sev, key=rlscheck.SEVERITIES.index) if sev else None

    def test_membership_helper_after_signed_in_guard(self):
        self.assertEqual(self.worst('r14_fn_nested_member_check', 'rename_project()'), 'low')

    def test_check_in_a_called_definer_rpc(self):
        self.assertEqual(self.worst('r14_fn_nested_member_check', 'rename_project_and_touch()'), 'low')

    def test_demo_service_key_is_low(self):
        got = [f for f in analyze('r14_demo_service_key') if 'JWT' in f.problem]
        self.assertEqual([f.severity for f in got], ['low'])
        self.assertIn('supabase-demo', got[0].problem)

    def test_http_call_without_caller_check(self):
        got = [f for f in analyze('r14_fn_http_no_check') if f.table == 'delete_file()' and f.severity == 'high']
        self.assertIn('HTTP', got[0].problem)
