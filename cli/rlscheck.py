#!/usr/bin/env python3
"""rlscheck: static screener for Supabase RLS policies, checked against an intended access matrix.

A screening aid for a human reviewer, not a complete audit: it matches policy text, it does not
evaluate who can actually read or write each row. Every finding needs checking, and a clean result
does not prove a project safe (it cannot see Storage, Edge Functions or client code; measured
precision and recall are in docs/eval-results.md).

Read-only by design: it never connects to a database. Inputs:
  1. the CSV produced by audit/export-policies.sql (the project owner runs it and sends the file);
  2. an access matrix in TOML (see audit/access-matrix.toml).
It reports where policies, RLS state, grants, views and SECURITY DEFINER functions disagree with the matrix.

Usage:  python rlscheck.py EXPORT.csv MATRIX.toml [--fail-on critical|high|medium|low|review|never]
Exit:   0 = nothing at or above --fail-on (default: high), 1 = findings, 2 = bad input, 3 = internal error.
"""
from __future__ import annotations

import argparse
import base64
import csv
import io
import json
import re
import sys
import traceback
from dataclasses import dataclass, field
from typing import NamedTuple

try:
    import tomllib
except ModuleNotFoundError:  # Python < 3.11
    print('rlscheck: needs Python 3.11 or newer (tomllib)', file=sys.stderr)
    sys.exit(2)

SEVERITIES = ('critical', 'high', 'medium', 'low', 'review', 'info')
COMMANDS = ('select', 'insert', 'update', 'delete')
API_ROLES = {'anon', 'authenticated', 'public'}
ANON_ROLES = {'anon', 'public'}
RLS_BLIND_PRIVS = {'TRUNCATE', 'TRIGGER', 'REFERENCES', 'MAINTAIN'}  # privileges RLS never filters
EXPECTATIONS = {'none', 'anyone', 'authenticated', 'owner', 'team', 'admin', 'custom'}
COLUMN_KEYS = {'owner_column', 'team_column', 'membership_table', 'membership_team_column',
               'membership_user_column', 'membership_role_column'}
SPEC_KEYS = set(COMMANDS) | COLUMN_KEYS
EXPORT_COLUMNS = {'object', 'kind', 'detail', 'roles', 'using_expr', 'check_expr', 'permissive'}
UID = r'auth\.uid\(\)'
AUTH_REF = re.compile(r'auth\.(?:uid|jwt|role)\(\)', re.I)
USER_META = re.compile(r'user_meta_?data', re.I)  # user_metadata in the JWT, raw_user_meta_data in auth.users
APP_META = re.compile(r'app_meta_?data', re.I)
SIGNED_IN_ONLY = re.compile(rf"auth\.role\(\) = 'authenticated'|{UID} IS NOT NULL", re.I)
# auth.* references the anon key passes too: its JWT is not null and carries role anon, only sub is missing
ANON_PASSES = re.compile(rf"\(?auth\.(?:jwt\(\)|role\(\)|jwt\(\) ->> 'role')\)? IS NOT NULL|{UID} IS NULL"
                         r"|\(?auth\.(?:role\(\)|jwt\(\) ->> 'role')\)? (?:= 'anon'|= ANY \(ARRAY\[[^\]]*'anon')", re.I)
JWT_CLAIM = re.compile(r"auth\.jwt\(\) ->>? '(\w+)'")
USER_SET_CLAIMS = {'email', 'phone'}  # changeable by the user (with confirmation, if enabled)
NON_ADMIN_CLAIMS = {'sub', 'role', 'aud', 'iss', 'exp', 'iat', 'aal', 'amr', 'session_id', 'is_anonymous'}
BUILTINS = {'coalesce', 'nullif', 'lower', 'upper', 'length', 'array_length', 'cardinality', 'now',
            'current_setting', 'split_part', 'foldername', 'filename', 'extension', 'jsonb_array_elements_text',
            'array', 'row', 'greatest', 'least'}  # ARRAY( and ROW( are constructors, not calls
NOT_ALIAS = r'(?:WHERE|JOIN|ON|LEFT|RIGHT|INNER|FULL|CROSS|GROUP|ORDER|LIMIT|UNION|HAVING|WINDOW)\b'
SERVICE_ONLY = re.compile(r"^(?:auth\.role\(\)|\(?auth\.jwt\(\) ->> 'role'\)?) = 'service_role'$")
WRITES = re.compile(r'\b(?:insert\s+into|update\s+[\w."]+\s+set|delete\s+from)\b', re.I)
NOT_COVERED = ('Not covered: schemas other than public (for example storage.objects policies of Storage '
               'buckets), Edge Functions, and client code.')


class InputError(Exception):
    pass


@dataclass
class Policy:
    table: str
    name: str
    cmd: str  # all | select | insert | update | delete
    roles: set
    using: str | None
    check: str | None
    permissive: bool


@dataclass
class Function:
    schema: str
    name: str
    args: str
    definer: bool
    executors: set
    body: str
    returns: str
    kind: str = 'f'  # f function, p procedure
    config: str | None = None  # SET options (search_path=...); None = export predates this column

    @property
    def sig(self):
        return f'{qi(self.schema)}.{qi(self.name)}({self.args})'


@dataclass
class Export:
    policies: list
    rls: dict       # table -> RLS enabled
    grants: list    # (object, grantee, {privileges})
    functions: dict  # bare name -> [Function] (overloads share a name)
    views: dict     # name -> (invoker | definer | materialized, {roles that can select}, definition)
    # rows added to export-policies.sql later; older exports leave them empty
    arg_lists: dict = field(default_factory=dict)   # "(function)" object -> arguments with their DEFAULT values
    columns: dict = field(default_factory=dict)     # (table, column) -> (type, enum labels, domain CHECKs)
    checks: dict = field(default_factory=dict)      # table -> [CHECK definitions]
    col_grants: list = field(default_factory=list)  # (table, column, grantee, {privileges})
    triggers: dict = field(default_factory=dict)    # table -> [(name, definition, schema.function)]
    has_columns: bool = False  # the export has "(column)" rows, so a missing enum/CHECK means there is none


@dataclass
class Finding:
    severity: str
    table: str
    policy: str
    commands: list
    problem: str
    hint: str = ''


class Problem(NamedTuple):
    text: str
    hint: str = ''
    severity: str = 'high'


class Ctx(NamedTuple):
    table: str
    spec: dict
    roles: set
    text_ids: bool  # owner compared through auth.jwt()->>'sub' (third-party auth with text ids)


# ---------------------------------------------------------------- input

def strip_public(name):
    return name[len('public.'):] if name.startswith('public.') else name


def parse_roles(text):
    return {r.strip('"') for r in (text or '').strip('{}').split(',') if r}


def load_export(path):
    """Parse the export CSV."""
    try:
        with open(path, 'rb') as f:
            raw = f.read()
        # utf-8-sig: exports saved on Windows / by spreadsheet tools often start with a BOM;
        # Windows PowerShell 5.1 "> export.csv" and Excel "Unicode Text" write UTF-16 with a BOM
        text = raw.decode('utf-16' if raw[:2] in (b'\xff\xfe', b'\xfe\xff') else 'utf-8-sig')
    except OSError as e:
        raise InputError(f'cannot read export {path}: {e}') from e
    except UnicodeDecodeError as e:
        raise InputError(f'{path}: not UTF-8 text; download the result again as CSV (UTF-8)') from e
    header = text.split('\n', 1)[0]
    delimiter = max(',;\t', key=header.count)  # spreadsheet tools in some locales save with ; or tabs
    ex = Export([], {}, [], {}, {})
    csv.field_size_limit(2**31 - 1)  # prosrc / view text has no 128 KiB cap; sys.maxsize overflows a C long on Windows
    try:
        reader = csv.DictReader(io.StringIO(text, newline=''), delimiter=delimiter)
        missing = EXPORT_COLUMNS - set(reader.fieldnames or [])
        if missing:
            raise InputError(f'{path}: missing columns {sorted(missing)}; '
                             'was it produced by export-policies.sql?')
        for row in reader:
            obj, kind, detail = row['object'] or '', row['kind'] or '', row['detail'] or ''
            # only pg_policies rows fill permissive with PERMISSIVE/RESTRICTIVE: a policy may be named "(rls)"
            if (row['permissive'] or '').upper() in ('PERMISSIVE', 'RESTRICTIVE') \
                    or not (kind.startswith('(') and kind.endswith(')')):
                ex.policies.append(Policy(
                    table=obj, name=kind, cmd=detail.lower(), roles=parse_roles(row['roles']),
                    using=row['using_expr'] or None, check=row['check_expr'] or None,
                    permissive=(row['permissive'] or 'PERMISSIVE').upper() == 'PERMISSIVE'))
            elif kind == '(rls)':
                ex.rls[obj] = detail.strip().lower() in ('true', 't')
            elif kind.startswith('(grant ') and kind.endswith(')'):
                ex.grants.append((obj, kind[len('(grant '):-1], {p for p in detail.split(',') if p}))
            elif kind == '(function)':
                head, _, args = obj.partition('(')
                schema, _, name = head.rpartition('.')
                mode, sep, config = detail.partition(';')
                ex.functions.setdefault(name, []).append(Function(
                    schema or 'public', name, args.removesuffix(')'), mode == 'definer', parse_roles(row['roles']),
                    row['using_expr'] or '', row['check_expr'] or '', row['permissive'] or 'f',
                    config if sep else None))
            elif kind == '(view)':
                ex.views[obj] = (detail, parse_roles(row['roles']), row['using_expr'] or '')
            elif kind == '(function args)':
                ex.arg_lists[obj] = detail
            elif kind == '(column)':
                ex.has_columns = True
                ex.columns[(obj, detail)] = (row['using_expr'] or '', row['check_expr'] or '', row['permissive'] or '')
            elif kind == '(check)':
                ex.checks.setdefault(obj, []).append(row['using_expr'] or '')
            elif kind.startswith('(column grant ') and kind.endswith(')'):
                ex.col_grants.append((obj, detail, kind[len('(column grant '):-1],
                                      {p for p in (row['using_expr'] or '').split(',') if p}))
            elif kind == '(trigger)':
                ex.triggers.setdefault(obj, []).append((detail, row['using_expr'] or '', row['check_expr'] or ''))
            # any other "(...)" row is a kind a newer export added: skip it, never read it as a policy
    except csv.Error as e:
        raise InputError(f'{path}: malformed CSV: {e}') from e
    if not ex.rls:
        raise InputError(f'{path}: no tables in the export (no "(rls)" rows); '
                         'is it the complete result of export-policies.sql?')
    return ex


def load_matrix(path):
    """Parse and validate the TOML access matrix. Each command becomes a list of allowed expectations."""
    try:
        with open(path, 'rb') as f:
            data = tomllib.loads(f.read().decode('utf-8-sig'))  # Notepad / PowerShell 5.1 save UTF-8 with a BOM
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as e:
        raise InputError(f'cannot read matrix {path}: {e}') from e
    tables = data.get('tables')
    if not isinstance(tables, dict) or not tables:
        raise InputError(f'{path}: no [tables.<name>] sections')
    out = {}
    for t, spec in tables.items():
        if not isinstance(spec, dict):
            raise InputError(f'{path}: tables.{t} must be a section of settings')
        if unknown := set(spec) - SPEC_KEYS:
            raise InputError(f'{path}: tables.{t} has unknown key(s) {sorted(unknown)}; allowed: {sorted(SPEC_KEYS)}')
        for k in COLUMN_KEYS & set(spec):
            if not isinstance(spec[k], str) or not spec[k]:
                raise InputError(f'{path}: tables.{t}.{k} must be a non-empty string')
        spec = dict(spec)
        if 'membership_table' in spec:
            spec['membership_table'] = strip_public(spec['membership_table'])
        for cmd in COMMANDS:
            wants = spec.get(cmd, 'none')
            wants = wants if isinstance(wants, list) else [wants]
            for want in wants:
                base, _, role = str(want).partition(':')
                if not isinstance(want, str) or base not in EXPECTATIONS or (role and base != 'team'):
                    raise InputError(f'{path}: tables.{t}.{cmd} = {want!r} must be one of '
                                     f'{sorted(EXPECTATIONS)}, team:<role>, or a list of them')
                if base == 'owner' and 'owner_column' not in spec:
                    raise InputError(f'{path}: tables.{t} uses "owner" but has no owner_column')
                if base == 'team' and not {'team_column', 'membership_table'} <= spec.keys():
                    raise InputError(f'{path}: tables.{t} uses "team" but lacks team_column or membership_table')
            if not wants:
                raise InputError(f'{path}: tables.{t}.{cmd} is an empty list')
            spec[cmd] = wants
        out[strip_public(t)] = spec
    return out


# ---------------------------------------------------------------- expression text

def norm(expr):
    """Canonical form of Postgres-deparsed policy text, so equivalent spellings compare equal."""
    e = re.sub(r'\s+', ' ', expr).replace('"', '')  # identifier quotes: "userId" -> userId
    e = re.sub(r'(?<![\w.])public\.', '', e)
    e = e.replace("(auth.jwt() ->> 'sub'::text)", 'auth.uid()').replace("auth.jwt() ->> 'sub'::text", 'auth.uid()')
    # what auth.uid() itself reads: the PostgREST claims setting (and the older per-claim setting)
    e = re.sub(r"(\()?\(current_setting\('request\.jwt\.claims'(?:::text)?(?:, (?:true|false))?\)\)::jsonb? "
               r"->> 'sub'(?:::text)?(?(1)\))", 'auth.uid()', e)
    e = re.sub(r"current_setting\('request\.jwt\.claim\.sub'(?:::text)?(?:, (?:true|false))?\)", 'auth.uid()', e)
    prev = None
    while e != prev:  # the rewrites feed each other: ( SELECT (auth.uid())::text AS uid)
        prev = e
        e = re.sub(r'\( ?SELECT (auth\.\w+\(\))(?: AS \w+)? ?\)', r'\1', e)  # initPlan: (select auth.uid())
        e = re.sub(r'\(((?:\w+\.)?\w+(?:\(\))?)\)::\w+', r'\1', e)  # (owner_id)::text, (auth.uid())::text
        e = re.sub(r"('[^']*')::\w+(?:\[\])?", r'\1', e)  # 'admin'::text, '{a}'::text[] (not ARRAY['a'::text]'s ])
    e = re.sub(rf' IN {UID}', ' = auth.uid()', e)  # owner_id IN (select auth.uid())
    while (i := e.find(' = ANY (ARRAY( SELECT ')) >= 0:  # x = any(array(select ...)) is x in (select ...)
        k = i + len(' = ANY (ARRAY')
        end = _match_end(e[k:])
        if end < 0 or e[k + end + 1:k + end + 2] != ')':
            break
        e = e[:i] + ' IN ' + e[k:k + end + 1] + e[k + end + 2:]
    return e


def _match_end(e):
    """Index of the parenthesis closing the one at e[0], skipping quoted literals; -1 if none."""
    depth, quoted = 0, False
    for i, ch in enumerate(e):
        if ch == "'":
            quoted = not quoted
        elif not quoted and ch in '()':
            depth += 1 if ch == '(' else -1
            if depth == 0:
                return i
    return -1


def strip_outer(e):
    e = e.strip()
    while e.startswith('(') and _match_end(e) == len(e) - 1:
        e = e[1:-1].strip()
    return e


def split_top(e, op):
    """Split at OR / AND that are not inside parentheses or literals (deparse writes them upper-case)."""
    e, sep = strip_outer(e), f' {op} '
    parts, depth, quoted, start, i = [], 0, False, 0, 0
    while i < len(e):
        ch = e[i]
        if ch == "'":
            quoted = not quoted
        elif not quoted:
            if ch in '()':
                depth += 1 if ch == '(' else -1
            elif depth == 0 and e.startswith(sep, i):
                parts.append(e[start:i])
                i += len(sep)
                start = i
                continue
        i += 1
    parts.append(e[start:])
    return [strip_outer(p) for p in parts]


def subqueries(e):
    """(start, text) of every '( SELECT ... )' in e."""
    out = []
    for m in re.finditer(r'\( SELECT ', e):
        end = _match_end(e[m.start():])
        if end > 0:
            out.append((m.start(), e[m.start():m.start() + end + 1]))
    return out


def user_calls(e):
    """Names of functions called in e that are neither auth.* nor common built-ins."""
    return [name for _, name in qualified_calls(e)]


def qualified_calls(e):
    """(schema or '', name) of the calls user_calls() reports."""
    return [(schema, name) for schema, name in re.findall(r'(?<![\w.])(?:(\w+)\.)?(\w+)\(', e)
            if schema != 'auth' and name.lower() not in BUILTINS]


def own_col(name, table):
    """Regex for a column of the row being checked: bare, or qualified with the policy's own table."""
    n, t = re.escape(name), re.escape(table)
    return rf'(?<![\w.]){t}\.{n}(?![\w(])|(?<![\w.]){n}(?![\w.(])'


def qi(name):
    """Quote an identifier for SQL hints when Postgres would otherwise fold or reject it."""
    return name if re.fullmatch(r'[a-z_][a-z0-9_]*', name) else '"' + name.replace('"', '""') + '"'


def short(text, n=70):
    return text if len(text) <= n else text[:n - 3] + '...'


# ---------------------------------------------------------------- policy checks

def applicable(p, cmd):
    """Expressions Postgres evaluates for cmd under policy p, or None if p does not cover cmd."""
    if p.cmd not in ('all', cmd):
        return None
    check = p.check if p.check is not None else p.using  # no WITH CHECK: Postgres reuses USING
    if cmd in ('select', 'delete'):
        return [p.using]
    if cmd == 'insert':
        return [check]
    return [p.using, check]


def team_problem(e, ctx, role, roles=frozenset()):
    """roles: every team role the matrix allows for this command, so role in ('owner', 'admin') can pass."""
    s, t = ctx.spec, ctx.table
    m, tc = s['membership_table'], s['team_column']
    mt = s.get('membership_team_column', 'team_id')
    mu = s.get('membership_user_column', 'user_id')
    mr = s.get('membership_role_column', 'role')
    want_role = f" and m.{qi(mr)} = '{role}'" if role else ''
    hint = (f'Use: exists (select 1 from {qi(m)} m where m.{qi(mt)} = {qi(t)}.{qi(tc)} '
            f'and m.{qi(mu)} = (select auth.uid()){want_role})')
    if t == m:  # a policy on the membership table that reads it again recurses ("infinite recursion detected")
        hint = (f'Read memberships through a SECURITY DEFINER helper in a non-exposed schema, e.g. '
                f'create function private.my_team_ids() returns setof uuid language sql stable security definer '
                f"set search_path = '' as $$ select {qi(mt)} from public.{qi(m)} where {qi(mu)} = (select auth.uid())"
                f"{' and ' + qi(mr) + ' = ' + repr(role) if role else ''} $$; then: {qi(tc)} in (select private.my_team_ids())")
    row_team = own_col(tc, t)
    best = 0  # 1: membership table read, 2: + caller bound, 3: + this row's team bound
    for start, sub in subqueries(e):
        before = e[:start]
        for found in re.finditer(rf'(?:FROM \(*|JOIN ){re.escape(m)}(?: (?!{NOT_ALIAS})(\w+))?(?![\w.])', sub):
            a = found.group(1) or m  # the alias this sub-select gives the membership table
            col = lambda c: rf'(?<![\w.]){re.escape(a)}\.{re.escape(c)}(?![\w(])'  # noqa: E731
            uid = (re.search(rf'{col(mu)} = {UID}|{UID} = {col(mu)}', sub)
                   or (before.endswith('auth.uid() IN ') and sub.startswith(f'( SELECT {a}.{mu} FROM')))
            team = (re.search(rf'{col(mt)} = (?:{row_team})|(?:{row_team}) = {col(mt)}', sub)
                    or (re.search(rf'(?:{row_team}) IN $', before) and sub.startswith(f'( SELECT {a}.{mt} FROM')))
            listed = re.search(rf"{col(mr)} = ANY \(ARRAY\[([^\]]*)\]\)", sub)
            has_role = (not role or any(re.search(rf"{col(mr)} = '{re.escape(r)}'", sub) for r in roles | {role})
                        or (listed and set(re.findall(r"'([^']*)'", listed.group(1))) <= roles | {role}))
            if uid and team and has_role:
                where = sub[sub.find(' WHERE ') + len(' WHERE '):-1] if ' WHERE ' in sub else ''
                for b in split_top(where, 'OR') if ' OR ' in where else []:  # every OR branch must stay bound
                    if not ((uid is True or re.search(rf'{col(mu)} = {UID}|{UID} = {col(mu)}', b))
                            and (team is True or re.search(rf'{col(mt)} = (?:{row_team})|(?:{row_team}) = {col(mt)}', b))):
                        return Problem(f'OR inside the membership sub-select: branch `{short(b)}` is not bound to '
                                       f"the caller and this row's team", hint)
                return None
            best = max(best, 1 + bool(uid) + bool(uid and team))
    if best == 0:
        return Problem(f'no membership check against {m}', hint)
    if best == 1:
        return Problem(f'membership check does not compare {m}.{mu} with auth.uid()', hint)
    if best == 2:
        return Problem(f"membership is not tied to this row's team ({t}.{tc}): membership in ANY team passes", hint)
    return Problem(f"does not require the caller's own membership role '{role}' "
                   f'(a role check on another row, e.g. the new row, does not count)', hint)


def admin_tables(e):
    """Tables a sub-select in e reads to decide admin: it binds a column to auth.uid() and checks a role or flag."""
    out = set()
    for _, sub in subqueries(e):
        found = re.match(rf'\( SELECT .*? FROM \(*(\w+)(?: (?!{NOT_ALIAS})(\w+))?(?![\w.(])', sub)
        if not found or ' WHERE ' not in sub:
            continue
        a = re.escape(found.group(2) or found.group(1))
        terms = split_top(sub[sub.find(' WHERE ') + len(' WHERE '):-1], 'AND')
        bound = any(re.fullmatch(rf'(?:{a}\.)?\w+ = {UID}|{UID} = (?:{a}\.)?\w+', t) for t in terms)
        flag = any(re.fullmatch(rf"(?:{a}\.)?\w+(?: = (?:'[^']*'|true)| = ANY \(ARRAY\[[^\]]*\]\))?", t)
                   for t in terms if 'auth.' not in t)
        if bound and flag:
            out.add(found.group(1))
    return out


def admin_problem(e):
    hint = "Use: ((select auth.jwt()) -> 'app_metadata' ->> 'role') = 'admin'"
    if USER_META.search(e) or APP_META.search(e):
        return None  # user_metadata is reported once per policy as CRITICAL
    claims = set(JWT_CLAIM.findall(e))
    if claims - USER_SET_CLAIMS - NON_ADMIN_CLAIMS:
        return None  # custom claim from a server-side access token hook
    if claims & USER_SET_CLAIMS:
        return Problem('admin is decided by the email/phone claim: safe only if users can never get that '
                       'address unconfirmed (email confirmation on, no open sign-up on the domain)', hint, 'medium')
    if tables := sorted(admin_tables(e)):
        return Problem(f'admin is decided by reading table {tables[0]}: check by hand that only admins pass and that '
                       f'users cannot write {tables[0]} (a write policy on it is reported separately)', '', 'review')
    return Problem('does not check an admin flag from app_metadata or a server-set JWT claim', hint)


def atom(e, want, ctx, team_roles=frozenset()):
    """None if the AND/OR-free expression e enforces expectation want, else a Problem."""
    base, _, role = want.partition(':')
    anon = bool(ctx.roles & ANON_ROLES)
    if base in ('anyone', 'custom'):
        return None
    if base == 'none':
        return Problem('grants this command, but the matrix says clients must not',
                       'Drop the policy, or restrict it to service_role.')
    if base == 'authenticated':
        if not anon or AUTH_REF.search(ANON_PASSES.sub(' ', e)):
            return None
        problem = Problem('anonymous callers (anon key, no login) pass this policy; the matrix allows signed-in users only',
                          'Add "to authenticated" to the policy.')
    elif base == 'owner':
        col = ctx.spec['owner_column']
        if re.search(rf'(?:{own_col(col, ctx.table)}) = {UID}|{UID} = (?:{own_col(col, ctx.table)})', e):
            return None
        if anon and not AUTH_REF.search(e):
            why = ' (anyone passes, even without logging in)'
        elif SIGNED_IN_ONLY.search(e) or not AUTH_REF.search(e):
            why = ' (it only checks that the caller is signed in)'
        else:
            why = ''
        hint = (f"Use: {qi(col)} = (select auth.uid()) (text column: {qi(col)} = (select auth.jwt()->>'sub'))"
                if ctx.text_ids else
                f'Use: {qi(col)} = (select auth.uid()) (text column: {qi(col)} = (select auth.uid()::text))')
        problem = Problem(f'rows are not tied to {col} = auth.uid(){why}', hint)
    elif base == 'team':
        if (problem := team_problem(e, ctx, role, team_roles)) is None:
            return None
    else:  # admin
        if (problem := admin_problem(e)) is None:
            return None
    if fns := user_calls(e):
        return Problem(f'access is decided inside {fns[0]}(), which rlscheck does not judge: check by hand that it '
                       f'allows only "{want}" access to this row and reads only data users cannot write', '', 'review')
    return problem


def check(e, wants, ctx):
    """None if expression e enforces at least one of the allowed expectations, else a Problem."""
    if SERVICE_ONLY.match(strip_outer(e)):
        return None  # no anon/user JWT carries role service_role, and service_role bypasses RLS anyway
    branches = split_top(e, 'OR')
    if len(branches) > 1:  # any branch lets a row through, so every branch must hold
        for b in branches:
            if p := check(b, wants, ctx):
                return p._replace(text=f'OR branch `{short(b)}`: {p.text}')
        return None
    terms = split_top(e, 'AND')
    if len(terms) > 1 and any(check(t, wants, ctx) is None for t in terms):
        return None  # AND only narrows: one sufficient term is enough
    if re.search(r'\b(?:THEN|ELSE) true\b', e) and not {'anyone', 'authenticated', 'custom'} & set(wants):
        return Problem('a CASE branch returns true without any check, so every row in that branch passes',
                       'Make every CASE result carry the check, or rewrite the CASE as AND/OR conditions.')
    team_roles = frozenset(w.partition(':')[2] for w in wants if w.startswith('team:'))
    problems = [atom(e, w, ctx, team_roles) for w in wants]
    if any(p is None for p in problems):
        return None
    return max(problems, key=lambda p: SEVERITIES.index(p.severity))  # least severe reading


# ---------------------------------------------------------------- findings

def _grouped(pairs):
    """{(privs, grantee): {objects}} -> 'PRIVS on a, b (anon, authenticated); ...' grouped by privs+objects."""
    by_target = {}
    for (privs, grantee), objs in pairs.items():
        by_target.setdefault((privs, tuple(sorted(objs))), set()).add(grantee)
    return '; '.join(f"{privs} on {', '.join(objs)} ({', '.join(sorted(who))})"
                     for (privs, objs), who in sorted(by_target.items()))


def grant_findings(grants):
    blind, seqs, defaults = {}, {}, []
    for obj, grantee, privs in grants:
        if grantee not in API_ROLES:
            continue
        if obj.startswith('(default '):
            kind = obj[len('(default '):-1]  # r = tables, S = sequences, f = functions
            # sequences: USAGE is what serial/bigserial inserts need (nextval), so only SELECT/UPDATE count
            bad = {'r': privs & RLS_BLIND_PRIVS, 'S': privs - {'USAGE'}, 'f': privs}.get(kind, set())
            if bad:
                what = {'r': 'tables', 'S': 'sequences', 'f': 'functions'}[kind]
                defaults.append(f"future {what} -> {grantee}: {','.join(sorted(bad))}")
        elif 'USAGE' in privs:  # only sequences carry USAGE in this export
            if bad := privs - {'USAGE'}:  # the hint keeps USAGE, so it must not keep the finding alive
                seqs.setdefault((','.join(sorted(bad)), grantee), set()).add(obj)
        elif bad := privs & RLS_BLIND_PRIVS:
            blind.setdefault((','.join(sorted(bad)), grantee), set()).add(obj)
    out = []
    if blind:
        privs = sorted({p for key in blind for p in key[0].split(',')})
        out.append(Finding('low', '(schema)', '-', [],
                           'API roles hold table privileges that row-level security never filters: ' + _grouped(blind),
                           f"revoke {', '.join(p.lower() for p in privs)} on all tables in schema public "
                           'from anon, authenticated; (MAINTAIN exists only on Postgres 17+)'))
    if seqs:
        out.append(Finding('low', '(schema)', '-', [],
                           'API roles can read or set sequences directly (row-count leak, setval breaks inserts): ' + _grouped(seqs),
                           'revoke select, update on all sequences in schema public from anon, authenticated; '
                           '(keep USAGE: serial/bigserial defaults need it for nextval on insert)'))
    if defaults:
        out.append(Finding('low', '(schema)', '-', [],
                           'default privileges hand these to every new object: ' + '; '.join(defaults),
                           'alter default privileges in schema public revoke ... from anon, authenticated; then grant '
                           'per object. Functions also get EXECUTE through PUBLIC: '
                           'alter default privileges revoke execute on functions from public; (no "in schema")'))
    return out


def all_functions(ex):
    return [f for fs in ex.functions.values() for f in fs]


def reachable(ex, names):
    """Function names reachable from names through calls inside exported function bodies."""
    seen, todo = set(), list(names)
    while todo:
        n = todo.pop()
        if n not in seen:
            seen.add(n)
            todo += [c for f in ex.functions.get(n, []) for c in user_calls(f.body) if c in ex.functions]
    return seen


def search_path(config):
    """(text as exported, [schemas]) of a function's SET search_path, or None. Stops at the next option, dotted
    ones (plpgsql.variable_conflict=...) included."""
    if sp := re.search(r'search_path=(.*?)(?=\s+[A-Za-z_][\w.]*=|$)', config or ''):
        return sp.group(1), [x.strip().strip('"') for x in sp.group(1).split(',')]
    return None


def pg_temp_safe(path):
    """A temporary table cannot shadow an unqualified (public) table: path is '', or pg_temp is last or after public."""
    return path == [''] or 'pg_temp' in path and (path[-1] == 'pg_temp' or 'public' in path
                                                  and path.index('pg_temp') > path.index('public'))


def called_functions(ex, calls, path=('public',)):
    """Function objects calls ((schema, name) pairs) resolve to, and everything they call in turn. A qualified call
    resolves to that schema only, an unqualified one to the first schema on the path that has the name (the
    caller's search_path, or public; all same-named functions if none matches)."""
    seen, todo = {}, [(c, path) for c in calls]
    while todo:
        (schema, name), p = todo.pop()
        fs = ex.functions.get(name, [])
        hit = [f for f in fs if f.schema == schema] if schema else \
            next(([f for f in fs if f.schema == s] for s in p if any(f.schema == s for f in fs)), fs)
        for f in hit:
            if id(f) not in seen:
                seen[id(f)] = f
                own = search_path(f.config)
                todo += [(c, own[1] if own else p) for c in qualified_calls(f.body)]
    return list(seen.values())


def tables_read(ex, body):
    names = '|'.join(re.escape(t) for t in sorted(ex.rls, key=len, reverse=True))
    if not names:
        return set()
    return {m.group(1) for m in re.finditer(rf'\b(?:from|join)\s+(?:\(\s*)*(?:public\.)?"?({names})\b', body, re.I)}


# ---------------------------------------------------------------- function source checks

AUTH_TABLES = re.compile(r'\b(?:auth\.(?:users|identities|sessions|refresh_tokens|mfa_factors|mfa_challenges|'
                         r'one_time_tokens|flow_state|sso_providers|audit_log_entries)|vault\.decrypted_secrets)\b', re.I)
# comments, dollar-quoted text, E'...' and '...' literals, in order of appearance
TOKENS = re.compile(r"--[^\n]*|/\*.*?\*/|\$(\w*)\$.*?\$\1\$|(?<!\w)[eE]'(?:[^'\\]|\\.|'')*'|'(?:[^']|'')*'", re.S)
EXECUTE = re.compile(r'\bexecute\s+(?!on\b|function\b|procedure\b)(.+?)(?:;|$)', re.I | re.S)
QUOTE_IDENT = re.compile(r'^(?:pg_catalog\.)?quote_ident\s*\(', re.I)
SAFE_QUOTE = re.compile(r'^(?:pg_catalog\.)?(?:quote_ident|quote_literal|quote_nullable)\s*\(', re.I)
SAFE_WRAP = re.compile(r'^(?:pg_catalog\.)?(?:coalesce|concat|concat_ws|nullif)\s*\(', re.I)
FORMAT_CALL = re.compile(r'^(?:pg_catalog\.)?format\s*\(', re.I)
UNSAFE_FORMAT = re.compile(r'%(?:\d+\$)?-?\d*s')  # %s / %1$s splice text in; %I and %L quote it
SAFE_TYPES = re.compile(r'^(?:smallint|integer|int[248]?|bigint|numeric\b.*|decimal\b.*|real|double precision|'
                        r'float[48]?|boolean|bool|uuid|date|time\b.*|timestamp\b.*|timestamptz|interval|oid|'
                        r'reg(?:class|proc|procedure|type|namespace|role))(?:\[\])?$', re.I)
SAFE_CAST = re.compile(r'::\s*(?:smallint|integer|int[248]?|bigint|numeric|real|float[48]?|boolean|bool|uuid|date|'
                       r'timestamptz|timestamp|interval|reg(?:class|proc|procedure|type|namespace|role))\b'
                       r'|\bas\s+reg(?:class|proc|type|namespace)\b', re.I)
DECLARED = re.compile(r'^\s*(\w+)\s+(?:constant\s+)?([a-z][\w .]*?(?:\(\s*\d+(?:\s*,\s*\d+)?\s*\))?(?:\[\])?)'
                      r'(?:\s+not\s+null)?\s*(?:(?::=|=|\bdefault\b)\s*(.+?))?;', re.I | re.M | re.S)
ASSIGNED = re.compile(r'\b(\w+)\s*:=\s*(.+?);', re.S)


def strip_comments(body):
    return TOKENS.sub(lambda m: ' ' if m.group(0)[:2] in ('--', '/*') else m.group(0), body)


def _word(name):
    """Regex for a parameter or variable name as a whole word; unnamed parameters are $1, $2, ..."""
    return rf'(?<![\w$]){re.escape(name)}(?![\w$])'


def _top_split(e, sep):
    """Split e on sep outside parentheses (string literals are already masked)."""
    parts, depth, start, i = [], 0, 0, 0
    while i < len(e):
        c = e[i]
        if c == '(':
            depth += 1
        elif c == ')':
            depth -= 1
        elif depth == 0 and e.startswith(sep, i):
            parts.append(e[start:i])
            start = i = i + len(sep)
            continue
        i += 1
    parts.append(e[start:])
    return [x.strip() for x in parts]


def _call_args(part):
    """Arguments of a call that spans the whole part, or None."""
    open_at, depth = part.find('('), 0
    for i in range(open_at, len(part)):
        depth += part[i] == '('
        depth -= part[i] == ')'
        if depth == 0:
            return _top_split(part[open_at + 1:i], ',') if part[i + 1:].strip() == '' else None
    return None


class _Dyn(NamedTuple):
    lits: list
    assigned: dict  # variable -> [expressions assigned to it]
    safe: set       # parameters / variables of non-text types
    registries: set = set()  # tables a fixed list or a table name is read from (must not be writable by users)
    guard_regs: dict = {}    # guarded name -> registry tables its allow-list is read from
    sources: dict = {}       # loop / SELECT INTO variable -> the queries its value comes from


def _unsafe(expr, d, stack=frozenset()):
    """Pieces of a dynamic-SQL expression that splice unquoted text into the query."""
    bad = []
    for part in _top_split(expr, '||'):
        bare = part.strip('() ').lower()
        if (re.fullmatch(r"'#\d+'|-?\d+(?:\.\d+)?", part) or bare in d.safe or SAFE_CAST.search(part)
                or (SAFE_QUOTE.match(part) and _call_args(part) is not None)):
            continue
        if _is_constant(part, d):
            continue
        if SAFE_WRAP.match(part) and (args := _call_args(part)) is not None:
            bad += [b for a in args for b in _unsafe(a, d, stack)]
            continue
        if FORMAT_CALL.match(part) and (args := _call_args(part)) is not None:
            if not re.fullmatch(r"'#\d+'", args[0]):
                bad.append(part)  # the format string itself is dynamic
            else:  # only the arguments that land in a %s slot can splice text
                pos = 0
                for ph in PLACEHOLDER.finditer(d.lits[int(args[0][2:-1])]):
                    if ph.group(2) == '%':
                        continue
                    pos = int(ph.group(1)) if ph.group(1) else pos + 1
                    if ph.group(2) == 's' and pos < len(args) and _unsafe(args[pos], d, stack):
                        bad.append(f'format() %s with {args[pos]}')
            continue
        if re.fullmatch(r'\w+', bare) and bare in d.assigned:
            if bare not in stack:  # v := v || ...: the accumulator itself is checked through its other assignments
                bad += [b for e in d.assigned[bare] for b in _unsafe(e, d, stack | {bare})]
            continue
        bad.append(part)
    return bad


NAME_TYPES = re.compile(r'^(?:text|varchar|character varying|char|character|bpchar|name|citext|json|jsonb|'
                        r'regclass|regnamespace)\b', re.I)  # types that can carry a relation name chosen by the caller
CATALOG = re.compile(r'\b(?:pg_catalog\.\w+|pg_(?:tables|class|views|namespace|matviews)|information_schema\.\w+)\b', re.I)
LITERAL_LIST = re.compile(r"^\s*(?:array\s*\[)?\s*'#\d+'(?:\s*::\s*\w+(?:\[\])?)?(?:\s*,\s*'#\d+'(?:\s*::\s*\w+(?:\[\])?)?)*"
                          r"\s*\]?\s*(?:::\s*\w+(?:\[\])?)?\s*$", re.I)
CONTROL = re.compile(r'\b(?:foreach\s+(\w+)(?:\s+slice\s+\d+)?\s+in\s+array\s+([^;]+?)\s+loop'
                     r'|for\s+(\w+)\s+in\s+(?!reverse\b)([^;]+?)\s+loop'
                     r'|select\s+([^;]+?)\s+into\s+(?:strict\s+)?(\w+))\b', re.I | re.S)


def _is_constant(expr, d, subquery=False):
    """A literal, a CASE whose results are all literals, or a subquery over a non-catalog table: not caller text."""
    e = expr.strip()
    while e.startswith('(') and _call_args('x' + e) is not None:
        e = e[1:-1].strip()
    if re.fullmatch(r"'#\d+'(?:\s*::\s*\w+)?|null", e, re.I):
        return True
    if re.match(r'case\b', e, re.I) and re.search(r'\bend$', e, re.I):
        results = re.findall(r'\b(?:then|else)\s+(.+?)(?=\s+(?:when|else|end)\b)', e, re.I | re.S)
        return bool(results) and all(re.fullmatch(r"'#\d+'|null", r.strip(), re.I) for r in results)
    return subquery and bool(_sub_tables(e))


def _sub_tables(expr):
    """Tables (not functions, not catalogs) a scalar subquery reads."""
    e = expr.strip()
    while e.startswith('(') and _call_args('x' + e) is not None:
        e = e[1:-1].strip()
    if not re.match(r'select\b', e, re.I) or CATALOG.search(e):
        return set()
    return {strip_public(t) for t in re.findall(r'\bfrom\s+((?:\w+\.)?\w+)\b(?!\s*\()', e, re.I)}


GUARD_WORD = re.compile(r'(?<![\w$])([\w$]+)(?=\s*\)?\s*(?:::\s*\w+\s*)?(?:not\s+in\b|in\b|=|<>|!=|!~|~))', re.I)
GUARD_RHS = re.compile(r'(?:\bcase\s+|(?<!:)=\s*)([\w$]+)', re.I)  # not :=, an assignment


def _guarded(name, masked, d):
    """name is checked against a fixed list: literal values (or a registry table), with the right polarity."""
    n = _word(name)

    def branch(end):  # text of the THEN branch after a condition ending at `end`
        m = re.compile(r'\bthen\b(.*?)(?:\belsif\b|\belse\b|\bend\s+if\b|$)', re.I | re.S).search(masked, end)
        return m.group(1) if m else ''

    def fixed(lst):
        lst = lst.strip()
        if LITERAL_LIST.match(lst) and not any(d.lits[int(x)] == '' for x in re.findall(r"'#(\d+)'", lst)):
            return True
        if re.fullmatch(r'\w+', lst) and lst.lower() in d.assigned:
            return all(LITERAL_LIST.match(e) for e in d.assigned[lst.lower()])
        if re.match(r'select\b', lst, re.I) and not CATALOG.search(lst):
            d.guard_regs.setdefault(name, set()).update(
                strip_public(t) for t in re.findall(r'\bfrom\s+((?:\w+\.)?\w+)', lst, re.I))
            return True
        return False
    lhs = rf"(?:\b(?:lower|upper|btrim|trim)\s*\(\s*{n}\s*\)|{n})(?:\s*::\s*\w+)?\s*"  # lower(x) in a list: case variants
    for m in re.finditer(lhs + r"(not\s+)?in\s*(\((?:[^()]|\([^()]*\))*\))", masked, re.I):
        if fixed(m.group(2)[1:-1]) and bool(m.group(1)) == bool(re.search(r'\b(?:raise|return)\b', branch(m.end()), re.I)):
            return True
    for m in re.finditer(rf"(\bnot\s*\(?\s*)?{lhs}(=\s*any|<>\s*all|!=\s*all)\s*(\((?:[^()]|\([^()]*\))*\))", masked, re.I):
        negative = bool(m.group(1)) or 'all' in m.group(2).lower()
        if fixed(m.group(3)[1:-1]) and negative == bool(re.search(r'\b(?:raise|return)\b', branch(m.end()), re.I)):
            return True
    for m in re.finditer(lhs + r"(=|<>|!=|~\*?|!~\*?)\s*'#(\d+)'", masked, re.I):
        lit, op = d.lits[int(m.group(2))], m.group(1)
        if lit == '' or ('~' in op and not (lit.startswith('^') and lit.endswith('$'))):
            continue
        negative = op.startswith(('<', '!'))
        if negative == bool(re.search(r'\b(?:raise|return)\b', branch(m.end()), re.I)):
            return True
    for m in re.finditer(rf"\b(not\s+)?exists\s*\(\s*(select\b(?:[^()]|\([^()]*\))*?=\s*{n}(?:[^()]|\([^()]*\))*)\)", masked, re.I):
        if not CATALOG.search(m.group(2)) and bool(m.group(1)) == bool(re.search(r'\b(?:raise|return)\b', branch(m.end()), re.I)):
            d.guard_regs.setdefault(name, set()).update(
                strip_public(t) for t in re.findall(r'\bfrom\s+((?:\w+\.)?\w+)', m.group(2), re.I))
            return True
    m = re.search(rf"\bcase\s+{n}\s+when\b(.*?)\bend\s+case\b", masked, re.I | re.S)
    return bool(m and re.search(r'\belse\b.*\braise\b', m.group(1), re.I | re.S))


def _quoted_select(cols, lits):
    """The output list of a SELECT quotes every value: quote_ident()/quote_literal(), format() with only %I/%L,
    or string_agg() of one of those."""
    cols = cols.strip()
    if re.match(r'string_agg\s*\(', cols, re.I) and (a := _call_args(cols)) and len(a) == 2 \
            and re.fullmatch(r"'#\d+'(?:\s+order\s+by\b.*)?", a[1], re.I | re.S):
        cols = a[0]
    if SAFE_QUOTE.match(cols) and _call_args(cols) is not None:
        return True
    a = _call_args(cols) if FORMAT_CALL.match(cols) else None
    return bool(a) and bool(re.fullmatch(r"'#\d+'", a[0])) and not UNSAFE_FORMAT.search(lits[int(a[0][2:-1])])


def _rows_name_tables(query, d):
    """query (a SELECT over a table) builds SQL text with a column in a relation slot: format('.. from %I', col)."""
    for m in re.finditer(r'\bformat\s*\(', query, re.I):
        depth, k = 0, m.end() - 1
        for k in range(m.end() - 1, len(query)):
            depth += (query[k] == '(') - (query[k] == ')')
            if depth == 0:
                break
        args = _top_split(query[m.end():k], ',')
        if not re.fullmatch(r"'#\d+'", args[0]):
            continue
        fmt, pos = d.lits[int(args[0][2:-1])], 0
        for ph in PLACEHOLDER.finditer(fmt):
            if ph.group(2) == '%':
                continue
            pos = int(ph.group(1)) if ph.group(1) else pos + 1
            if ph.group(2) == 'I' and pos < len(args) and not re.fullmatch(r"'#\d+'", args[pos]) \
                    and _relation_at(fmt[:ph.start()]):
                return True
    return False


def _parse(body, args):
    """Mask literals and comments; collect types, assignments, caller-controlled names and guards."""
    lits = []

    def mask(m):
        t = m.group(0)
        if t[:2] in ('--', '/*'):
            return ' '
        lits.append(t[2:-1] if t[0] in 'eE' else t[1:-1] if t[0] == "'" else re.sub(r'^\$(\w*)\$(.*)\$\1\$$', r'\2', t, flags=re.S))
        return f"'#{len(lits) - 1}'"
    masked = TOKENS.sub(mask, body)
    safe, assigned, names = set(), {}, set()
    for i, a in enumerate(_top_split(args, ',')):
        words = re.sub(r'^(?:in|out|inout|variadic)\s+', '', a, flags=re.I).split(None, 1)
        if len(words) == 1 and words[0]:  # unnamed: the body refers to it as $1, $2, ...
            words = [f'${i + 1}', words[0]]
        if len(words) == 2:
            typ = re.sub(r'\s+default\b.*$', '', words[1].strip(), flags=re.I)
            if SAFE_TYPES.match(typ):
                safe.add(words[0].lower())
            if NAME_TYPES.match(typ):
                names.add(words[0].lower())
    if m := re.search(r'\bdeclare\b(.*?)\bbegin\b', masked, re.I | re.S):
        for decl in m.group(1).split(';'):  # one declaration per ';', several may share a line
            for name, typ, init in DECLARED.findall(decl + ';'):
                if SAFE_TYPES.match(typ.strip()):
                    safe.add(name.lower())
                if init:
                    assigned.setdefault(name.lower(), []).append(init)
    for name, expr in ASSIGNED.findall(masked):
        assigned.setdefault(name.lower(), []).append(expr)
    sources = {}  # variable -> expressions its value comes from (loops, SELECT INTO)
    for m in CONTROL.finditer(masked):
        var, src = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4)) if m.group(3) else (m.group(6), m.group(5))
        if m.group(6):  # SELECT cols INTO v FROM ...: FROM and WHERE follow the INTO
            query = f"select {src} {masked[m.end():].split(';', 1)[0]}"
            if _quoted_select(src, lits):  # every output value quoted: no injection, at most a name read from a table
                safe.add(var.lower())
            if _sub_tables(query):
                assigned.setdefault(var.lower(), []).append(query)
                continue
        sources.setdefault(var.lower(), []).append(src)
    d = _Dyn(lits, assigned, safe, set(), {}, sources)
    # taint: variables whose value is built from a caller-controlled name. A worklist over the words of each
    # expression, so long chains (v2 := v1 || ..., v3 := v2 || ...) cost one pass, not one regex per name per pass
    pairs = [(var, e) for var, exprs in list(assigned.items()) + list(sources.items()) for e in exprs]
    uses = {}
    for var, e in pairs:
        for w in set(re.findall(r'[\w$]+', e.lower())):
            uses.setdefault(w, []).append((var, e))
    todo = list(names)
    while todo:
        x = todo.pop()
        hits = uses.get(x, []) if re.fullmatch(r'[\w$]+', x) else [p for p in pairs if re.search(_word(x), p[1], re.I)]
        for var, e in hits:
            if var not in names and not _is_constant(e, d, subquery=True):
                names.add(var)
                todo.append(var)
    # only a word next to a comparison, IN, or after CASE can be guarded: skip the rest without a scan per name
    near = {w.lower() for w in GUARD_WORD.findall(masked)} | {w.lower() for w in GUARD_RHS.findall(masked)}
    guards = {x for x in names if (x in near or not re.fullmatch(r'[\w$]+', x)) and _guarded(x, masked, d)}
    return masked, _Dyn(lits, assigned, safe | guards, d.registries, d.guard_regs, sources), names - guards


DYNAMIC_CALL = re.compile(r'\b(?:query_to_xml(?:_and_xmlschema)?|query_to_xmlschema|table_to_xml(?:_and_xmlschema)?|'
                          r'table_to_xmlschema)\s*\(', re.I)


def _statements(masked):
    """SQL text that is run dynamically: EXECUTE, and the query argument of query_to_xml() and friends."""
    for m in EXECUTE.finditer(masked):
        yield re.split(r'\s+(?:into|using)\b', m.group(1), maxsplit=1, flags=re.I)[0]  # USING passes values safely
    for m in DYNAMIC_CALL.finditer(masked):
        if (args := _call_args(masked[m.start():])) is None:
            depth, k = 0, m.end() - 1
            for k in range(m.end() - 1, len(masked)):
                depth += masked[k] == '('
                depth -= masked[k] == ')'
                if depth == 0:
                    break
            args = _top_split(masked[m.end():k], ',')
        if args and args[0]:
            yield args[0]


def dynamic_sql(body, args=''):
    """Unquoted text spliced into dynamically run SQL (plpgsql EXECUTE, query_to_xml): the SQL-injection shapes."""
    masked, d, _ = _parse(body, args)
    bad = [b for stmt in _statements(masked) for b in _unsafe(stmt, d)]
    return list(dict.fromkeys(re.sub(r"'#(\d+)'", lambda x: short("'" + d.lits[int(x.group(1))] + "'", 30), b)
                              for b in bad))


REG_CAST = re.compile(r'::\s*regclass\b|\bas\s+regclass\b|\bto_regclass\s*\(', re.I)
RELATION_AT = re.compile(r'\b(?:from|join|into|update|table|truncate|search_path\s+(?:to|=))\s+'
                         r'(?:(?:"?\w+"?|\x00)\s*\.\s*)?$', re.I)
PLACEHOLDER = re.compile(r'%(?:(\d+)\$)?-?\d*([sIL%])')


def _not_relation(prefix):
    """FROM inside extract()/substring()/trim()/overlay()/position(), IS DISTINCT FROM, FETCH/MOVE ... FROM."""
    if re.search(r'\bdistinct\s+from\s*$|\b(?:fetch|move)\b[^;]*\bfrom\s*$', prefix, re.I):
        return True
    depth = 0
    for i in range(len(prefix) - 1, -1, -1):
        depth += (prefix[i] == ')') - (prefix[i] == '(')
        if depth < 0:  # the innermost open parenthesis around the FROM
            return bool(re.search(r'\b(?:extract|substring|trim|overlay|position)\s*$', prefix[:i], re.I))
    return False


def _relation_at(prefix):
    return RELATION_AT.search(prefix) and not _not_relation(prefix)


def caller_tables(body, args=''):
    return _caller_analysis(body, args)[0]


def allow_list_tables(body, args=''):
    """Tables a table name or its allow-list is read from, in dynamic SQL that takes a caller-chosen name."""
    return _caller_analysis(body, args)[1]


def _caller_analysis(body, args=''):
    """Caller-controlled names that pick the relation dynamic SQL reads or writes, or the search_path, when no fixed
    list guards them. Quoting (%I, quote_ident, ::regclass) stops injection, not that choice."""
    masked, d, names = _parse(body, args)
    hits = set()

    def refs(expr):
        return {x for x in names if re.search(_word(x), expr, re.I)}

    def lit(part):
        return d.lits[int(part[2:-1])] if re.fullmatch(r"'#\d+'", part.strip()) else None

    def slot(e, prefix, stack):  # a value spliced into the SQL text at the end of prefix
        bare = e.strip('() ').lower()
        at_table = REG_CAST.search(e) or _relation_at(prefix)
        if at_table:  # a name checked against, or read from, a table: that table must not be writable
            for x, tables in d.guard_regs.items():
                if re.search(_word(x), e, re.I):
                    d.registries.update(tables)
        fixed = [e] if _is_constant(e, d, subquery=True) else d.assigned[bare] if bare in d.assigned and bare not in \
            names and all(_is_constant(x, d, subquery=True) for x in d.assigned[bare]) else None
        if fixed is not None:  # a literal, a CASE of literals, a registry lookup
            d.registries.update(t for x in fixed if at_table or _rows_name_tables(x, d) for t in _sub_tables(x))
            return prefix + '\x00'
        if at_table and (rec := re.fullmatch(r'(\w+)(?:\.\w+)?', bare)) and rec.group(1) in d.sources:
            for x in d.sources[rec.group(1)]:  # FOR r IN SELECT .. FROM t; FOREACH t IN ARRAY v (v from SELECT INTO)
                d.registries.update(t for y in d.assigned.get(x.strip('() ').lower(), [x]) for t in _sub_tables(y))
        if re.fullmatch(r'\w+', bare) and bare in d.assigned and bare not in stack:
            for x in d.assigned[bare]:
                walk(x, prefix, stack | {bare})
        elif at_table:
            hits.update(refs(e))
            keys = [d.lits[int(i)] for i in re.findall(r"'#(\d+)'", e)]
            if re.search(r'auth\.jwt\(\)', e, re.I) and any(USER_META.search(k) for k in keys) or re.search(
                    r'current_setting\s*\(', e, re.I) and any(k.lower().startswith('request.headers') for k in keys):
                hits.add(short(re.sub(r"'#(\d+)'", lambda x: "'" + d.lits[int(x.group(1))] + "'", e), 50))  # set by the caller
        return prefix + '\x00'

    def walk(expr, prefix, stack=frozenset()):
        for part in _top_split(expr, '||'):
            if (text := lit(part)) is not None:
                prefix += text
            elif SAFE_WRAP.match(part) and (cargs := _call_args(part)) is not None:
                for a in cargs[1:] if part.lower().startswith('concat_ws') else cargs[:1] if \
                        part.lower().startswith(('coalesce', 'nullif')) else cargs:
                    prefix = walk(a, prefix, stack)
            elif FORMAT_CALL.match(part) and (fargs := _call_args(part)) is not None and (fmt := lit(fargs[0])) is not None:
                pos, at = 0, 0
                for ph in PLACEHOLDER.finditer(fmt):
                    prefix += fmt[at:ph.start()]
                    at = ph.end()
                    if ph.group(2) == '%':
                        prefix += '%'
                        continue
                    pos = int(ph.group(1)) if ph.group(1) else pos + 1
                    arg = fargs[pos] if pos < len(fargs) else ''
                    prefix = prefix + "'v'" if ph.group(2) == 'L' else slot(arg, prefix, stack)
                prefix += fmt[at:]
            else:
                prefix = slot(part, prefix, stack)
        return prefix
    for stmt in _statements(masked):
        walk(stmt, '')
    for m in re.finditer(r"\bset_config\s*\(\s*'#(\d+)'\s*,\s*((?:[^(),]|\([^()]*\))+)", masked, re.I):
        if d.lits[int(m.group(1))].lower() == 'search_path':
            hits.update(refs(m.group(2)))
    return sorted(hits), sorted(d.registries)


def _spliced(bad):
    return ', '.join(f'`{short(x, 40)}`' for x in bad[:3])


SQLI_FIX = ("Quote input: format('%I.%I') for schema and table names, format('%L') or EXECUTE ... USING for values, "
            '%s only with p::regclass or numeric parameters; or avoid dynamic SQL.')

SECRET_FORMATS = [  # (severity, label, pattern) for well-known key formats
    ('high', 'Supabase secret key', r'\bsb_secret_[\w-]{16,}'),
    ('high', 'Stripe live key', r'\b(?:sk|rk)_live_[0-9a-zA-Z]{16,}'),
    ('low', 'Stripe test key', r'\b(?:sk|rk)_test_[0-9a-zA-Z]{16,}'),
    ('high', 'Stripe webhook secret', r'\bwhsec_[0-9a-zA-Z]{20,}'),
    ('high', 'OpenAI key', r'\bsk-(?:proj-|svcacct-|admin-)?[\w-]{20,}'),
    ('high', 'Resend key', r'\bre_(?=[\w]*[A-Z])(?=[\w]*\d)[0-9a-zA-Z_]{20,}'),
    ('high', 'SendGrid key', r'\bSG\.[\w-]{16,}\.[\w-]{16,}'),
    ('high', 'AWS access key id', r'\b(?:AKIA|ASIA)[0-9A-Z]{16}\b'),
    ('high', 'GitHub token', r'\b(?:ghp|gho|ghu|ghs|ghr)_[0-9a-zA-Z]{30,}|\bgithub_pat_\w{30,}'),
    ('high', 'Slack token', r'\bxox[abposr]-[\w-]{10,}'),
    ('high', 'private key', r'-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----'),
    ('medium', 'Google API key', r'\bAIza[\w-]{35}'),
    ('high', 'Slack webhook URL', r'https://hooks\.slack\.com/(?:services|workflows|triggers)/[\w/]{20,}'),
    ('high', 'Discord webhook URL', r'https://(?:\w+\.)?discord(?:app)?\.com/api/webhooks/\d+/[\w-]{30,}'),
    ('high', 'Telegram bot token', r'(?:\bbot|\b)\d{6,}:AA[\w-]{30,}'),
]
JWT = re.compile(r'\beyJ[\w-]{10,}\.(eyJ[\w-]{10,})\.[\w-]{10,}')
GENERIC_SECRET = re.compile(r"""(?<![A-Za-z0-9])(\w*(?:key|secret|token|passw(?:or)?d|pwd)\w*)['"]?"""
                            r"""(?:\s+\w+(?:\(\d+\))?)?\s*(?::=|=>|=|,|\bdefault\b)\s*'([^'\s]{16,})'""", re.I)
BEARER = re.compile(r"""['"]Bearer\s+([^'"\s]{16,})['"]""")
JSON_SECRET = re.compile(r'"([\w-]*(?:key|secret|token|passw(?:or)?d|pwd)[\w-]*)"\s*:\s*"([^"\s]{16,})"', re.I)
URL_SECRET = re.compile(r"[?&]((?:api_?)?key|token|secret|access_token|sig)=([^&'\s]{16,})", re.I)
CRYPTO_CALL = re.compile(r'(?<![\w.])(?:\w+\.)?(pgp_sym_(?:en|de)crypt(?:_bytea)?|hmac|encrypt(?:_iv)?|decrypt(?:_iv)?|'
                         r'sign|verify)\s*\(', re.I)  # pgcrypto / pgjwt: the key is the 2nd argument
NOT_SECRET_NAME = re.compile(r'(?:_url|_uri|_endpoint|_id|_type|_name|_provider|_column|_table|_at|_expiry|_expires)$',
                             re.I)
NOT_SECRET_VALUE = re.compile(r'^(?:(?i:[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})'  # uuid
                              r'|https?://[^@?]*'                                    # url without credentials
                              r'|[a-z][a-z0-9]*(?:[_.-][a-z0-9]+)+'                  # snake/kebab identifier
                              r'|(?:sb_publishable_|pk_(?:live|test)_).*'            # public by design
                              r'|(?:price|prod|plan|cus|sub|acct|evt)_[0-9A-Za-z]{8,}'  # Stripe object ids
                              r'|\d{4}-\d{2}-\d{2}(?:[T ][\d:.]+(?:Z|[+-]\d{2}:?\d{2})?)?'  # date / timestamp
                              r'|[\w.@-]+(?:/[\w.@-]+)+\.[a-z][a-z0-9]{1,4}'          # object path with a file extension
                              r'|(?:application|text|image|audio|video|multipart)/[\w.+-]+(?:;.*)?)$')  # MIME type
# value shapes that are names, not secrets, unless the variable says secret / password / token
KEY_NAME_VALUE = re.compile(r'^(?:[a-z][a-z0-9_]*(?::[a-z0-9_]+){2,}'                 # cache key a:b:c
                            r'|[A-Z][A-Z0-9]{0,11}(?:_[A-Z0-9]{1,12})+'               # UPPER_SNAKE config name
                            r'|[A-Za-z][A-Za-z0-9]{0,11}(?:\.[A-Za-z][A-Za-z0-9]{0,11}){2,})$')  # i18n key A.B.C
SECRET_WORD = re.compile(r'secret|passw|pwd|token', re.I)
PASSWORD_HASH = re.compile(r'^\$(?:2[abxy]|argon2\w*)\$')
HEADER_SECRET = re.compile(r"request\.headers.*?\)\s*(?:=|<>|!=)\s*'([^']{12,})'"
                           r"|'([^']{12,})'(?:::\w+)?\s*(?:=|<>|!=)\s*\(*\s*\(?current_setting\('request\.headers", re.I | re.S)


def _fingerprint(value):
    return f'{value[:4]}... ({len(value)} chars)'


def _crypto_keys(text):
    """(function, literal) for a string literal passed as the key (2nd argument) of a crypto call."""
    out = []
    for m in CRYPTO_CALL.finditer(text):
        depth, commas, i = 1, [], m.end()
        while i < len(text) and depth:
            c = text[i]
            if c == "'":
                j = text.find("'", i + 1)
                while j != -1 and text[j + 1:j + 2] == "'":
                    j = text.find("'", j + 2)
                i = len(text) if j == -1 else j
            elif c == '(':
                depth += 1
            elif c == ')':
                depth -= 1
            elif c == ',' and depth == 1:
                commas.append(i)
            i += 1
        if commas:
            arg = text[commas[0] + 1:commas[1] if len(commas) > 1 else i - 1].strip()
            if lit := re.fullmatch(r"'((?:[^']|'')*)'(?:::\w+)?", arg):
                out.append((m.group(1), lit.group(1)))
    return out


def secrets_in(text, generic=True):
    """(severity, description) for secret-looking values; never the value itself.
    generic=False: known formats and JWTs only, with placeholders (sk_live_xxxx...) skipped; used for comments."""
    found, seen = [], set()
    for severity, label, pattern in SECRET_FORMATS:
        for m in re.finditer(pattern, text):
            if not generic and len(set(m.group(0)[-16:].lower())) == 1:
                continue  # sk_live_xxxxxxxxxxxxxxxx in a doc comment
            seen.add(m.group(0))
            found.append((severity, f'{label} {_fingerprint(m.group(0))}'))
    for m in JWT.finditer(text):
        seen.add(m.group(0))
        try:
            payload = m.group(1)
            claims = json.loads(base64.urlsafe_b64decode(payload + '=' * (-len(payload) % 4)))
            role, iss = claims.get('role'), claims.get('iss')
        except (ValueError, AttributeError):
            role = iss = None
        if role == 'anon':
            continue  # the anon key ships in every frontend bundle
        if iss == 'supabase-demo':  # the Supabase CLI's published local key: no hosted project accepts it
            found.append(('low', f"local-development JWT with role {role or 'unknown'} {_fingerprint(m.group(0))} (iss "
                                 'supabase-demo: the Supabase CLI publishes it and no hosted project accepts it; a '
                                 'deployment needs a real key there, so read that from Vault)'))
            continue
        found.append(('high' if role == 'service_role' else 'medium',
                      f"JWT with role {role or 'unknown'} {_fingerprint(m.group(0))}"
                      + (', which bypasses RLS on every table,' if role == 'service_role' else '')))
    if not generic:
        return found
    for fn, value in _crypto_keys(text):
        if len(value) >= 8 and not any(value in s or s in value for s in seen) and not PASSWORD_HASH.match(value) \
                and not NOT_SECRET_VALUE.match(value) and re.search(r'\d', value) and re.search(r'[a-zA-Z]', value):
            seen.add(value)
            found.append(('medium', f'hard-coded encryption/HMAC key {_fingerprint(value)} passed to {fn}()'))
    candidates = [(m.group(1), m.group(2)) for p in (GENERIC_SECRET, JSON_SECRET, URL_SECRET) for m in p.finditer(text)] + \
                 [('Bearer', m.group(1)) for m in BEARER.finditer(text)]
    for name, value in candidates:
        if any(value in s or s in value for s in seen) or value.startswith('#'):
            continue
        seen.add(value)
        if PASSWORD_HASH.match(value):
            found.append(('low', f'password hash {_fingerprint(value)} (a fixed default password?)'))
        elif not (NOT_SECRET_NAME.search(name) or NOT_SECRET_VALUE.match(value)
                  or (KEY_NAME_VALUE.match(value) and not SECRET_WORD.search(name))
                  or (re.search(r'(?:_regex|_pattern)$', name, re.I) and re.fullmatch(r'\^.*\$', value))) \
                and re.search(r'\d', value) and re.search(r'[a-zA-Z]', value):
            found.append(('medium', f"hard-coded {'bearer token' if name == 'Bearer' else 'credential'} "
                                    f'{_fingerprint(value)}'))
    return found


SECRET_FIX = ('Rotate it (it is already in your history), then read it at run time from Supabase Vault '
              '(vault.decrypted_secrets) or keep the call in an Edge Function.')


REL_KEYWORDS = {'select', 'lateral', 'only', 'set', 'values', 'unnest', 'rows', 'current', 'each', 'of', 'nowait',
                'skip', 'default'}


def unqualified_relations(body):
    """Table names after FROM/JOIN/UPDATE/INSERT INTO written without a schema (CTE names excluded)."""
    masked = TOKENS.sub(lambda m: ' ' if m.group(0)[:2] in ('--', '/*') else "''", body)
    ctes = {c.lower() for c in re.findall(r'\b(\w+)\s*(?:\([^()]*\))?\s+as\s*(?:not\s+)?(?:materialized\s+)?\(',
                                          masked, re.I)}
    out = []
    for m in re.finditer(r'\b(?:(from|join|update|using)|(?:insert|merge)\s+into)\s+("[^"]+"|[A-Za-z_]\w*)(?![\w"])(?!\s*\.)', masked, re.I):
        name, before = m.group(2).strip('"'), masked[:m.start()]
        if m.group(1) and re.match(r'\s*\(', masked[m.end():]):
            continue  # a function call, not a table (INSERT INTO t (cols) is a table)
        if (m.group(1) or '').lower() == 'using' and re.search(r'\bexecute\b[^;]*$', before, re.I):
            continue  # EXECUTE ... USING passes values, not a table
        if (m.group(1) or '').lower() == 'using' and re.search(r'\braise\b[^;]*$', before, re.I):
            continue  # RAISE ... USING ERRCODE/HINT = ... sets options
        if name.lower() in REL_KEYWORDS | ctes or _not_relation(masked[:m.start(2)]) \
                or (m.group(1) or '').lower() == 'update' and re.search(r'\bfor\s+(?:no\s+key\s+)?$', before, re.I):
            continue
        out.append(name)
    for m in re.finditer(r'\bfrom\s+', masked, re.I):  # FROM a, b: later items of a comma list
        if _not_relation(masked[:m.end()]):
            continue
        rest, prev = masked[m.end():].split(';', 1)[0], None
        while rest != prev:  # drop (...) groups: commas inside f(a, b) or a sub-select are not FROM items
            prev, rest = rest, re.sub(r'\([^()]*\)', '\x02', rest)
        clause = re.split(r'\b(?:where|group|order|limit|having|window|union|returning|on|join|into|for|loop)\b|[;)]',
                          rest, maxsplit=1, flags=re.I)[0]
        out += [n.strip('"') for n in re.findall(r',\s*("[^"]+"|[A-Za-z_]\w*)(?![\w"])(?!\s*[.(\x02])', clause)
                if n.lower() not in REL_KEYWORDS | ctes]
    return out + _dynamic_relations(body)


def _dynamic_relations(body):
    """Unqualified tables in the literal text of EXECUTE statements (variables holding the text included). Constant
    names spliced in with format() %s/%I, quote_ident('x') or a loop over a literal list are filled in."""
    if not re.search(r'\bexecute\b|query_to_xml|table_to_xml', body, re.I):
        return []
    masked, d, _ = _parse(body, '')

    def consts(expr, stack=frozenset()):  # every value a constant expression can take, or None
        e, v = expr.strip(), expr.strip('() ').lower()
        if m := re.fullmatch(r"'#(\d+)'(?:\s*::\s*\w+)?", e):
            return [d.lits[int(m.group(1))].replace("''", "'")]
        if QUOTE_IDENT.match(e) and (a := _call_args(e)) and len(a) == 1:
            return consts(a[0], stack)
        if re.match(r'case\b', e, re.I) and _is_constant(e, d):
            return [d.lits[int(x)] for x in re.findall(r"\b(?:then|else)\s+'#(\d+)'", e, re.I)]
        if re.fullmatch(r'\w+', v) and v not in stack:
            assigned, sources = d.assigned.get(v, []), d.sources.get(v, [])
            if (assigned or sources) and all(LITERAL_LIST.match(x) for x in sources):
                vals = [d.lits[int(n)] for x in sources for n in re.findall(r"'#(\d+)'", x)]
                for x in assigned:
                    if (got := consts(x, stack | {v})) is None:
                        return None
                    vals += got
                return vals
        return None

    def ident(val, quoted):  # how %I and quote_ident() print a name
        return qi(val) if quoted else val

    def text(expr, stack=frozenset()):
        out = ''
        for part in _top_split(expr.strip(), '||'):
            p, v = part.strip(), part.strip('() ').lower()
            if m := re.fullmatch(r"'#(\d+)'(?:\s*::\s*\w+)?", p):
                out += d.lits[int(m.group(1))].replace("''", "'")
            elif re.match(r'format\s*\(', p, re.I) and (args := _call_args(p)) and re.fullmatch(r"'#\d+'", args[0]):
                fmt, at, pos = d.lits[int(args[0][2:-1])], 0, 0
                for ph in PLACEHOLDER.finditer(fmt):
                    out += fmt[at:ph.start()]
                    at = ph.end()
                    if ph.group(2) == '%':
                        out += '%'
                        continue
                    pos = int(ph.group(1)) if ph.group(1) else pos + 1
                    vals = consts(args[pos]) if pos < len(args) and ph.group(2) != 'L' else None
                    # several possible names: "from %I" becomes "from a, b", so each one is checked
                    out += ', '.join(ident(x, ph.group(2) == 'I') for x in vals) if vals else ' \x01 '
                out += fmt[at:]
            elif QUOTE_IDENT.match(p) and (vals := consts(p)):
                out += ', '.join(ident(x, True) for x in vals)
            elif re.fullmatch(r'\w+', v) and v in d.assigned and v not in stack and len(d.assigned[v]) == 1:
                out += text(d.assigned[v][0], stack | {v})
            else:
                out += ' \x01 '  # a value only known at run time
        return out

    found = []
    for stmt in _statements(masked):
        if sql := text(stmt):
            found += [n for n in unqualified_relations(sql) if n != '\x01']
    return found


def path_hint(sig, path, loose):
    """Fix hint for a search_path that lets pg_temp shadow loose (unqualified) names."""
    if set(path) - {'public', 'pg_temp'}:
        return (f"alter function {sig} set search_path = {', '.join(qi(x) for x in path if x != 'pg_temp')}, pg_temp; "
                "(or search_path = '' with every table, function and operator schema-qualified)")
    return f"alter function {sig} set search_path = ''; and write public.{loose[0]}, or: alter function {sig} " \
           'set search_path = public, pg_temp;'


def source_hygiene(ex, policy_helpers=frozenset()):
    """Secrets and search_path: checks that apply to all exported source, callable through the API or not.
    policy_helpers: id() of the functions policies reach; an invoker one decides RLS with the caller's own pg_temp."""
    out = []
    for f in sorted(all_functions(ex), key=lambda f: f.sig):
        code = secrets_in(strip_comments(f.body))
        comments = ' '.join(m.group(0) for m in TOKENS.finditer(f.body) if m.group(0)[:2] in ('--', '/*'))
        for (severity, what), where in [(s, 'in its source') for s in code] + \
                [(s, 'in a comment in its source') for s in secrets_in(comments, generic=False) if s not in code]:
            out.append(Finding(severity, f'{f.name}()', '-', [],
                               f'{f.sig} has a {what} {where}. Function source, comments included, is readable by '
                               'every database role and is kept in dumps and migration files', SECRET_FIX))
        for severity, what in secrets_in(ex.arg_lists.get(f'{f.schema}.{f.name}({f.args})', '')):
            out.append(Finding(severity, f'{f.name}()', '-', [],
                               f'{f.sig} has a {what} as an argument default. Every database role can read '
                               'defaults (pg_get_function_arguments), and the function uses the value for any '
                               'caller who leaves the argument out', SECRET_FIX))
        own_temp = {n.lower(): bool(x) for x, n in re.findall(
            r'\bcreate\s+(?:temp|temporary)\s+table\s+(if\s+not\s+exists\s+)?(?:pg_temp\.)?"?(\w+)', strip_comments(f.body), re.I)}
        for name in sorted(n for n, reused in own_temp.items() if reused and f.definer):
            out.append(Finding('low', f'{f.name}()', '-', [],
                               f'SECURITY DEFINER {f.sig} creates temporary table {name} with IF NOT EXISTS: in a '
                               'direct SQL session a caller can create it first in their own pg_temp and fill it, and '
                               'the function then works on their rows with the owner\'s rights (not possible through '
                               'the REST API)',
                               f'Drop IF NOT EXISTS (a plain create temp table fails when the caller made one first), '
                               f'or run drop table if exists pg_temp.{qi(name)}; just before it.'))
        if f.definer and f.config and (sp := search_path(f.config)):
            raw, path = sp
            loose = sorted({t for t in unqualified_relations(f.body) if t.lower() not in own_temp}
                           | {t for h in helpers_all(ex, f) if not search_path(h.config)
                              for t in unqualified_relations(h.body)})
            if not pg_temp_safe(path) and loose:
                out.append(Finding('low', f'{f.name}()', '-', [],
                                   f"SECURITY DEFINER {f.sig} sets search_path={raw} without pg_temp last and names "
                                   f"{', '.join(loose[:3])} without a schema: Postgres searches pg_temp first, so in a "
                                   'direct SQL session any role can shadow them with a temporary table and change what '
                                   "the function sees (not possible through the REST API)", path_hint(f.sig, path, loose)))
        if f.definer:  # an invoker helper's own SET search_path applies while it runs, whatever the definer sets
            for h in helpers_all(ex, f):
                if not h.definer and (hp := search_path(h.config)) and not pg_temp_safe(hp[1]) \
                        and (hl := sorted(set(unqualified_relations(h.body)))):
                    out.append(Finding('low', f'{f.name}()', '-', [],
                                       f"SECURITY DEFINER {f.sig} calls {h.sig}, which sets search_path={hp[0]} without "
                                       f"pg_temp last and names {', '.join(hl[:3])} without a schema: Postgres searches "
                                       'pg_temp first, so in a direct SQL session any role can shadow them with a '
                                       'temporary table and change what the function sees (not possible through the '
                                       'REST API)', path_hint(h.sig, hp[1], hl)))
        if not f.definer and id(f) in policy_helpers and (loose := sorted(set(unqualified_relations(f.body)))):
            sp = search_path(f.config)
            if sp is None or not pg_temp_safe(sp[1]):
                out.append(Finding('low', f'{f.name}()', '-', [],
                                   f"{f.sig} is reached from a policy and names {', '.join(loose[:3])} without a schema"
                                   + (f' under search_path={sp[0]} without pg_temp last' if sp else '')
                                   + ': Postgres searches pg_temp first, so in a direct SQL session a user can create '
                                   'a temporary table with that name and change what the policy lets them see (not '
                                   'possible through the REST API)',
                                   f'Write public.{loose[0]} (schema-qualify every table), or: alter function {f.sig} '
                                   'set search_path = public, pg_temp;'))
        if f.definer and f.config is not None and 'search_path=' not in f.config:
            out.append(Finding('low', f'{f.name}()', '-', [],
                               f'SECURITY DEFINER {f.sig} has no fixed search_path: unqualified names resolve '
                               'through the caller\'s search_path, so a role that can create objects in a schema on '
                               'it can make the function run their code with the owner\'s rights',
                               f"alter function {f.sig} set search_path = ''; (then schema-qualify every name inside)"))
    for name, (_, _, definition) in sorted(ex.views.items()):
        for severity, what in secrets_in(definition):
            out.append(Finding(severity, name, '-', ['select'], f'view definition has a {what}', SECRET_FIX))
    for p in ex.policies:
        cmds = list(COMMANDS) if p.cmd == 'all' else [p.cmd]
        for x in (p.using, p.check):
            if not x:
                continue
            if m := HEADER_SECRET.search(x):
                value = m.group(1) or m.group(2)
                out.append(Finding('high', p.table, p.name, cmds,
                                   f'shared secret {_fingerprint(value)} compared with a request header: it is in '
                                   'pg_policies, dumps and migration files, and anyone who learns it passes',
                                   'Use a signed JWT claim (app_metadata) or do the write in an Edge Function with '
                                   'the service role.'))
            for severity, what in secrets_in(x):
                out.append(Finding(severity, p.table, p.name, cmds, f'policy expression has a {what}', SECRET_FIX))
    return out


SIGNED_IN_GUARD = re.compile(r"auth\.uid\(\)\s+is\s+(?:not\s+)?null|auth\.jwt\(\)\s+is\s+(?:not\s+)?null"
                             r"|auth\.role\(\)\s*(?:=|<>|!=)\s*'authenticated'", re.I)
OWN_ROW = re.compile(r"\bid\s*=\s*\(*\s*(?:select\s+)?auth\.uid\(\)|auth\.uid\(\)\s*\)*\s*=\s*(?:\w+\.)?\"?id\b", re.I)
SETS = re.compile(r'^(?:setof\b|table\b)|^jsonb?$|\[\]$|^record$', re.I)


def api_writable(ex, t, seen=frozenset()):
    """How anon/authenticated can insert into or update table t through the API, or None."""
    if t in ex.views and t not in seen:  # a view over a writable table: the rows come from there
        for base in sorted({strip_public(b) for b in re.findall(r"\b(?:from|join)\s+((?:\w+\.)?\w+)", ex.views[t][2], re.I)}):
            if how := api_writable(ex, base, seen | {t}):
                return f'through view {t} over {base}: {how}'
    for f in all_functions(ex):
        if f.definer and f.executors & API_ROLES and re.search(
                rf'\b(?:insert\s+into|update)\s+(?:public\.)?"?{re.escape(t)}"?(?![\w.])', strip_comments(f.body), re.I):
            return f'RPC {f.name}() writes it with its owner\'s rights'
    roles = sorted(g for o, g, privs in ex.grants if o == t and g in ('anon', 'authenticated', 'public')
                   and privs & {'INSERT', 'UPDATE'})
    what = 'INSERT/UPDATE'
    if not roles:  # column grants (grant insert (col) on ...); exports before those rows have none
        if not (cols := col_writers(ex, t)):
            return None
        roles = sorted({g for gs in cols.values() for g in gs})
        what = f"INSERT/UPDATE on {', '.join(sorted(cols))}"
    if ex.rls.get(t) is False:
        return f"RLS is off and {', '.join(roles)} hold {what}"
    pols = sorted((p for p in ex.policies if p.table == t and p.permissive and p.roles & API_ROLES
                   and p.cmd in ('all', 'insert', 'update')), key=lambda p: p.name)
    return f"policy {', '.join(chr(34) + p.name + chr(34) for p in pols)}" if pols else None


def col_writers(ex, t, privs=frozenset({'INSERT', 'UPDATE'})):
    """{column: grantees} for column-level grants of privs on table t to the API roles."""
    out = {}
    for o, c, g, p in ex.col_grants:
        if o == t and g in API_ROLES and p & privs:
            out.setdefault(c, set()).add(g)
    return out


def expand_roles(roles):
    return ({'anon', 'authenticated'} if 'public' in roles else set()) | (roles & {'anon', 'authenticated'})


CALLER = re.compile(r'auth\s*\.\s*(uid|jwt)\s*\(', re.I)


def others_rows_readable(api, p):
    """Roles of write policy p that some select policy on the same table lets see rows it does not tie to the caller.
    Postgres applies select policies to an UPDATE/DELETE that reads columns (its WHERE), so other roles reach nothing.
    shortcut: any select expression without auth.uid()/auth.jwt() counts as showing other people's rows, which keeps
    membership helpers at the old severity; upgrade if helpers are resolved here."""
    out = set()
    for q in api:
        if q.table == p.table and q.permissive and q.cmd in ('select', 'all') and q.using is not None \
                and not CALLER.search(norm(q.using)):
            out |= expand_roles(q.roles)
    return out & expand_roles(p.roles)


SECRET_WORDS = {'secret', 'token', 'password', 'passwd', 'apikey'}
SECRET_PAIRS = {('api', 'key'), ('private', 'key'), ('access', 'key'), ('secret', 'key')}
PERSONAL_WORDS = {'email', 'phone', 'mobile', 'ssn', 'dob'}
PERSONAL_PAIRS = {('birth', 'date'), ('date', 'birth')}
# words that make a column a flag, counter or label about the data rather than the data itself
NOT_DATA = {'count', 'counts', 'limit', 'limits', 'usage', 'used', 'type', 'types', 'kind', 'expires', 'expiry',
            'expiration', 'at', 'id', 'ids', 'verified', 'confirmed', 'enabled', 'is', 'has', 'max', 'min', 'total',
            'cost', 'price', 'prefix', 'hint', 'length', 'status', 'provider', 'opt', 'consent', 'visible', 'public'}


def sensitive_kind(col):
    """'secret', 'personal' or None for a column name like api_key, user_email or token_count."""
    words = re.findall(r'[a-z]+', re.sub(r'(?<=[a-z])(?=[A-Z])', '_', col).lower())
    if not words or set(words) & NOT_DATA:
        return None
    pairs = set(zip(words, words[1:]))
    if set(words) & SECRET_WORDS or pairs & SECRET_PAIRS:
        return 'secret'
    if set(words) & PERSONAL_WORDS or pairs & PERSONAL_PAIRS:
        return 'personal'
    return None


def open_read_findings(ex, p):
    """--no-matrix: a select policy that is always true on a table with secret or personal columns those roles can
    read. Without a matrix a public catalogue looks the same, so only the column names decide."""
    roles = {'anon', 'authenticated'} if p.roles & ANON_ROLES else p.roles & {'authenticated'}
    readable = {}
    for role in roles:
        if any(o == p.table and g in (role, 'public') and 'SELECT' in privs for o, g, privs in ex.grants):
            cols = {c for (t, c) in ex.columns if t == p.table}
        else:
            cols = {c for o, c, g, privs in ex.col_grants if o == p.table and g in (role, 'public') and 'SELECT' in privs}
        for c in cols:
            if k := sensitive_kind(c):
                readable.setdefault(c, (k, set()))[1].add(role)
    if not readable:
        return []
    anyone = any('anon' in r for _, r in readable.values())
    secret = any(k == 'secret' for k, _ in readable.values())
    sev = ('high' if secret else 'medium') if anyone else ('medium' if secret else 'low')
    who = 'anyone with the anon key' if anyone else 'any signed-in account'
    cols = ', '.join(sorted(readable))
    return [Finding(sev, p.table, p.name, ['select'],
                    f'select policy is always true and {cols} {"look like secrets" if secret and len(readable) > 1 else "looks like a secret" if secret else "look like personal data" if len(readable) > 1 else "looks like personal data"}: '
                    f'readable by {who} for every row; without a matrix rlscheck cannot tell whether that is intended',
                    'Limit the policy to the row owner or members, or grant select on the safe columns only '
                    '(grant select (id, name) on ... to anon); store secrets hashed.')]


LITERAL = r"'(?:[^']|'')*'(?:::[\w ]+)?"


def column_values(ex, t, col):
    """The only values column col of t can hold, from its enum type or a CHECK (table or domain) that pins it to
    literals, or None."""
    _, labels, domain = ex.columns.get((t, col), ('', '', ''))
    if labels:
        return [v.replace("''", "'") for v in re.findall(r"'((?:[^']|'')*)'", labels)]
    pins = [(d, rf'"?{re.escape(col)}"?') for d in ex.checks.get(t, [])] + [(d, 'VALUE') for d in domain.split('\n') if d]
    for d, name in pins:
        for part in split_top(d.strip().removeprefix('CHECK'), 'AND'):
            m = re.fullmatch(rf"\(?{name}\)?(?:::[\w ]+)? = (?:ANY \(\(?ARRAY\[({LITERAL}(?:, {LITERAL})*)\]\)?"
                             rf"(?:::[\w ]+\[\])?\)|({LITERAL}))", part)
            if m:
                return [v.replace("''", "'") for v in re.findall(r"'((?:[^']|'')*)'", m.group(1) or m.group(2))]
    return None


def registry_values(ex, t, owners):
    """Every table name the registry columns these functions select from t can hold, or None if one is free text."""
    vals = set()
    for h in owners:
        if t not in allow_list_tables(h.body, h.args):
            continue
        cols = set()
        for m in re.finditer(rf'\bselect\s+(.+?)\s+from\s+(?:public\.)?"?{re.escape(t)}"?(?![\w.])',
                             strip_comments(h.body), re.I | re.S):
            for item in _top_split(m.group(1), ','):
                c = re.fullmatch(r'(?:distinct\s+)?(?:\w+\.)?"?(\w+)"?(?:\s*::\s*\w+)?(?:\s+(?:as\s+)?\w+)?',
                                 item.strip(), re.I)
                if not c:
                    return None  # an expression: cannot tell what it yields
                cols.add(c.group(1))
        for c in cols or [None]:
            if c is None or (got := column_values(ex, t, c)) is None:
                return None
            vals |= {strip_public(v) for v in got}
    return vals or None


def frozen_by_trigger(ex, t, col):
    """Name of a BEFORE UPDATE row trigger on t whose function rejects or resets a change of col, or None.
    A heuristic over plpgsql text, so callers report review, not silence."""
    c = re.escape(col)
    change = (rf'\bnew\.{c}\s+is\s+distinct\s+from\s+old\.{c}\b|\bold\.{c}\s+is\s+distinct\s+from\s+new\.{c}\b'
              rf'|\bnew\.{c}\s*(?:<>|!=)\s*old\.{c}\b|\bold\.{c}\s*(?:<>|!=)\s*new\.{c}\b')
    for name, definition, fn in ex.triggers.get(t, []):
        events = re.search(r'\sBEFORE\s+(.+?)\s+ON\s', definition)
        if not events or not re.search(r'\bUPDATE\b', events.group(1)) or 'FOR EACH ROW' not in definition \
                or re.search(r'\sWHEN\s*\(', definition):
            continue
        if (of := re.search(r'\bUPDATE OF (.+?)(?:\s+OR\s|$)', events.group(1))) and \
                col not in [x.strip().strip('"') for x in of.group(1).split(',')]:
            continue  # UPDATE OF other columns: it does not fire when only col changes
        schema, _, fname = fn.rpartition('.')
        for f in ex.functions.get(fname, []):
            body = strip_comments(f.body)
            if f.schema == schema and (re.search(rf'\bnew\.{c}\s*:=\s*old\.{c}\b', body, re.I) or (
                    re.search(change, body, re.I) and re.search(r'\braise\s+exception\b', body, re.I))):
                return name
    return None


def admin_only_writes(ex, t):
    """Every API write policy on t requires an app_metadata role (set server-side): only app admins write it."""
    pols = [p for p in ex.policies if p.table == t and p.permissive and p.roles & API_ROLES
            and p.cmd in ('all', 'insert', 'update')]
    return bool(pols) and all(any(x and APP_META.search(x) and not USER_META.search(x) for x in (p.using, p.check))
                              and not any(x and USER_META.search(x) for x in (p.using, p.check)) for p in pols)


def read_text(f, text):
    """text with "quoted" names unquoted, and auth/vault tables qualified when f's search_path reaches them bare."""
    text = re.sub(r'"(\w+)"', r'\1', text)
    sp = re.search(r'search_path=(.*?)(?=\s+\w+=|$)', f.config or '')
    path = {x.strip().strip('"') for x in sp.group(1).split(',')} if sp else set()
    for schema in sorted({'auth', 'vault'} & path):
        names = 'decrypted_secrets' if schema == 'vault' else \
            'users|identities|sessions|refresh_tokens|mfa_factors|mfa_challenges|one_time_tokens|flow_state'
        text = re.sub(rf'\b(from|join)\s+({names})\b(?!\s*[.(])', rf'\1 {schema}.\2', text, flags=re.I)
    return text


def not_filtering(ex, code):
    """code without auth.uid() uses that filter nothing: a coalesce(param, auth.uid()) default the caller overrides,
    and INSERT ... VALUES rows (a log) when the function also reads or writes elsewhere."""
    code = re.sub(r'\b(?:coalesce|nullif)\s*\(\s*\w+\s*,\s*\(?\s*(?:select\s+)?auth\.(?:uid|jwt)\(\)\s*\)?\s*\)',
                  ' p ', code, flags=re.I)
    rest = re.sub(r'\binsert\s+into\b[^;]*?\bvalues\b[^;]*(?:;|$)', ' ', code, flags=re.I)
    return rest if WRITES.search(rest) or tables_read(ex, rest) or AUTH_TABLES.search(rest) else code


HTTP_CALL = re.compile(r'\b((?:net\.)?http_(?:get|post|put|patch|delete|head)|(?:extensions\.)?http)\s*\(', re.I)


def helpers_all(ex, f):
    """Functions f reaches through calls in exported bodies, f itself excluded. Matched by identity and schema (see
    called_functions): a private.x that f calls shares its bare name with public.x (overloads all count)."""
    own = search_path(f.config)
    called = called_functions(ex, qualified_calls(f.body), own[1] if own else ('public',))
    return sorted((h for h in called if h is not f), key=lambda h: (h.name, h.schema))


def object_findings(ex, tables, policy_calls):
    """Views and SECURITY DEFINER functions run with their owner's rights, so RLS does not apply to them."""
    out = []
    definers = {n for n, fs in ex.functions.items() if any(f.definer for f in fs)}
    for name, (kind, readers, definition) in sorted(ex.views.items()):
        readers &= API_ROLES
        if not readers or 'anyone' in tables.get(name, {}).get('select', []):
            continue
        who = ', '.join(sorted(readers))
        sensitive = sorted({m.lower() for m in AUTH_TABLES.findall(definition)})
        if kind != 'invoker' and sensitive and ' OR ' not in definition.upper() and OWN_ROW.search(definition):
            out.append(Finding('low', name, '-', ['select'],
                               f"view readable by {who} reads {', '.join(sensitive)} with its owner's rights, but "
                               "only the caller's own row", 'Prefer a public.profiles table with RLS; revoke select '
                               f'from anon if only signed-in users need it: revoke select on public.{qi(name)} from anon;'))
        elif kind != 'invoker' and sensitive:
            out.append(Finding('critical', name, '-', ['select'],
                               f"view readable by {who} reads {', '.join(sensitive)} with its owner's rights: it "
                               'exposes every account',
                               f'revoke select on public.{qi(name)} from anon, authenticated; keep user data in a '
                               "public.profiles table with RLS, or filter the view to where id = auth.uid()"))
        elif kind == 'materialized':
            out.append(Finding('high', name, '-', ['select'],
                               f'materialized view readable by {who}: materialized views have no RLS at all',
                               f'revoke select on public.{qi(name)} from anon, authenticated;'))
        elif kind != 'invoker':
            out.append(Finding('high', name, '-', ['select'],
                               f"view readable by {who} runs with its owner's rights, so the RLS of the tables "
                               'it reads does not apply', f'alter view public.{qi(name)} set (security_invoker = true);'))
        elif fns := sorted(reachable(ex, user_calls(norm(definition))) & definers):
            out.append(Finding('high', name, '-', ['select'],
                               f'view readable by {who} has security_invoker on, but calls SECURITY DEFINER '
                               f"{', '.join(n + '()' for n in fns)}, which reads tables without the caller's RLS",
                               'Make the function SECURITY INVOKER, or filter by auth.uid() inside it.'))

    dyn = {id(f): dynamic_sql(f.body, f.args) for f in all_functions(ex)}
    entry = {}  # helper name -> the RPC that reaches it
    for f in all_functions(ex):
        if f.schema == 'public' and f.executors & API_ROLES and f.kind == 'f' and f.returns not in ('trigger', 'event_trigger'):
            for h in helpers_all(ex, f):
                entry.setdefault(id(h), f)
    for f in sorted(all_functions(ex), key=lambda f: f.sig):
        code, bad = strip_comments(f.body), dyn[id(f)]
        if f.returns in ('trigger', 'event_trigger'):
            if (WRITES.search(code) or re.search(r'app_meta_?data\s*:=', code, re.I)) \
                    and APP_META.search(code) and USER_META.search(code):
                out.append(Finding('critical', f'{f.name}()', '-', [],
                                   'trigger copies user_metadata (set by the user at sign-up) into app_metadata, '
                                   'so every app_metadata check trusts user input',
                                   'Never derive roles from user_metadata; set them server-side with the service role.'))
            if bad:
                from_row = any(re.search(r'\b(?:new|old)\.', b, re.I) for b in bad)
                out.append(Finding(('critical' if f.definer else 'medium') if from_row else 'low', f'{f.name}()', '-', [],
                                   f'SQL injection: trigger {f.sig} EXECUTEs SQL built from {_spliced(bad)}'
                                   + ("; the row values come from whoever writes the table, and the trigger runs "
                                      "with its owner's rights" if from_row and f.definer else
                                      '; the row values come from whoever writes the table' if from_row else ''),
                                   SQLI_FIX))
            continue  # trigger functions cannot be called through the API
        callers = f.executors & API_ROLES
        exposed = f.schema == 'public' and callers and f.kind == 'f'
        where = f'callable by {", ".join(sorted(callers))} as /rest/v1/rpc/{f.name}'
        helpers = [h for h in helpers_all(ex, f) if dyn[id(h)]]
        picked = []
        if exposed:
            picked = (caller_tables(f.body, f.args) if f.definer else []) + [
                p for h in helpers_all(ex, f) if f.definer or h.definer for p in caller_tables(h.body, h.args)]
        table_fix = (f"Check the name against an allow-list before EXECUTE: if {picked[0]} not in ('...', '...') then "
                     "raise exception 'unknown table'; end if; then format('%I'). Quoting alone (%I, ::regclass) still "
                     'lets the caller pick auth.users.') if picked else ''
        if exposed and (bad or helpers):
            via = f'calls {helpers[0].sig}, which ' if not bad else ''
            owner = f.definer or (not bad and helpers[0].definer)
            out.append(Finding('critical' if owner else 'medium', f'{f.name}()', '-', [],
                               f'SQL injection: {f.sig} is {where} and {via}EXECUTEs SQL built from '
                               f'{_spliced(bad or dyn[id(helpers[0])])}; '
                               + ("it runs with its owner's rights, so the injected SQL bypasses RLS"
                                  if owner else "the injected SQL runs with the caller's rights"),
                               table_fix if owner and table_fix else SQLI_FIX))
            continue
        if exposed:
            owners = ([f] if f.definer else []) + [h for h in helpers_all(ex, f) if f.definer or h.definer]
            for t in sorted({t for h in owners for t in allow_list_tables(h.body, h.args)}):
                if how := api_writable(ex, t):
                    admins = admin_only_writes(ex, t)
                    if (names := registry_values(ex, t, owners)) is not None:
                        readable = {'anyone'} | (set() if f.executors & ANON_ROLES else {'authenticated'})
                        names = sorted(n for n in names if not readable & set(tables.get(n, {}).get('select', [])))
                        if not names:
                            continue  # enum or CHECK: only tables the matrix lets these callers read anyway
                    adds = (f"{', '.join(names)} (its enum or CHECK allows them)" if names else
                            'any table, auth.users included' + ('' if ex.has_columns else
                                                                ', unless the column is an enum or CHECK-limited '
                                                                '(this export has no column types)'))
                    out.append(Finding('low' if admins else 'high', f'{f.name}()', '-', [],
                                       f'{f.sig} is {where} and takes the table name or its allow-list from table {t}, '
                                       f'which API roles can write ({how}): '
                                       + (f'only app admins (app_metadata) pass those policies, but an admin can add '
                                          f'{adds}' if admins else f'a caller adds {adds}')
                                       + ", and the function reads it with its owner's rights",
                                       f'Make public.{qi(t)} read-only for anon and authenticated (no insert/update '
                                       f'policy, or revoke insert, update on public.{qi(t)} from anon, authenticated), '
                                       'or use a literal list.'))
        if picked:
            p = picked[0]
            out.append(Finding('high', f'{f.name}()', '-', [],
                               f'caller chooses the table: {f.sig} is {where} and uses `{p}` as a table name in '
                               "EXECUTE with its owner's rights. Quoting stops injection, not the choice: a caller can "
                               'name auth.users, vault.decrypted_secrets or any table whose RLS they want to skip',
                               table_fix + ' Or make the function SECURITY INVOKER.'))
        if bad:
            reached = entry.get(id(f))
            out.append(Finding('low', f'{f.name}()', '-', [],
                               f'{f.sig} EXECUTEs SQL built from {_spliced(bad)}; '
                               + (f'it is reached from /rest/v1/rpc/{reached.name} (reported there)' if reached else
                                  'it is not callable through the API, but check that no user-written value reaches it'),
                               SQLI_FIX))
        if not (f.definer and exposed):
            continue
        if f.name in policy_calls:
            hint = (f'Policies call it, so do not revoke execute from authenticated; move it out of the API: '
                    f'create schema if not exists private; alter function {f.sig} set schema private;')
        else:
            hint = (f'Move it to a schema the API does not expose, or: '
                    f'revoke execute on function {f.sig} from public, anon, authenticated;')
        if WRITES.search(code) and APP_META.search(code):
            out.append(Finding('critical', f'{f.name}()', '-', [],
                               f'SECURITY DEFINER function {where} writes app_metadata, so users can change the '
                               'claims every app_metadata check trusts', hint))
            continue
        helpers = helpers_all(ex, f)  # they run with the owner's rights too, invoker or not
        reads = read_text(f, ' '.join([code] + [strip_comments(h.body) for h in helpers]))
        sensitive = sorted({m.lower() for m in AUTH_TABLES.findall(reads)})
        registries = {t for h in [f] + helpers for t in allow_list_tables(h.body, h.args)}  # read for table names only
        read = sorted((tables_read(ex, reads) | set(sensitive) | {b for v in ex.views if re.search(
            rf'\b(?:from|join)\s+(?:public\.)?{re.escape(v)}\b', reads, re.I) for b in tables_read(ex, ex.views[v][2])})
                      - registries - {b for v in registries & set(ex.views) for b in tables_read(ex, ex.views[v][2])})
        filt = not_filtering(ex, code)
        guard_only = AUTH_REF.search(filt) and not AUTH_REF.search(SIGNED_IN_GUARD.sub(' ', filt))
        no_check = 'its only check is that the caller is signed in' if guard_only else 'it has no caller check' + (
            ' (auth.uid() only defaults a parameter or is only logged)' if AUTH_REF.search(code) and not AUTH_REF.search(filt) else '')
        # a helper counts only if it raises, f tests it in a condition, or f reads rows from it: logging auth.uid() checks
        # nothing. Its own helpers count toward its check (a definer RPC that raises unless is_member(...) is true).
        checked_by = [h for h in helpers if (b := strip_comments(h.body))
                      and AUTH_REF.search(SIGNED_IN_GUARD.sub(' ', hb := ' '.join([b] + [strip_comments(x.body)
                                                                                         for x in helpers_all(ex, h)])))
                      and not USER_META.search(hb) and (re.search(r'\braise\s+exception\b', b, re.I) or re.search(
                          r'(?:\b(?:if|elsif|where|when|and|or|not|in|from|join)\b|(?<![:<>!])=)\s*(?:\(\s*)?(?:select\s+)?'
                          rf'(?:not\s+)?(?:\w+\.)?{re.escape(h.name)}\s*\(', code, re.I))]
        if AUTH_REF.search(filt) and not guard_only:
            severity, why = 'low', 'it reads the caller identity; check that it filters by it'
        elif checked_by:  # a signed-in guard often comes first: the helper is the real check
            severity, why = 'low', (f'it checks the caller through {checked_by[0].schema}.{checked_by[0].name}(); '
                                    'confirm that check filters or raises')
        elif http := HTTP_CALL.search(code):
            privileged = re.search(r'authorization|apikey|api_key|service_role|secret', code, re.I)
            severity, why = ('high' if privileged else 'medium'), (
                f'{no_check} and sends HTTP requests ({http.group(1)}) for any caller'
                + (', with a credential the function supplies' if privileged else ''))
        elif WRITES.search(filt):
            severity, why = 'high', f'{no_check} and changes data'
        elif read and f.returns != 'boolean':
            severity = 'critical' if sensitive and SETS.search(f.returns.strip()) else 'high'
            why = f"{no_check} and returns data from {', '.join(read)}"
        elif read:
            severity, why = 'low', f"{no_check}; it answers yes/no questions about {', '.join(read)}"
        elif picked or bad:
            continue  # the table it reads is the one the caller names: reported above
        elif re.search(r'\bexecute\b|query_to_xml|table_to_xml', code, re.I):
            severity, why = 'low', f'{no_check}; it reads tables only through dynamic SQL, which rlscheck does not list' + (
                f"; it reads, without RLS, every table named in {', '.join(sorted(registries))}: "
                'check that no table there holds data the callers may not read' if registries else '')
        else:
            severity, why = 'low', f'{no_check} but reads no table'
        out.append(Finding(severity, f'{f.name}()', '-', [],
                           f"SECURITY DEFINER function {where}: it runs with its owner's rights, so RLS does not "
                           f'apply inside; {why}', hint))
    return out


def authority_findings(ex, api, admin_calls, admin_reads=None):
    """A table that decides admin access (read inside an admin helper or by an admin policy) must not be writable.
    admin_reads: {table: policy name} for tables admin policies read directly."""
    out, sources = [], {}
    for fn in sorted(admin_calls):
        for t in sorted({t for n in reachable(ex, [fn]) for f in ex.functions.get(n, []) for t in tables_read(ex, f.body)}):
            sources.setdefault(t, f'inside {fn}()')
    for t, pol in sorted((admin_reads or {}).items()):
        sources.setdefault(t, f'read by policy "{pol}"')
    for t, where in sources.items():
        if not any(o == t and g in ('authenticated', 'public') and privs & {'INSERT', 'UPDATE'}
                   for o, g, privs in ex.grants) and not col_writers(ex, t):
            continue  # no write grant on the table or any of its columns
        for p in api:
            if p.table == t and p.permissive and p.cmd in ('all', 'insert', 'update'):
                out.append(Finding('high', t, p.name, [p.cmd] if p.cmd != 'all' else ['insert', 'update'],
                                   f'admin access is decided from this table ({where}), and this policy lets '
                                   'users write it: they may be able to give themselves the admin role',
                                   f'Keep roles in a table users cannot write (no insert/update policy), or: revoke '
                                   f'insert, update on public.{qi(t)} from authenticated; and grant only harmless columns'))
    return out


def membership_findings(ex, tables, api):
    """Members who can rewrite their own membership row can change the role or team other policies trust."""
    out = []
    owners = {s['membership_table']: s for s in tables.values() if 'membership_table' in s}
    for m, s in sorted(owners.items()):
        role, team = s.get('membership_role_column', 'role'), s.get('membership_team_column', 'team_id')
        cols, table_grant = [role, team], any(o == m and g in ('authenticated', 'public') and 'UPDATE' in privs
                                              for o, g, privs in ex.grants)
        if not table_grant:  # only column grants (grant update (muted) on ...) let users update it
            cols = [c for c in cols if c in col_writers(ex, m, {'UPDATE'})]
        for p in api:
            if not cols or p.table != m or not p.permissive or applicable(p, 'update') is None:
                continue
            text = norm(p.check or p.using or '')
            if not (loose := [c for c in cols if not re.search(own_col(c, m), text)]):
                continue
            frozen = {c: frozen_by_trigger(ex, m, c) for c in loose}
            if not (open_ := [c for c in loose if not frozen[c]]):
                out.append(Finding('review', m, p.name, ['update'],
                                   f'members can update their own membership row; trigger '
                                   f"{', '.join(sorted(set(frozen.values())))} appears to reject changes to "
                                   f"{', '.join(loose)}: check by hand that it covers every case"))
                continue
            can = ' or '.join(x for c, x in ((role, 'promote themselves'), (team, 'move into another team'))
                              if c in open_)
            out.append(Finding('high', m, p.name, ['update'],
                               f'members can rewrite their own membership row, including {", ".join(open_)}: '
                               f'a member can {can}; RLS cannot limit columns',
                               f'revoke update on public.{qi(m)} from authenticated; then grant update only on '
                               'harmless columns, e.g. grant update (muted) on ... to authenticated' if table_grant else
                               f"revoke update ({', '.join(open_)}) on public.{qi(m)} from authenticated;"))
    return out


def policy_ctx(p, spec):
    return Ctx(p.table, spec, p.roles, "->> 'sub'" in f'{p.using} {p.check}')


def fails(p, cmd, spec, roles=None):
    """The Problem if policy p, applied to cmd, does not enforce the matrix (roles: who reaches it), else None."""
    ctx = policy_ctx(p, spec)._replace(roles=roles if roles is not None else p.roles)
    for x in applicable(p, cmd) or []:
        if x and (r := check(norm(x), spec[cmd], ctx)):
            return r
    return None


def narrowed_by(api, p, cmd, spec):
    """A restrictive policy that enforces the matrix for cmd on every role permissive policy p reaches."""
    for q in api:
        if q.table == p.table and not q.permissive and all(applicable(q, cmd) or [None]) \
                and ('public' in q.roles or ('public' not in p.roles and p.roles <= q.roles)) \
                and fails(q, cmd, spec, p.roles) is None:
            return q
    return None


def analyze(ex, tables, matrix=True):
    """matrix=False (--no-matrix): tables is empty and only the rules that need no matrix report."""
    out = []
    for t in sorted(ex.rls):
        if not ex.rls[t]:
            fix = f'alter table public.{qi(t)} enable row level security; then add policies per the matrix'
            held = {g: privs for o, g, privs in ex.grants if o == t}
            cmds = [c for c in COMMANDS if any(c.upper() in p for p in held.values())]
            if cmds:
                roles = sorted(g for g, p in held.items() if p & {c.upper() for c in COMMANDS})
                who = ', '.join(roles)
                out.append(Finding('high', t, '-', cmds, f'RLS is disabled and {who} hold table grants: '
                                   'through the API they reach every row, the anon key included' if 'anon' in roles
                                   else f'RLS is disabled and {who} hold table grants: every signed-in user reaches '
                                   'every row', fix))
            else:  # new projects can opt out of automatic API grants
                out.append(Finding('low', t, '-', [], 'RLS is disabled; the API roles hold no grants on it today, but '
                                   'any later grant exposes every row', fix))
        if matrix and t not in tables:
            out.append(Finding('medium', t, '-', [], 'table is not in the access matrix, so it cannot be judged',
                               'Add the table to the matrix.'))
    for t in sorted(set(tables) - set(ex.rls) - set(ex.views)):
        out.append(Finding('medium', t, '-', [], 'in the matrix but not in the export: wrong project or schema, '
                           'a renamed table, or an incomplete export', 'Check the export and the matrix.'))

    api = [p for p in ex.policies if p.roles & API_ROLES]
    policy_calls, policy_refs, admin_calls, admin_reads = set(), set(), set(), {}
    for p in api:
        cmds = list(COMMANDS) if p.cmd == 'all' else [p.cmd]
        exprs = [norm(x) for x in (p.using, p.check) if x]
        called = {n for x in exprs for n in user_calls(x)}
        policy_calls |= called
        policy_refs |= {c for x in exprs for c in qualified_calls(x)}
        spec = tables.get(p.table)
        tainted = sorted(n for n in reachable(ex, called)
                         if any(USER_META.search(f.body) for f in ex.functions.get(n, [])))
        if tainted or any(USER_META.search(x) for x in exprs):
            where = f" (inside {', '.join(n + '()' for n in tainted)})" if tainted else ''
            fix = 'Move the flag to app_metadata (writable only with the service role).'
            if p.permissive:
                out.append(Finding('critical', p.table, p.name, cmds,
                                   f'authorization reads user_metadata{where}, which every user can edit on their own account', fix))
            elif spec is None or any('custom' in spec[c] or any(q.table == p.table and q.permissive and q.roles & p.roles
                                                                and fails(q, c, spec) for q in api) for c in cmds):
                out.append(Finding('critical', p.table, p.name, cmds,
                                   f'restrictive policy decides access from user_metadata{where}, which every user can '
                                   'edit on their own account, and the permissive policies do not stop them on their own', fix))
            else:
                out.append(Finding('medium', p.table, p.name, cmds,
                                   f'restrictive policy reads user_metadata{where}, which every user can edit; the permissive '
                                   'policies enforce the matrix on their own today, so it must never become the only check', fix))
        if not p.permissive:
            out.append(Finding('review', p.table, p.name, cmds,
                               'restrictive policy: not analysed (it can only narrow what permissive policies allow)'))
            continue
        if spec is None:
            if not matrix and p.cmd in ('select', 'all') and p.using is not None \
                    and re.sub(r'[()\s]', '', norm(p.using)).lower() == 'true':
                out += open_read_findings(ex, p)
            if not matrix and p.cmd != 'select' and (p.check if p.cmd == 'insert' else p.using) is not None \
                    and re.sub(r'[()\s]', '', norm(p.check if p.cmd == 'insert' else p.using)).lower() == 'true':
                writes = ['insert', 'update', 'delete'] if p.cmd == 'all' else [p.cmd]
                reach = expand_roles(p.roles) if p.cmd in ('all', 'insert') else others_rows_readable(api, p)
                anyone = 'anon' in reach if p.cmd != 'insert' else bool(p.roles & ANON_ROLES)
                hidden = '' if reach else (
                    ', but today it reaches only rows the caller can already see: an update or delete with a WHERE '
                    'clause also has to pass the select policies, and Supabase rejects one without a WHERE. It opens up '
                    'as soon as a select policy shows other people\'s rows')
                # insert-only is usually a sign-up or contact form; update/delete reach rows other people wrote
                sev = 'low' if p.cmd == 'insert' or not reach else 'high' if anyone else 'medium'
                who = 'anyone with the anon key' if bool(p.roles & ANON_ROLES) and (anyone or not reach) else 'any signed-in account'
                out.append(Finding(sev, p.table, p.name, writes,
                                   f"write policy is always true for {who}{hidden}" if hidden else f"write policy is always true: {who} can {'/'.join(writes)} every row; without a "
                                   'matrix rlscheck cannot tell whether that is intended (for example an internal tool where '
                                   'every account is staff)',
                                   'Tie it to the row, e.g. using (owner_id = (select auth.uid())), or add the table '
                                   'to a matrix that allows it.'))
            continue
        problems = {}
        for cmd in COMMANDS:
            if r := fails(p, cmd, spec):
                if q := narrowed_by(api, p, cmd, spec):
                    r = Problem(f'restrictive policy "{q.name}" enforces the matrix here; without it: {r.text}', '', 'info')
                problems.setdefault(r, []).append(cmd)
        for r, bad in problems.items():
            out.append(Finding(r.severity, p.table, p.name, bad, r.text, r.hint))
        if any(w == 'admin' for cmd in COMMANDS if applicable(p, cmd) is not None for w in spec[cmd]):
            admin_calls |= {n for n in called if n in ex.functions}
            for t in {t for x in exprs for t in admin_tables(x)} & set(ex.rls):
                admin_reads.setdefault(t, p.name)
        if not problems and any(' OR ' in x and len(split_top(x, 'OR')) == 1 for x in exprs):
            out.append(Finding('review', p.table, p.name, cmds,
                               'uses OR inside a sub-select; rlscheck only checks top-level OR branches'))

    for t, spec in sorted(tables.items()):
        if not ex.rls.get(t):
            continue
        for cmd in COMMANDS:
            granted = any(p.table == t and p.permissive and applicable(p, cmd) is not None for p in api)
            if spec[cmd] != ['none'] and not granted:
                out.append(Finding('info', t, '-', [cmd], f"matrix allows {cmd} ({' or '.join(spec[cmd])}) "
                                   'but no policy grants it, so clients cannot do it'))
    out += (object_findings(ex, tables, policy_calls) + source_hygiene(ex, {id(f) for f in called_functions(ex, policy_refs)}) + membership_findings(ex, tables, api)
            + authority_findings(ex, api, admin_calls, admin_reads) + grant_findings(ex.grants))
    return sorted(out, key=lambda f: (SEVERITIES.index(f.severity), f.table, f.policy))


# ---------------------------------------------------------------- output

def md(s):
    return str(s).replace('|', '\\|').replace('\n', ' ')


def render(findings, export, matrix):
    counts = [f'{n} {s}' for s in SEVERITIES if (n := sum(f.severity == s for f in findings))]
    lines = ['# rlscheck report', '', f'- Export: `{export}`', f'- Matrix: `{matrix}`' if matrix else '- Matrix: none (only rules that need no matrix ran)',
             f"- Result: {', '.join(counts) or 'no findings'}", '']
    if findings:
        lines += ['| # | Severity | Table | Policy | Commands | Problem | Fix hint |',
                  '|---|---|---|---|---|---|---|']
        for i, f in enumerate(findings, 1):
            cells = [i, f.severity.upper(), f.table, f.policy, ', '.join(f.commands) or '-', f.problem, f.hint or '-']
            lines.append('| ' + ' | '.join(md(c) for c in cells) + ' |')
        lines.append('')
    lines.append('Static check of exported policy text against the matrix. It cannot prove the app is secure: '
                 'check REVIEW rows by hand. ' + NOT_COVERED)
    return '\n'.join(lines) + '\n'


def main(argv=None):
    ap = argparse.ArgumentParser(prog='rlscheck', description='Check Supabase RLS policies against an access matrix.')
    ap.add_argument('export', help='CSV produced by export-policies.sql')
    ap.add_argument('matrix', nargs='?', help='access matrix (TOML)')
    ap.add_argument('--no-matrix', action='store_true',
                    help='no matrix: run only the rules that do not need one (RLS off, definer functions, secrets, '
                         'user_metadata, search_path, injection); policies are not judged')
    ap.add_argument('--fail-on', choices=[*SEVERITIES[:5], 'never'], default='high',
                    help='exit 1 when a finding at or above this severity exists (default: high)')
    a = ap.parse_args(argv)
    if (a.matrix is None) != a.no_matrix:
        print('rlscheck: give a matrix file or --no-matrix (not both)', file=sys.stderr)
        return 2
    try:
        findings = (analyze(load_export(a.export), {}, matrix=False) if a.no_matrix
                    else analyze(load_export(a.export), load_matrix(a.matrix)))
        report = render(findings, a.export, a.matrix)
        if hasattr(sys.stdout, 'reconfigure'):  # a Windows pipe or file defaults to cp1252: names and paths are UTF-8
            sys.stdout.reconfigure(encoding='utf-8')
        sys.stdout.write(report)
    except InputError as e:
        print(f'rlscheck: {e}', file=sys.stderr)
        return 2
    except Exception:  # never exit 1 on a crash: CI would read it as "findings"
        traceback.print_exc()
        print('rlscheck: internal error (please report it with the traceback above)', file=sys.stderr)
        return 3
    if a.fail_on == 'never':
        return 0
    limit = SEVERITIES.index(a.fail_on)
    return 1 if any(SEVERITIES.index(f.severity) <= limit for f in findings) else 0


if __name__ == '__main__':
    sys.exit(main())
