#!/usr/bin/env python3
"""rlscheck: static audit of Supabase RLS policies against an intended access matrix.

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
from dataclasses import dataclass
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
JWT_CLAIM = re.compile(r"auth\.jwt\(\) ->>? '(\w+)'")
USER_SET_CLAIMS = {'email', 'phone'}  # changeable by the user (with confirmation, if enabled)
NON_ADMIN_CLAIMS = {'sub', 'role', 'aud', 'iss', 'exp', 'iat', 'aal', 'amr', 'session_id', 'is_anonymous'}
BUILTINS = {'coalesce', 'nullif', 'lower', 'upper', 'length', 'array_length', 'cardinality', 'now',
            'current_setting', 'split_part', 'foldername', 'filename', 'extension', 'jsonb_array_elements_text'}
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
        # utf-8-sig: exports saved on Windows / by spreadsheet tools often start with a BOM
        with open(path, newline='', encoding='utf-8-sig') as f:
            text = f.read()
    except OSError as e:
        raise InputError(f'cannot read export {path}: {e}') from e
    except UnicodeDecodeError as e:
        raise InputError(f'{path}: not UTF-8 text; download the result again as CSV (UTF-8)') from e
    header = text.split('\n', 1)[0]
    delimiter = max(',;\t', key=header.count)  # spreadsheet tools in some locales save with ; or tabs
    ex = Export([], {}, [], {}, {})
    try:
        reader = csv.DictReader(io.StringIO(text, newline=''), delimiter=delimiter)
        missing = EXPORT_COLUMNS - set(reader.fieldnames or [])
        if missing:
            raise InputError(f'{path}: missing columns {sorted(missing)}; '
                             'was it produced by export-policies.sql?')
        for row in reader:
            obj, kind, detail = row['object'] or '', row['kind'] or '', row['detail'] or ''
            if kind == '(rls)':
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
            else:
                ex.policies.append(Policy(
                    table=obj, name=kind, cmd=detail.lower(), roles=parse_roles(row['roles']),
                    using=row['using_expr'] or None, check=row['check_expr'] or None,
                    permissive=(row['permissive'] or 'PERMISSIVE').upper() == 'PERMISSIVE'))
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
            data = tomllib.load(f)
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
    prev = None
    while e != prev:  # the rewrites feed each other: ( SELECT (auth.uid())::text AS uid)
        prev = e
        e = re.sub(r'\( ?SELECT (auth\.\w+\(\))(?: AS \w+)? ?\)', r'\1', e)  # initPlan: (select auth.uid())
        e = re.sub(r'\(((?:\w+\.)?\w+(?:\(\))?)\)::\w+', r'\1', e)  # (owner_id)::text, (auth.uid())::text
        e = re.sub(r"('[^']*')::[\w\[\]]+", r'\1', e)  # 'admin'::text
    return re.sub(rf' IN {UID}', ' = auth.uid()', e)  # owner_id IN (select auth.uid())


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
    return [name for schema, name in re.findall(r'(?<![\w.])(?:(\w+)\.)?(\w+)\(', e)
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


def team_problem(e, ctx, role):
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
        for found in re.finditer(rf'(?:FROM|JOIN) {re.escape(m)}(?: (?!{NOT_ALIAS})(\w+))?(?![\w.])', sub):
            a = found.group(1) or m  # the alias this sub-select gives the membership table
            col = lambda c: rf'(?<![\w.]){re.escape(a)}\.{re.escape(c)}(?![\w(])'  # noqa: E731
            uid = (re.search(rf'{col(mu)} = {UID}|{UID} = {col(mu)}', sub)
                   or (before.endswith('auth.uid() IN ') and sub.startswith(f'( SELECT {a}.{mu} FROM')))
            team = (re.search(rf'{col(mt)} = (?:{row_team})|(?:{row_team}) = {col(mt)}', sub)
                    or (re.search(rf'(?:{row_team}) IN $', before) and sub.startswith(f'( SELECT {a}.{mt} FROM')))
            has_role = not role or re.search(rf"{col(mr)} = '{re.escape(role)}'", sub)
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
    return Problem('does not check an admin flag from app_metadata or a server-set JWT claim', hint)


def atom(e, want, ctx):
    """None if the AND/OR-free expression e enforces expectation want, else a Problem."""
    base, _, role = want.partition(':')
    anon = bool(ctx.roles & ANON_ROLES)
    if base in ('anyone', 'custom'):
        return None
    if base == 'none':
        return Problem('grants this command, but the matrix says clients must not',
                       'Drop the policy, or restrict it to service_role.')
    if base == 'authenticated':
        if not anon or AUTH_REF.search(e):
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
        hint = (f"Use: {qi(col)} = (select auth.jwt()->>'sub')" if ctx.text_ids else
                f'Use: {qi(col)} = (select auth.uid()) (text column: {qi(col)} = (select auth.uid()::text))')
        problem = Problem(f'rows are not tied to {col} = auth.uid(){why}', hint)
    elif base == 'team':
        if (problem := team_problem(e, ctx, role)) is None:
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
    problems = [atom(e, w, ctx) for w in wants]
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


def tables_read(ex, body):
    names = '|'.join(re.escape(t) for t in sorted(ex.rls, key=len, reverse=True))
    if not names:
        return set()
    return {m.group(1) for m in re.finditer(rf'\b(?:from|join)\s+(?:public\.)?"?({names})\b', body, re.I)}


# ---------------------------------------------------------------- function source checks

AUTH_TABLES = re.compile(r'\b(?:auth\.(?:users|identities|sessions|refresh_tokens|mfa_factors|mfa_challenges|'
                         r'one_time_tokens|flow_state|sso_providers|audit_log_entries)|vault\.decrypted_secrets)\b', re.I)
# comments, dollar-quoted text, E'...' and '...' literals, in order of appearance
TOKENS = re.compile(r"--[^\n]*|/\*.*?\*/|\$(\w*)\$.*?\$\1\$|(?<!\w)[eE]'(?:[^'\\]|\\.|'')*'|'(?:[^']|'')*'", re.S)
EXECUTE = re.compile(r'\bexecute\s+(?!on\b|function\b|procedure\b)(.+?)(?:;|$)', re.I | re.S)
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


def _guarded(name, masked, d):
    """name is checked against a fixed list: literal values (or a registry table), with the right polarity."""
    n = re.escape(name)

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
    lhs = rf"\b{n}\b(?:\s*::\s*\w+)?\s*"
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
    for m in re.finditer(rf"\b(not\s+)?exists\s*\(\s*(select\b(?:[^()]|\([^()]*\))*?=\s*{n}\b(?:[^()]|\([^()]*\))*)\)", masked, re.I):
        if not CATALOG.search(m.group(2)) and bool(m.group(1)) == bool(re.search(r'\b(?:raise|return)\b', branch(m.end()), re.I)):
            d.guard_regs.setdefault(name, set()).update(
                strip_public(t) for t in re.findall(r'\bfrom\s+((?:\w+\.)?\w+)', m.group(2), re.I))
            return True
    m = re.search(rf"\bcase\s+{n}\s+when\b(.*?)\bend\s+case\b", masked, re.I | re.S)
    return bool(m and re.search(r'\belse\b.*\braise\b', m.group(1), re.I | re.S))


def _parse(body, args):
    """Mask literals and comments; collect types, assignments, caller-controlled names and guards."""
    lits = []

    def mask(m):
        t = m.group(0)
        if t[:2] in ('--', '/*'):
            return ' '
        lits.append(t[2:-1] if t[0] in 'eE' else t[1:-1] if t[0] == "'" else t)
        return f"'#{len(lits) - 1}'"
    masked = TOKENS.sub(mask, body)
    safe, assigned, names = set(), {}, set()
    for a in _top_split(args, ','):
        words = re.sub(r'^(?:in|out|inout|variadic)\s+', '', a, flags=re.I).split(None, 1)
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
            if _sub_tables(query):
                assigned.setdefault(var.lower(), []).append(query)
                continue
        sources.setdefault(var.lower(), []).append(src)
    d = _Dyn(lits, assigned, safe, set(), {}, sources)
    grown = True
    while grown:  # taint: variables whose value is built from a caller-controlled name
        grown = False
        for var, exprs in list(assigned.items()) + list(sources.items()):
            if var not in names and any(any(re.search(rf'\b{re.escape(x)}\b', e, re.I) for x in names)
                                        and not _is_constant(e, d, subquery=True) for e in exprs):
                names.add(var)
                grown = True
    guards = {x for x in names if _guarded(x, masked, d)}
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
        return {x for x in names if re.search(rf'\b{re.escape(x)}\b', expr, re.I)}

    def lit(part):
        return d.lits[int(part[2:-1])] if re.fullmatch(r"'#\d+'", part.strip()) else None

    def slot(e, prefix, stack):  # a value spliced into the SQL text at the end of prefix
        bare = e.strip('() ').lower()
        at_table = REG_CAST.search(e) or _relation_at(prefix)
        if at_table:  # a name checked against, or read from, a table: that table must not be writable
            for x, tables in d.guard_regs.items():
                if re.search(rf'\b{re.escape(x)}\b', e, re.I):
                    d.registries.update(tables)
        fixed = [e] if _is_constant(e, d, subquery=True) else d.assigned[bare] if bare in d.assigned and bare not in \
            names and all(_is_constant(x, d, subquery=True) for x in d.assigned[bare]) else None
        if fixed is not None:  # a literal, a CASE of literals, a registry lookup
            if at_table:
                d.registries.update(t for x in fixed for t in _sub_tables(x))
            return prefix + '\x00'
        if at_table and (rec := re.fullmatch(r'(\w+)(?:\.\w+)?', bare)) and rec.group(1) in d.sources:
            d.registries.update(t for x in d.sources[rec.group(1)] for t in _sub_tables(x))  # FOR r IN SELECT .. FROM t
        if re.fullmatch(r'\w+', bare) and bare in d.assigned and bare not in stack:
            for x in d.assigned[bare]:
                walk(x, prefix, stack | {bare})
        elif at_table:
            hits.update(refs(e))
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
]
JWT = re.compile(r'\beyJ[\w-]{10,}\.(eyJ[\w-]{10,})\.[\w-]{10,}')
GENERIC_SECRET = re.compile(r"""(?<![A-Za-z0-9])(\w*(?:key|secret|token|passw(?:or)?d|pwd)\w*)['"]?"""
                            r"""(?:\s+\w+(?:\(\d+\))?)?\s*(?::=|=>|=|,)\s*'([^'\s]{16,})'""", re.I)
BEARER = re.compile(r"'Bearer\s+([^'\s]{16,})'")
NOT_SECRET_NAME = re.compile(r'(?:_url|_uri|_endpoint|_id|_type|_name|_provider|_column|_table)$', re.I)
NOT_SECRET_VALUE = re.compile(r'^(?:[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}'     # uuid
                              r'|https?://[^@?]*'                                    # url without credentials
                              r'|[a-z][a-z0-9]*(?:[_.-][a-z0-9]+)+'                  # snake/kebab identifier
                              r'|(?:sb_publishable_|pk_(?:live|test)_).*)$')         # public by design
PASSWORD_HASH = re.compile(r'^\$(?:2[abxy]|argon2\w*)\$')
HEADER_SECRET = re.compile(r"request\.headers.*?\)\s*(?:=|<>|!=)\s*'([^']{12,})'"
                           r"|'([^']{12,})'(?:::\w+)?\s*(?:=|<>|!=)\s*\(*\s*\(?current_setting\('request\.headers", re.I | re.S)


def _fingerprint(value):
    return f'{value[:4]}... ({len(value)} chars)'


def secrets_in(text):
    """(severity, description) for secret-looking values; never the value itself."""
    found, seen = [], set()
    for severity, label, pattern in SECRET_FORMATS:
        for m in re.finditer(pattern, text):
            seen.add(m.group(0))
            found.append((severity, f'{label} {_fingerprint(m.group(0))}'))
    for m in JWT.finditer(text):
        seen.add(m.group(0))
        try:
            payload = m.group(1)
            role = json.loads(base64.urlsafe_b64decode(payload + '=' * (-len(payload) % 4))).get('role')
        except (ValueError, AttributeError):
            role = None
        if role == 'anon':
            continue  # the anon key ships in every frontend bundle
        found.append(('high' if role == 'service_role' else 'medium',
                      f"JWT with role {role or 'unknown'} {_fingerprint(m.group(0))}"
                      + (', which bypasses RLS on every table,' if role == 'service_role' else '')))
    candidates = [(m.group(1), m.group(2)) for m in GENERIC_SECRET.finditer(text)] + \
                 [('Bearer', m.group(1)) for m in BEARER.finditer(text)]
    for name, value in candidates:
        if any(value in s or s in value for s in seen) or value.startswith('#'):
            continue
        seen.add(value)
        if PASSWORD_HASH.match(value):
            found.append(('low', f'password hash {_fingerprint(value)} (a fixed default password?)'))
        elif not (NOT_SECRET_NAME.search(name) or NOT_SECRET_VALUE.match(value)) \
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
        if name.lower() in REL_KEYWORDS | ctes or _not_relation(masked[:m.start(2)]) \
                or (m.group(1) or '').lower() == 'update' and re.search(r'\bfor\s+(?:no\s+key\s+)?$', before, re.I):
            continue
        out.append(name)
    for m in re.finditer(r'\bfrom\s+', masked, re.I):  # FROM a, b: later items of a comma list
        if _not_relation(masked[:m.end()]):
            continue
        clause = re.split(r'\b(?:where|group|order|limit|having|window|union|returning|on|join|into|for|loop)\b|[;)]',
                          masked[m.end():], maxsplit=1, flags=re.I)[0]
        out += [n.strip('"') for n in re.findall(r',\s*("[^"]+"|[A-Za-z_]\w*)(?![\w"])(?!\s*[.(])', clause)
                if n.lower() not in REL_KEYWORDS | ctes]
    return out + _dynamic_relations(body)


def _dynamic_relations(body):
    """Unqualified tables in the literal text of EXECUTE statements (variables holding the text included).
    shortcut: names spliced in with %I or || stay unseen, upgrade to resolving constant format() args if needed."""
    if not re.search(r'\bexecute\b|query_to_xml|table_to_xml', body, re.I):
        return []
    masked, d, _ = _parse(body, '')

    def text(expr, stack=frozenset()):
        out = ''
        for part in _top_split(expr.strip(), '||'):
            p, v = part.strip(), part.strip('() ').lower()
            if m := re.fullmatch(r"'#(\d+)'(?:\s*::\s*\w+)?", p):
                out += d.lits[int(m.group(1))].replace("''", "'")
            elif re.match(r'format\s*\(', p, re.I) and (args := _call_args(p)) and re.fullmatch(r"'#\d+'", args[0]):
                out += PLACEHOLDER.sub(' \x01 ', d.lits[int(args[0][2:-1])])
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


def source_hygiene(ex, policy_helpers=frozenset()):
    """Secrets and search_path: checks that apply to all exported source, callable through the API or not.
    policy_helpers: functions policies reach; an invoker one decides RLS with the caller's own pg_temp."""
    out = []
    for f in sorted(all_functions(ex), key=lambda f: f.sig):
        for severity, what in secrets_in(strip_comments(f.body)):
            out.append(Finding(severity, f'{f.name}()', '-', [],
                               f'{f.sig} has a {what} in its source. Function source is readable by every '
                               'database role and is kept in dumps and migration files', SECRET_FIX))
        if f.definer and f.config and (sp := re.search(r'search_path=(.*?)(?=\s+\w+=|$)', f.config)):
            path = [x.strip().strip('"') for x in sp.group(1).split(',')]
            loose = sorted(set(unqualified_relations(f.body)) | {t for h in helpers_all(ex, f) if not h.config
                                                                   or 'search_path=' not in h.config
                                                                   for t in unqualified_relations(h.body)})
            if path != [''] and path[-1] != 'pg_temp' and loose:
                out.append(Finding('low', f'{f.name}()', '-', [],
                                   f"SECURITY DEFINER {f.sig} sets search_path={sp.group(1)} without pg_temp last and names "
                                   f"{', '.join(loose[:3])} without a schema: Postgres searches pg_temp first, so in a "
                                   'direct SQL session any role can shadow them with a temporary table and change what '
                                   "the function sees (not possible through the REST API)",
                                   (f"alter function {f.sig} set search_path = {', '.join(x for x in path if x != 'pg_temp')}"
                                    f", pg_temp; (or search_path = '' with every table, function and operator "
                                    'schema-qualified)') if set(path) - {'public', 'pg_temp'} else
                                   (f"alter function {f.sig} set search_path = ''; and write public.{loose[0]}, or: "
                                    f"alter function {f.sig} set search_path = public, pg_temp;")))
        if not f.definer and f.name in policy_helpers and (loose := sorted(set(unqualified_relations(f.body)))):
            sp = re.search(r'search_path=(.*?)(?=\s+\w+=|$)', f.config or '')
            path = [x.strip().strip('"') for x in sp.group(1).split(',')] if sp else None
            if path is None or path != [''] and path[-1] != 'pg_temp':
                out.append(Finding('low', f'{f.name}()', '-', [],
                                   f"{f.sig} is reached from a policy and names {', '.join(loose[:3])} without a schema"
                                   + (f' under search_path={sp.group(1)} without pg_temp last' if sp else '')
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
    if not roles:
        return None  # no table-level write grant: column grants (not exported) decide
    if ex.rls.get(t) is False:
        return f"RLS is off and {', '.join(roles)} hold INSERT/UPDATE"
    pols = sorted((p for p in ex.policies if p.table == t and p.permissive and p.roles & API_ROLES
                   and p.cmd in ('all', 'insert', 'update')), key=lambda p: p.name)
    return f"policy {', '.join(chr(34) + p.name + chr(34) for p in pols)}" if pols else None


def admin_only_writes(ex, t):
    """Every API write policy on t requires an app_metadata role (set server-side): only app admins write it."""
    pols = [p for p in ex.policies if p.table == t and p.permissive and p.roles & API_ROLES
            and p.cmd in ('all', 'insert', 'update')]
    return bool(pols) and all(any(x and APP_META.search(x) and not USER_META.search(x) for x in (p.using, p.check))
                              and not any(x and USER_META.search(x) for x in (p.using, p.check)) for p in pols)


def helpers_all(ex, f):
    """Functions f reaches through calls in exported bodies, f itself excluded."""
    return [h for n in sorted(reachable(ex, [f.name]) - {f.name}) for h in ex.functions.get(n, [])]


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
            for h in sorted(reachable(ex, [f.name]) - {f.name}):
                entry.setdefault(h, f)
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
        helpers = [h for n in sorted(reachable(ex, [f.name]) - {f.name}) for h in ex.functions.get(n, []) if dyn[id(h)]]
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
                    out.append(Finding('low' if admins else 'high', f'{f.name}()', '-', [],
                                       f'{f.sig} is {where} and takes the table name or its allow-list from table {t}, '
                                       f'which API roles can write ({how}): '
                                       + ('only app admins (app_metadata) pass those policies, but an admin can add '
                                          'any table, auth.users included' if admins else
                                          'a caller adds any table, auth.users included, unless the column is an enum '
                                          'or CHECK-limited (the export has no column types)')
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
            reached = entry.get(f.name)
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
        sensitive = sorted({m.lower() for m in AUTH_TABLES.findall(code)})
        read = sorted(tables_read(ex, code) | set(sensitive))
        guard_only = AUTH_REF.search(code) and not AUTH_REF.search(SIGNED_IN_GUARD.sub(' ', code))
        no_check = 'its only check is that the caller is signed in' if guard_only else 'it has no caller check'
        if AUTH_REF.search(code) and not guard_only:
            severity, why = 'low', 'it reads the caller identity; check that it filters by it'
        elif WRITES.search(code):
            severity, why = 'high', f'{no_check} and changes data'
        elif read and f.returns != 'boolean':
            severity = 'critical' if sensitive and SETS.search(f.returns.strip()) else 'high'
            why = f"{no_check} and returns data from {', '.join(read)}"
        elif read:
            severity, why = 'low', f"{no_check}; it answers yes/no questions about {', '.join(read)}"
        else:
            severity, why = 'low', f'{no_check} but reads no table'
        out.append(Finding(severity, f'{f.name}()', '-', [],
                           f"SECURITY DEFINER function {where}: it runs with its owner's rights, so RLS does not "
                           f'apply inside; {why}', hint))
    return out


def authority_findings(ex, api, admin_calls):
    """A table that decides admin access (read inside an admin helper) must not be writable by users."""
    out = []
    for fn in sorted(admin_calls):
        for t in sorted({t for n in reachable(ex, [fn]) for f in ex.functions.get(n, []) for t in tables_read(ex, f.body)}):
            if not any(o == t and g in ('authenticated', 'public') and privs & {'INSERT', 'UPDATE'}
                       for o, g, privs in ex.grants):
                continue  # no table-level write grant: column grants (not exported) decide
            for p in api:
                if p.table == t and p.permissive and p.cmd in ('all', 'insert', 'update'):
                    out.append(Finding('high', t, p.name, [p.cmd] if p.cmd != 'all' else ['insert', 'update'],
                                       f'admin access is decided from this table (inside {fn}()), and this policy lets '
                                       'users write it: they may be able to give themselves the admin role',
                                       f'Keep roles in a table users cannot write (no insert/update policy), or: revoke '
                                       f'insert, update on public.{qi(t)} from authenticated; and grant only harmless columns'))
    return out


def membership_findings(ex, tables, api):
    """Members who can rewrite their own membership row can change the role or team other policies trust."""
    out = []
    owners = {s['membership_table']: s for s in tables.values() if 'membership_table' in s}
    for m, s in sorted(owners.items()):
        if not any(o == m and g in ('authenticated', 'public') and 'UPDATE' in privs for o, g, privs in ex.grants):
            continue  # no table-level UPDATE: column grants (not exported) decide
        cols = [s.get('membership_role_column', 'role'), s.get('membership_team_column', 'team_id')]
        for p in api:
            if p.table != m or not p.permissive or applicable(p, 'update') is None:
                continue
            text = norm(p.check or p.using or '')
            if loose := [c for c in cols if not re.search(own_col(c, m), text)]:
                out.append(Finding('high', m, p.name, ['update'],
                                   f'members can rewrite their own membership row, including {", ".join(loose)}: '
                                   'a member can promote themselves or move into another team; RLS cannot limit columns',
                                   f'revoke update on public.{qi(m)} from authenticated; then grant update only on '
                                   'harmless columns, e.g. grant update (muted) on ... to authenticated'))
    return out


def analyze(ex, tables):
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
        if t not in tables:
            out.append(Finding('medium', t, '-', [], 'table is not in the access matrix, so it cannot be judged',
                               'Add the table to the matrix.'))
    for t in sorted(set(tables) - set(ex.rls) - set(ex.views)):
        out.append(Finding('medium', t, '-', [], 'in the matrix but not in the export: wrong project or schema, '
                           'a renamed table, or an incomplete export', 'Check the export and the matrix.'))

    api = [p for p in ex.policies if p.roles & API_ROLES]
    policy_calls, admin_calls = set(), set()
    for p in api:
        cmds = list(COMMANDS) if p.cmd == 'all' else [p.cmd]
        if not p.permissive:
            out.append(Finding('review', p.table, p.name, cmds,
                               'restrictive policy: not analysed (it can only narrow what permissive policies allow)'))
            continue
        exprs = [norm(x) for x in (p.using, p.check) if x]
        called = {n for x in exprs for n in user_calls(x)}
        policy_calls |= called
        tainted = sorted(n for n in reachable(ex, called)
                         if any(USER_META.search(f.body) for f in ex.functions.get(n, [])))
        if tainted or any(USER_META.search(x) for x in exprs):
            where = f" (inside {', '.join(n + '()' for n in tainted)})" if tainted else ''
            out.append(Finding('critical', p.table, p.name, cmds,
                               f'authorization reads user_metadata{where}, which every user can edit on their own account',
                               'Move the flag to app_metadata (writable only with the service role).'))
        spec = tables.get(p.table)
        if spec is None:
            continue
        ctx = Ctx(p.table, spec, p.roles, "->> 'sub'" in f'{p.using} {p.check}')
        problems = {}
        for cmd in COMMANDS:
            for x in applicable(p, cmd) or []:
                if x and (r := check(norm(x), spec[cmd], ctx)):
                    problems.setdefault(r, []).append(cmd)
                    break
        for r, bad in problems.items():
            out.append(Finding(r.severity, p.table, p.name, bad, r.text, r.hint))
        if any(w == 'admin' for cmd in COMMANDS if applicable(p, cmd) is not None for w in spec[cmd]):
            admin_calls |= {n for n in called if n in ex.functions}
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
    out += (object_findings(ex, tables, policy_calls) + source_hygiene(ex, reachable(ex, policy_calls)) + membership_findings(ex, tables, api)
            + authority_findings(ex, api, admin_calls) + grant_findings(ex.grants))
    return sorted(out, key=lambda f: (SEVERITIES.index(f.severity), f.table, f.policy))


# ---------------------------------------------------------------- output

def md(s):
    return str(s).replace('|', '\\|').replace('\n', ' ')


def render(findings, export, matrix):
    counts = [f'{n} {s}' for s in SEVERITIES if (n := sum(f.severity == s for f in findings))]
    lines = ['# rlscheck report', '', f'- Export: `{export}`', f'- Matrix: `{matrix}`',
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
    ap.add_argument('matrix', help='access matrix (TOML)')
    ap.add_argument('--fail-on', choices=[*SEVERITIES[:5], 'never'], default='high',
                    help='exit 1 when a finding at or above this severity exists (default: high)')
    a = ap.parse_args(argv)
    try:
        findings = analyze(load_export(a.export), load_matrix(a.matrix))
    except InputError as e:
        print(f'rlscheck: {e}', file=sys.stderr)
        return 2
    except Exception:  # never exit 1 on a crash: CI would read it as "findings"
        traceback.print_exc()
        print('rlscheck: internal error (please report it with the traceback above)', file=sys.stderr)
        return 3
    sys.stdout.write(render(findings, a.export, a.matrix))
    if a.fail_on == 'never':
        return 0
    limit = SEVERITIES.index(a.fail_on)
    return 1 if any(SEVERITIES.index(f.severity) <= limit for f in findings) else 0


if __name__ == '__main__':
    sys.exit(main())
