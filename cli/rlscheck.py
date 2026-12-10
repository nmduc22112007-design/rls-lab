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
import csv
import io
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
                ex.functions.setdefault(name, []).append(Function(
                    schema or 'public', name, args.removesuffix(')'), detail == 'definer', parse_roles(row['roles']),
                    row['using_expr'] or '', row['check_expr'] or '', row['permissive'] or 'f'))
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


def object_findings(ex, tables, policy_calls):
    """Views and SECURITY DEFINER functions run with their owner's rights, so RLS does not apply to them."""
    out = []
    definers = {n for n, fs in ex.functions.items() if any(f.definer for f in fs)}
    for name, (kind, readers, definition) in sorted(ex.views.items()):
        readers &= API_ROLES
        if not readers or 'anyone' in tables.get(name, {}).get('select', []):
            continue
        who = ', '.join(sorted(readers))
        if kind == 'materialized':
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
    for f in sorted(all_functions(ex), key=lambda f: f.sig):
        if f.returns in ('trigger', 'event_trigger'):
            if (WRITES.search(f.body) or re.search(r'app_meta_?data\s*:=', f.body, re.I)) \
                    and APP_META.search(f.body) and USER_META.search(f.body):
                out.append(Finding('critical', f'{f.name}()', '-', [],
                                   'trigger copies user_metadata (set by the user at sign-up) into app_metadata, '
                                   'so every app_metadata check trusts user input',
                                   'Never derive roles from user_metadata; set them server-side with the service role.'))
            continue  # trigger functions cannot be called through the API
        callers = f.executors & API_ROLES
        if not (f.definer and f.schema == 'public' and callers and f.kind == 'f'):
            continue
        where = f'callable by {", ".join(sorted(callers))} as /rest/v1/rpc/{f.name}'
        if f.name in policy_calls:
            hint = (f'Policies call it, so do not revoke execute from authenticated; move it out of the API: '
                    f'create schema if not exists private; alter function {f.sig} set schema private;')
        else:
            hint = (f'Move it to a schema the API does not expose, or: '
                    f'revoke execute on function {f.sig} from public, anon, authenticated;')
        if WRITES.search(f.body) and APP_META.search(f.body):
            out.append(Finding('critical', f'{f.name}()', '-', [],
                               f'SECURITY DEFINER function {where} writes app_metadata, so users can change the '
                               'claims every app_metadata check trusts', hint))
            continue
        read = sorted(tables_read(ex, f.body))
        if AUTH_REF.search(f.body):
            severity, why = 'low', 'it reads the caller identity; check that it filters by it'
        elif WRITES.search(f.body):
            severity, why = 'high', 'it has no caller check and changes data'
        elif read and f.returns != 'boolean':
            severity, why = 'high', f"it has no caller check and returns data from {', '.join(read)}"
        elif read:
            severity, why = 'low', f"it has no caller check; it answers yes/no questions about {', '.join(read)}"
        else:
            severity, why = 'low', 'it has no caller check but reads no table'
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
    out += (object_findings(ex, tables, policy_calls) + membership_findings(ex, tables, api)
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
