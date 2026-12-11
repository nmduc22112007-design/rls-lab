# rls-lab

A **deliberately vulnerable** Supabase schema for practising Row Level Security (RLS) audits. It comes with:

- tests that prove each bug can be exploited;
- a sample audit (`audit/`) with a fix script and a rollback;
- `rlscheck`, a read-only CLI that compares a project's policies with the access it was meant to have.

> ⚠️ Fake data only. Never deploy this next to real users or real data. For learning and portfolio use.

**Use it only on projects you own**, or where the owner has agreed in writing. `rlscheck` reads an export the owner runs themselves and never connects to a database. The exploit script in `test/rest/` sends real requests: point it only at a throwaway project of your own, never at someone else's app and never at production.

Tiếng Việt: [README.vi.md](README.vi.md).

## Run the tests (offline, no Docker, no account)

```powershell
npm install
npm test
```

You need Node 22+ and Python 3.11+ (the CLI uses `tomllib`). `npm test` runs the Node tests (exploits, fix, fixtures) and the Python tests of the CLI.

The tests run on [PGlite](https://github.com/electric-sql/pglite), which is Postgres inside Node. `test/supabase-shim.sql` provides the parts of Supabase the lab needs:

- the `anon` and `authenticated` roles;
- `auth.uid()`, `auth.role()` and `auth.jwt()`;
- the default grants on schema `public`.

Each call sets the JWT claims in `request.jwt.claims` and then runs `set local role`, which is what PostgREST does. "Control" tests confirm that RLS really applies: for example, anon reads 0 rows from `notes`.

## Fake users

| User | Team | Role in the lab |
|---|---|---|
| alice | Alpha (owner) | victim |
| bob | Alpha (member) | victim |
| carol | Beta (owner) | insider from another team |
| mallory | none | attacker |

## The six intentional bugs

| Bug | Table | Intended access | Where it breaks | Exploit |
|---|---|---|---|---|
| BUG-1 | `notes` | owner only | the policy checks `auth.role() = 'authenticated'`, not `owner_id` | mallory reads and edits alice's note |
| BUG-2 | `projects` | team members | `exists(...)` is not tied to the project's `team_id` | carol (team Beta) reads Alpha's roadmap |
| BUG-3 | `team_members` | team members; only owners invite | the insert policy only checks `user_id = auth.uid()` | mallory adds herself to Alpha as `owner` |
| BUG-4 | `posts` | anyone reads, only the author writes | the delete policy only checks "signed in" | mallory deletes alice's post |
| BUG-5 | `admin_settings` | admins only | trusts `user_metadata.role`, which every user can set with `supabase.auth.updateUser()` | mallory sets `role: admin` and reads the settings |
| BUG-6 | `waitlist` | nobody reads it from a client | RLS never enabled | the anon key alone reads every email |

The bugs chain: with BUG-3 an outsider joins any team, and with BUG-2 they then read every team's projects.

## Verified on a real Supabase project

The lab was also checked against a real, empty Supabase project (Postgres 17.12), not only against PGlite. Details are in [audit/report.md](audit/report.md).

- **Same export.** The policy and grant export of the real project matched the PGlite fixtures row for row (only CSV quoting differed), both before and after the fix. Those exports are kept in `cli/tests/real/` with their own regression test.
- **Same exploits over REST.** All six exploits worked through the real REST API, and all six were blocked after `fix.sql` while normal access kept working. The script is `test/rest/exploit-rest.mjs`; it uses anonymous sign-ins as test users, so no passwords are involved.
- **RLS fails silently.** A blocked read or delete returns `200` with 0 rows, not an error. Only an insert that breaks `with check` returns `403`. A broken policy never shows up in logs, so check row counts.

## Layout

```
supabase/migrations/20261210000000_lab_schema.sql   schema + policies (BUG-n comments)
supabase/seed.sql                                     fake data
test/supabase-shim.sql                                Supabase stand-in for PGlite; never run it on real Supabase
test/exploits.test.mjs                                one test per bug, with controls
test/fix.test.mjs                                     the fix blocks the exploits, keeps legitimate access, rolls back cleanly
test/fixtures.test.mjs                                the CLI's CSV fixtures still match the SQL that produced them
test/rest/exploit-rest.mjs                            the same exploits against a real project over REST (manual)
scripts/export.mjs                                    runs export-policies.sql on PGlite and prints CSV
cli/rlscheck.py                                       the CLI
cli/tests/                                            CLI tests, red-team variants, fixtures, real exports
```

## Audit

`audit/` is a sample audit of this lab. Start with [audit/report.md](audit/report.md) (written in Vietnamese).

| File | Purpose |
|---|---|
| `export-policies.sql` | Read-only query: policies, RLS state, grants, views, user functions |
| `access-matrix.md` | The intended access, used as the reference |
| `access-matrix.toml` | The same matrix in a form the CLI reads |
| `fix.sql` / `rollback.sql` | Fixes the 6 bugs plus 2 hardening items / restores the exact previous state |
| `report.md` | Findings, evidence, recommendations and limits |

## CLI: `rlscheck`

A read-only tool. It never connects to a database: it compares an export file with an access matrix and reports what deviates.

1. The project owner runs `audit/export-policies.sql` in the Supabase SQL Editor and saves the result as CSV. The file holds policy definitions, grants, view definitions and the source of user functions. It holds no table rows.
2. Write an access matrix in TOML, following `audit/access-matrix.toml`. For each table and command, the value is one of `owner`, `team`, `team:<role>`, `admin`, `anyone`, `authenticated`, `none`, `custom`, or a list such as `["owner", "admin"]`.
3. Run:

```powershell
python cli/rlscheck.py export.csv audit/access-matrix.toml
```

The output is a Markdown report. Exit codes: `0` clean, `1` findings at or above `--fail-on` (default `high`), `2` bad input, `3` internal error. This makes it usable as a CI gate.

Severities: `critical`, `high`, `medium`, `low`, `review` (the CLI cannot decide, e.g. access is decided inside a helper function, so a person must read it), `info`.

What it checks:

- tables with RLS off, partitioned parents included: high if `anon`/`authenticated` hold grants, low if not;
- admin checks that read `user_metadata`, even several function calls deep; triggers or RPCs that write `app_metadata`;
- policies that do not bind the row's own owner column, and membership checks not tied to the row's team or to the caller's own role;
- every top-level `OR` branch, `OR` inside a membership sub-select, `CASE ... THEN true`;
- policies without `TO` (they also apply to anon), policies allowing a command the matrix marks `none`;
- members who can rewrite their own membership row (role, team); tables that decide admin access but that users can write;
- views without `security_invoker`, materialized views, invoker views calling `SECURITY DEFINER` functions, `SECURITY DEFINER` RPCs with no caller check;
- privileges RLS never filters (TRUNCATE, TRIGGER, REFERENCES, MAINTAIN), sequence grants, default privileges;
- SQL injection in plpgsql: `EXECUTE` of text built with `||` or `format('%s')` from parameters, followed through variables, branches and private helpers called by an RPC, and `query_to_xml()` (critical if the function or helper is `SECURITY DEFINER`); `%I`, `%L`, `quote_*`, `USING`, `::regclass`, numeric/uuid parameters and values checked against a fixed list count as safe;
- `SECURITY DEFINER` RPCs that let the caller pick the table (`%I`, `quote_ident`, `::regclass`, `set_config('search_path')`) without a fixed allow-list (high): quoting stops injection, not a caller naming `auth.users`;
- views and RPCs that read `auth.users` or other auth tables (`identities`, `sessions`, `refresh_tokens`, ...) or `vault.decrypted_secrets` with owner rights; a "signed in?" check does not count as a filter;
- hard-coded secrets in function source, view definitions and policies (service_role JWT, Supabase/Stripe/OpenAI/AWS/GitHub/... keys, `*_key`/`*_secret` literals, shared secrets compared with request headers), reported by prefix and length only; the anon key and publishable keys are not flagged;
- an allow-list or table name read from a table that API roles can write: by policy, with RLS off, through a view, or through a `SECURITY DEFINER` RPC that inserts into it (high; low if only app_metadata admins can write it);
- `SECURITY DEFINER` functions without a fixed `search_path`, or with one that lacks a trailing `pg_temp` while the function or its helpers name tables without a schema (in their SQL or in the literal text they `EXECUTE`), and invoker helpers reached from a policy that do the same (low: shadowing them with a temporary table needs a direct SQL session).

**How it was tested.** Five red-team rounds of two AI agents each attacked the CLI itself. Every case was executed on PGlite, either as a working exploit the CLI missed or as a safe policy it flagged wrongly. Each case became a variant in `cli/tests/variants/` (SQL applied on top of the fixed lab, with its own matrix when needed). The tests require each vulnerable variant to produce exactly the expected findings at medium and above, and each safe variant to produce nothing at medium or above. Regenerate the CSV fixtures with `npm run fixtures`.

**Limits.**

- It reads policy text with heuristics and does not execute function logic. Helper functions are only scanned for known-dangerous patterns (`user_metadata`, writes to `app_metadata`, reads of user-writable tables); everything else becomes a `review` line.
- The export has no column types or column grants, so a column locked by a column grant or a trigger can still be reported.
- Out of scope: schemas other than `public` (including Storage policies), Edge Functions, client code.
- SQL-injection and secret checks are pattern matches on source text, not a data-flow analysis: a value that reaches `EXECUTE` through a table, a dynamic function name or an unusual helper can be missed, an allow-list is recognised only in common shapes (`not in (...)`, `<> all(...)`, `case ... else raise`, an anchored regex, a lookup table), a column-type limit (enum, CHECK) on a writable lookup table is not visible in the export, a table name spliced into `EXECUTE` text with `%I` or `||` is not checked for `pg_temp`, and an unknown key format is only found when its variable name says key/secret/token. Re-exports made before the `definer;<SET options>` column format skip the `search_path` check.
- Verified on Postgres 17 only. Older projects on Postgres 15 may deparse policies differently.
- No live probing. `rlscheck` does not call a project's API with the anon key; a probe like that sends requests to someone's running app, so it was left out on purpose.

## License

MIT, see [LICENSE](LICENSE).
