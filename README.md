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

- **Same export.** Before the fix, the policy and grant export of the real project matched the PGlite fixtures row for row (only CSV quoting differed). After the fix the only difference is sequence `USAGE` for anon and authenticated: the real run used an older revoke-all line, and the current `fix.sql` keeps `USAGE` so `serial` inserts still work. The CLI gives the same findings on both. Those exports are kept in `cli/tests/real/` with their own regression test; they predate the column, CHECK, column-grant, trigger and argument-default rows the export now adds.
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
| `export-policies.sql` | Read-only query: policies, RLS state, grants (table and column), views, user functions, column types, CHECK constraints, triggers |
| `access-matrix.md` | The intended access, used as the reference |
| `access-matrix.toml` | The same matrix in a form the CLI reads |
| `fix.sql` / `rollback.sql` | Fixes the 6 bugs plus 2 hardening items / restores the exact previous state |
| `report.md` | Findings, evidence, recommendations and limits |

## CLI: `rlscheck`

A read-only tool. It never connects to a database: it compares an export file with an access matrix and reports what deviates.

1. The project owner runs `audit/export-policies.sql` in the Supabase SQL Editor and saves the result as CSV. The file holds policy definitions, grants, view definitions, the source of user functions and their argument defaults, column types (enum labels included), CHECK constraints, column grants and trigger definitions. It holds no table rows. Exports made with an older copy of the query still load; without the column, CHECK, column-grant and trigger rows the CLI cannot see those locks and reports as it did before (an enum-limited lookup table stays high, a column grant is not counted).
2. Write an access matrix in TOML, following `audit/access-matrix.toml`. For each table and command, the value is one of `owner`, `team`, `team:<role>`, `admin`, `anyone`, `authenticated`, `none`, `custom`, or a list such as `["owner", "admin"]`.
3. Run:

```powershell
python cli/rlscheck.py export.csv audit/access-matrix.toml
```

Without a matrix, `python cli/rlscheck.py export.csv --no-matrix` runs only the rules that need none (RLS off, `SECURITY DEFINER` functions and views, secrets, `user_metadata`, `search_path`, injection, always-true write policies). Policies are not judged against an intent, so read it as a first pass.

The output is a Markdown report. Exit codes: `0` clean, `1` findings at or above `--fail-on` (default `high`), `2` bad input, `3` internal error. This makes it usable as a CI gate.

Severities: `critical`, `high`, `medium`, `low`, `review` (the CLI cannot decide, e.g. access is decided inside a helper function, so a person must read it), `info`.

What it checks:

- tables with RLS off, partitioned parents included: high if `anon`/`authenticated` hold grants, low if not;
- admin checks that read `user_metadata`, even several function calls deep or inside a restrictive policy; triggers or RPCs that write `app_metadata`;
- policies that do not bind the row's own owner column, and membership checks not tied to the row's team or to the caller's own role;
- every top-level `OR` branch, `OR` inside a membership sub-select, `CASE ... THEN true`;
- policies without `TO` (they also apply to anon), "signed in" checks the anon key also passes (`auth.jwt() is not null`, `auth.role() is not null`), policies allowing a command the matrix marks `none`;
- members who can rewrite their own membership row (role, team), through a table grant or a column grant such as `grant update (muted, role)`; a `BEFORE UPDATE` row trigger that rejects or resets the change (`new.role is distinct from old.role ... raise exception`, `new.role := old.role`) turns this into `review`; tables that decide admin access but that users can write, column grants included;
- views without `security_invoker`, materialized views, invoker views calling `SECURITY DEFINER` functions, `SECURITY DEFINER` RPCs with no caller check (a check inside a helper they call counts when the helper raises, is tested in a condition, or is read from), and such RPCs that send HTTP requests (`net.http_*`, `http()`) for any caller;
- with `--no-matrix`: write policies that are always true (`using (true)`): high for anon, medium for signed-in users, low for insert only, and low for an update or delete whose rows the select policies tie to the caller (a filtered write also has to pass select);
- with `--no-matrix`: select policies that are always true on tables whose column names look like secrets (`token`, `api_key`, `*_secret`, `password`) or personal data (`email`, `phone`, `date_of_birth`), counting column grants: secrets high for anon and medium for signed-in users, personal data medium for anon and low for signed-in users. Flags and counters such as `email_verified` or `token_count` are skipped;
- privileges RLS never filters (TRUNCATE, TRIGGER, REFERENCES, MAINTAIN), sequence grants, default privileges;
- SQL injection in plpgsql: `EXECUTE` of text built with `||` or `format('%s')` from parameters, followed through variables, branches and private helpers called by an RPC, and `query_to_xml()` (critical if the function or helper is `SECURITY DEFINER`); `%I`, `%L`, `quote_*`, `USING`, `::regclass`, numeric/uuid parameters and values checked against a fixed list count as safe;
- `SECURITY DEFINER` RPCs that let the caller pick the table (`%I`, `quote_ident`, `::regclass`, `set_config('search_path')`) without a fixed allow-list (high): quoting stops injection, not a caller naming `auth.users`;
- views and RPCs that read `auth.users` or other auth tables (`identities`, `sessions`, `refresh_tokens`, ...) or `vault.decrypted_secrets` with owner rights; a "signed in?" check does not count as a filter;
- hard-coded secrets in function source, argument defaults, view definitions and policies (service_role JWT, Supabase/Stripe/OpenAI/AWS/GitHub/... keys, `*_key`/`*_secret` literals, keys passed to `pgp_sym_*` or `hmac()`, webhook URLs and bearer tokens inside larger strings, shared secrets compared with request headers), comments included, reported by prefix and length only; the anon key and publishable keys are not flagged, and the Supabase CLI's local demo key (`iss: supabase-demo`) is low;
- an allow-list or table name read from a table that API roles can write: by policy, with RLS off, through a view, through a column grant, or through a `SECURITY DEFINER` RPC that inserts into it (high; low if only app_metadata admins can write it); not reported when an enum or a CHECK (`col in ('a', 'b')`) limits the column to tables the matrix lets those callers read anyway;
- `SECURITY DEFINER` functions without a fixed `search_path`, or with one that lacks a trailing `pg_temp` while the function or its helpers name tables without a schema (in their SQL or in the literal text they `EXECUTE`), and invoker helpers reached from a policy that do the same (low: shadowing them with a temporary table needs a direct SQL session).

**How it was tested.** Six red-team rounds of AI agents attacked the CLI itself: two agents per round for the first five, then seven agents split by area, with a second agent re-running each of their cases. Every case was executed on PGlite, either as a working exploit the CLI missed or as a safe policy it flagged wrongly. Each case became a variant in `cli/tests/variants/` (167 so far: SQL applied on top of the fixed lab, with its own matrix when needed). The tests pin the severity, table and commands of every finding at medium and above for every vulnerable variant, and require every safe variant (first line `-- SAFE`) to produce nothing at medium or above; a new variant without an expected set fails the suite. Regenerate the CSV fixtures with `npm run fixtures`.

**Real-world check.** Run with `--no-matrix` on 15 open-source Supabase projects it was not written against ([results](docs/eval-results.md), [how](eval/README.md)): no crash, under 0.3 s each, 6 of 9 High findings real, but 25% precision at Medium and above, below the 80% bar I set. On a second set of 15 projects, measured with the tool frozen, 10 of 15 High findings were real; at Medium and above, 83% overall but 62% without the one project that dominated. Its blind spot was reads: `select using (true)` on tables holding emails or tokens. A rule for that was added and the tool frozen again for a third set of 15: 6 of 19 High findings real (32%), recall at most 40%. Most false alarms were definer RPCs that are public on purpose (leaderboards, sign-ups), and the misses were Storage policies and owners raising their own credits. Every finding still needs a person; splinter (the Security Advisor) and `rlscheck` catch different things, so run both.

**Limits.**

- It reads policy text with heuristics and does not execute function logic. Helper functions are only scanned for known-dangerous patterns (`user_metadata`, writes to `app_metadata`, reads of user-writable tables); everything else becomes a `review` line.
- A column lock in trigger code is recognised only in the `new.c is distinct from old.c ... raise exception` and `new.c := old.c` shapes, in a `BEFORE UPDATE ... FOR EACH ROW` trigger without `WHEN` (with `UPDATE OF`, only for the columns listed), and then reported as `review`. A trigger that checks something else, such as the caller, still needs a person to read it.
- Out of scope: tables, policies and views outside `public` (including Storage policies on `storage.objects`), Edge Functions, client code. Functions are scanned in every user schema (`private` and the like), but not in platform schemas such as `auth`, `storage` or `extensions`.
- SQL-injection and secret checks are pattern matches on source text, not a data-flow analysis. SQL text read from a table with `select ... into` and then executed is followed, and a table name read from a table is judged by whether API roles can write that table; a value that reaches `EXECUTE` through a dynamic function name or an unusual helper can be missed. An allow-list is recognised only in common shapes (`not in (...)`, `<> all(...)`, `case ... else raise`, an anchored regex, a lookup table). A table name in `EXECUTE` text is checked for `pg_temp` only when it is a constant (a literal, `quote_ident('x')`, a fixed list). A value the caller cannot shape into SQL but that is not a parameter of a number or uuid type, such as a uuid column read into a record or an enum parameter, is still reported as injection when spliced with `||` or `%s`. An unknown key format is only found when its variable or JSON key name says key/secret/token, it is a `?token=` URL parameter, it is the key argument of `pgp_sym_*`/`hmac()`, or it follows `Bearer`; values shaped like cache keys (`a:b:c`), UPPER_SNAKE names or Stripe object ids (`cus_...`) are skipped unless the name says secret/password/token. Re-exports made before the `definer;<SET options>` column format skip the `search_path` check.
- Verified on Postgres 17 only (PGlite and the real project). Older projects on Postgres 15 may deparse policies differently; a real Postgres 15 export in `cli/tests/real/` would be the only valid test of that.
- No live probing. `rlscheck` does not call a project's API with the anon key; a probe like that sends requests to someone's running app, so it was left out on purpose.

## Summary

What was built, measured and learnt, in one page: [docs/summary.md](docs/summary.md).

## License

MIT, see [LICENSE](LICENSE).
