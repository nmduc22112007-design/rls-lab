# Six Supabase RLS bugs, one checker, and six rounds of attacking my own tool

*A before/after audit of a deliberately vulnerable Supabase schema: the exploits, the fixes, a static checker for the same mistakes, and what changed when I ran it all on a real project.*

Code, tests and the full audit report: [github.com/nmduc22112007-design/rls-lab](https://github.com/nmduc22112007-design/rls-lab). `npm install && npm test` runs the whole lab offline, with no Docker and no account. Everything here uses fake data in a lab built to be broken.

## Why RLS

A Supabase app ships its project URL and its public (anon) key inside the frontend bundle. That is by design: the key is not a secret. It gives every visitor the Postgres role `anon`, and a signed-in user's token gives them `authenticated`. Every database query from `supabase-js` goes through PostgREST, which runs it as one of those roles. What actually protects the data is Postgres Row Level Security. Every table the API can reach must have RLS turned on, and every policy must say exactly who may touch which rows.

So the question for any Supabase app is not "is the key secret?" It is "does every policy match what the app means to allow?" That question is easy to get wrong, and the mistakes are quiet. They do not crash anything, they do not log errors, and the app works perfectly in a demo with one user.

## The lab

I wrote a small schema with four common access patterns and planted one realistic bug in each, plus two more:

| Pattern | Table | Meant to allow |
|---|---|---|
| owner only | `notes` | only the author reads or changes a note |
| team membership | `teams`, `team_members`, `projects` | members see their own team's data; only an owner invites |
| public read, owner write | `posts` | everyone reads; only the author edits or deletes |
| admin only | `admin_settings` | only staff flagged by the backend |
| sign-up form | `waitlist` | anyone may add an email; nobody reads the list back |

Four fake users play the parts: alice and bob in team Alpha, carol who owns team Beta, and mallory, who belongs to no team and is the attacker.

The tests run on [PGlite](https://github.com/electric-sql/pglite), Postgres compiled to WebAssembly, so `npm test` needs no Docker and no account. A small shim recreates the Supabase pieces the policies use: the `anon` and `authenticated` roles, `auth.uid()`, `auth.role()` and `auth.jwt()`, and the default grants. Each test call sets the JWT claims and switches role the way PostgREST does. "Control" tests check that RLS really applies, for example that anon reads zero notes.

## The six bugs

### BUG-1: "signed in" is not "owner"

```sql
create policy "notes: signed-in users" on public.notes
  for all to authenticated
  using (auth.role() = 'authenticated')
  with check (auth.role() = 'authenticated');
```

The policy proves the caller is logged in. It never mentions `owner_id`, so every signed-in user reads and edits every note.

```sql
using (owner_id = (select auth.uid()))
with check (owner_id = (select auth.uid()))
```

`using` decides which existing rows a user can read, update or delete; `with check` decides which rows they may write. The fix puts the ownership check in both. For a `for all` policy, Postgres would reuse `using` as the check if `with check` were missing, but writing it out keeps the write rule visible. `for update` falls back the same way; a separate `for insert` policy has no `using` and needs its own `with check`. Wrapping `auth.uid()` in `(select ...)` lets Postgres evaluate it once per query instead of once per row; Supabase documents this pattern for performance.

### BUG-2: membership in *a* team instead of *this* team

```sql
using (exists (
  select 1 from public.team_members m
  where m.user_id = auth.uid()
))
```

The sub-select asks "is the caller a member of anything?" It is missing `m.team_id = projects.team_id`. Being in any team unlocks every team's projects, which is a cross-tenant leak.

### BUG-3: inviting yourself

```sql
create policy "team_members: join" on public.team_members
  for insert to authenticated
  with check (user_id = auth.uid());
```

This only checks that the new row is about the caller. mallory inserts `(team_id = Alpha, user_id = mallory, role = 'owner')` and is now an owner of Alpha. Chained with BUG-2, an outsider reads every team's projects.

The fix requires the caller to already be an owner of that same team, and the new row to have `role = 'member'`. Promoting someone to owner stays a backend job: an owner can invite anyone, and the lab has no client-side way to remove a member, so a wrong owner grant could only be undone with the service role.

### BUG-4: delete anything

```sql
create policy "posts: delete" on public.posts
  for delete to authenticated
  using (auth.uid() is not null);
```

Reading posts is public on purpose, so nothing leaks. But one self-registered account can delete every post in the table: every user's content, gone. I first rated this Medium because no data is exposed. I now rate it High because of the size of the damage and how cheap the attack is.

### BUG-5: trusting `user_metadata`

```sql
using ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin')
```

Supabase has two metadata fields on a user. `user_metadata` is for profile data, and **the user can write it** from the browser:

```js
await supabase.auth.updateUser({ data: { role: 'admin' } })
```

After the next token refresh, the JWT says `role: admin` and the policy lets mallory in. The fix reads `app_metadata` instead, which users cannot change from the client; only the service role or privileged SQL can. This is the only bug I rate Critical: any account becomes admin with one API call and a token refresh.

### BUG-6: RLS never enabled

`waitlist` was created without `enable row level security`. With the grants that applied to new tables in this lab, the public key alone reads every email on the list. The fix turns RLS on and adds a single insert policy, so the sign-up form keeps working and nobody can read the list back.

## Fixing it, and proving the fix

The fix is one transaction, [`audit/fix.sql`](../audit/fix.sql), with an exact [`rollback.sql`](../audit/rollback.sql). The tests check the fix in both directions:

- every exploit is blocked;
- every access the matrix allows still works: alice edits her note, bob reads Alpha's projects, an owner invites a member, anon reads posts and joins the waitlist;
- rollback restores the original policies and grants exactly.

Two AI agents then attacked the fixed schema independently, with the rule that every finding had to come with code that ran. One worked on the policy predicates (ownership, membership, metadata tricks); the other on Postgres mechanics (grants, sequences, functions, error messages). Neither found a working exploit against the fixed policies. They did find several low-impact leaks and design choices (existence probes through constraint errors, for example), which the report documents without applying, and two hardening items, which I applied:

- the API roles held `TRUNCATE`, `TRIGGER` and `REFERENCES`, and RLS never filters `TRUNCATE`;
- they held direct access to sequences, which leaks row counts and lets `setval` break inserts.

Neither is reachable through the REST API today, so I rated them Low and revoked them anyway. The sequence revoke keeps `USAGE`, because `serial` columns call `nextval()` on every insert. My first version revoked everything, which only worked because the lab uses identity columns; I changed it after the real-project check below, so that run used the older line. `MAINTAIN` (Postgres 17+) is also outside RLS; I left it, because the revoke fails on older Postgres, so `rlscheck` still lists it as Low after the fix.

## A checker for the same mistakes

Auditing by hand means exporting the policies, writing down the intended access, and comparing the two line by line. I automated the comparison. [`rlscheck`](../cli/rlscheck.py) is a single Python file. It never connects to a database. It reads two inputs:

1. a CSV from [`audit/export-policies.sql`](../audit/export-policies.sql), a read-only query the project owner runs in the SQL Editor. It holds policy text, RLS state, grants, view definitions and user function source, and no table rows;
2. an access matrix in TOML, for example:

```toml
[tables.notes]
owner_column = "owner_id"
select = "owner"
insert = "owner"
update = "owner"
delete = "owner"

[tables.posts]
owner_column = "author_id"
select = "anyone"
insert = "owner"
update = "owner"
delete = "owner"
```

```shell
python cli/rlscheck.py export.csv matrix.toml --fail-on high
```

It prints a Markdown report and exits `1` when it finds something at or above the `--fail-on` level (High by default), so it can gate CI. On the lab, at High and above, it reports exactly the six bugs (1 Critical, 5 High), plus three Low hardening items. After `fix.sql` it reports nothing at Medium or above.

### Beyond policies: the code around them

Policies are not the only way data leaves a Supabase database. Postgres functions in `public` are API endpoints too (`/rest/v1/rpc/<name>`), views can read tables the caller cannot, and function source is visible to every database role. So `rlscheck` also reads the function source and view definitions in the export, with five more rules.

**SQL injection in plpgsql.** This RPC looks safe, because it filters by `auth.uid()`:

```sql
create function public.search_notes(p_term text) returns setof public.notes
language plpgsql stable security definer set search_path = '' as $$
begin
  return query execute 'select * from public.notes where owner_id = auth.uid()
    and body ilike ''%' || p_term || '%''';
end $$;
```

The search term is pasted into the query text. A term like `%' or true or body like '` closes the string and adds `or true`, so the filter no longer applies. The function is `SECURITY DEFINER`: it runs with its owner's rights, not the caller's, so RLS does not stop it either. In a test variant on top of the lab, mallory read two notes that were not hers this way. `rlscheck` follows what reaches `EXECUTE`: text joined with `||`, `format()` with `%s`, variables assigned in branches, and private helpers that an RPC calls. It rates the case Critical when the function or the helper runs with owner rights, because SQL injected as the owner, usually `postgres`, can read `auth.users` and Vault too. It rates it Medium when the function runs as the caller, because then RLS still limits what the injected SQL can read.

It treats these as safe: `format('%I')` and `format('%L')`, `quote_ident()` and `quote_literal()`, `EXECUTE ... USING`, a `::regclass` cast, parameters typed as numbers or `uuid`, and values checked against a fixed list first.

**The caller picks the table.** Safe from injection is not safe from misuse. This RPC quotes the name, so nothing can be injected:

```sql
create function public.table_rows(p_table text) returns bigint
language plpgsql stable security definer set search_path = '' as $$
declare n bigint;
begin
  execute format('select count(*) from %s', p_table::regclass) into n;
  return n;
end $$;
```

But the caller still chooses which table it reads, with the owner's rights. In a test variant, mallory could not select from `auth.users` directly (permission denied), yet `table_rows('auth.users')` returned 4, a sibling function returned all four emails, and another read the admin-only `admin_settings` past its RLS. `rlscheck` rates this High when a `SECURITY DEFINER` RPC puts a parameter in a table position (`from %I`, `quote_ident()`, `::regclass`, or `set_config('search_path', ...)`) and does not first check it against a fixed list: `if p_table not in ('posts', 'teams') then raise exception ...`. The fix hint for an injection in a table position asks for that list too, because `::regclass` alone leaves this hole open.

**`auth.users` exposed through the API.** A view over `auth.users` without `security_invoker` hands every account's email to whoever can select from it; in a test variant, anon read all four test accounts. A `SECURITY DEFINER` function that looks up `auth.users` by email turns the API into an account-enumeration service. The rule covers the other auth tables (`identities`, `sessions`, `refresh_tokens`, ...) and `vault.decrypted_secrets` too. A view that returns only the caller's own row (`where id = auth.uid()`) is rated Low.

**Hard-coded secrets.** A service-role JWT or a payment key written into a function, a view or a policy sits in the system catalogs (`pg_proc`, `pg_views`, `pg_policies`), in every dump and in the migration files in git. The rule knows the common formats (Supabase, Stripe, OpenAI, AWS, GitHub, Slack, private keys), decodes JWTs to tell the public anon key from a service-role key, and flags long literals assigned to names like `*_key` or `*_secret`. The report prints only the first four characters and the length, never the value.

**`SECURITY DEFINER` without a fixed `search_path`.** Unqualified names inside such a function resolve through the caller's search path. Through the REST API the caller cannot change that path. In a direct SQL session they can, and any role can create temporary tables that shadow the function's tables. So the rule rates it Low, and the fix is still `set search_path = ''`.

The injection and `auth.users` cases were first shown to work as exploits in PGlite, in throwaway scripts, before those rules were written. The regression tests then check what the checker reports, not the exploit itself.

## Attacking my own tool

A checker that is only tested on the bugs I planted proves very little. So I gave the checker to AI agents and asked them to break it, in six rounds. In each of the first five, two agents worked against it. One agent looked for **misses**: exploitable code the checker passes. The other looked for **noise**: safe code it flags, and fix hints that break things when applied. Every case had to be executed: either a working exploit or a proof that the code blocks the attack.

**Round 1** returned 16 cases against the first version. Some misses:

- a view without `security_invoker`, which reads its tables with the owner's rights and bypasses RLS;
- a `SECURITY DEFINER` function in `public`, which anyone can call as `/rest/v1/rpc/<name>`;
- `owner_id = auth.uid() OR is_admin()`, where `is_admin()` reads `user_metadata`;
- a policy with no `TO` clause, which therefore also applies to anon;
- a delete-anything policy rated only Medium, which the default `--fail-on high` gate let through. That is the same reasoning as BUG-4 above: losing every user's content is High.

And some noise:

- the `auth.uid() IN (select ...)` form from the Supabase docs, flagged as wrong;
- every helper function treated as suspicious.

**Round 2** attacked the rewritten version and returned 16 more cases. Some misses:

- `OR` inside the membership sub-select;
- `CASE WHEN ... THEN true`;
- `user_metadata` read two helper functions deep;
- a sign-up trigger that copies `user_metadata.role` into `app_metadata`;
- an RPC returning `jsonb` with no caller check.

This round also found fix hints that broke things when applied:

- revoking `EXECUTE` on a helper function that policies call breaks every one of those policies;
- revoking all sequence privileges breaks `serial` inserts;
- the suggested membership sub-select hit infinite recursion in its own table's policy.

**Round 3** attacked the first four function rules. The miss-hunting agent returned 9 cases, and I fixed 8:

- an apostrophe in a `--` comment (`the caller's notes`) made the checker misread where string literals start and end, so the injectable `EXECUTE` below it was missed;
- an `if`/`else` that assigns the query variable twice, where only the last, safe assignment was checked;
- a thin SQL wrapper in `public` that calls a private helper containing the `EXECUTE`, reported as two Low findings, one per function, instead of one injection;
- a `SECURITY DEFINER` trigger that pastes `NEW` column values into SQL, rated Low although any user who can insert a row controls them;
- a function returning every `auth.users` row whose only check is `if auth.uid() is null then raise`. That proves the caller is signed in, not that they own anything; it was rated Low and is now Critical;
- `auth.identities`, which the auth rule did not know yet;
- key formats it did not know (Stripe webhook secrets, OpenAI and Resend keys);
- a policy that compares a request header with a hard-coded shared secret.

The ninth, `search_path = public` without `pg_temp`, needs a direct SQL session to exploit, so I left it for later (round 5 below).

The noise-hunting agent returned 8 cases, all fixed. The checker flagged safe code: query text built step by step with every value quoted, integer parameters in `LIMIT`, a constant query in a declared variable, a `::regclass` cast, `coalesce(quote_literal(x), 'NULL')`, the word "execute" in a comment, and the caller-only view over `auth.users`. It also took URLs, UUIDs and Vault secret names for secrets. I added two more safe sets of my own, for every spelling of `SET search_path` and for `EXECUTE ... USING` and revoked functions.

Fixing the `coalesce` case exposed a miss with the same cause: the checker accepted `quote_literal(a) || p` as safe because it only looked at how the expression started.

**Round 4** attacked the table-name rule, which I wrote after round 3. The first version only looked at the `EXECUTE` line itself, and the miss-hunting agent found 8 ways around that, all fixed:

- the query is built in a variable first, or the name passes through a loop variable, `select ... into` or a second variable;
- the name is glued in with `concat()`, a `format('%I')` piece, or positional `%2$I` after an allow-listed schema;
- the "guard" is no guard: a check for an empty string, a deny-list that raises on one table, a "list" read from `pg_tables`, or a `case` that only picks a page size;
- the caller picks the schema through `set_config('search_path', ...)`, or the SQL runs through `query_to_xml()` with no `EXECUTE` at all.

The noise-hunting agent found 7 false alarms, also fixed: a sort direction checked against `('asc', 'desc')` and then reported as a Critical injection, a `case` mapping a kind to a fixed table name, an enum parameter, a table name read from a registry table, an anchored regex check, `<> all(array[...])`, and a column inside `extract(year from %I)` taken for a table. It also caught the bad hint: the injection rule suggested `::regclass`, which is exactly the hole the new rule reports.

**Round 5** closed the two gaps I had left open. A registry table only works as an allow-list if users cannot write it: in a test variant, mallory inserted `admin_settings` into a registry with an insert policy, and the export function returned the webhook secret. And `search_path = public` without `pg_temp` let carol, in a direct SQL session, create a temporary `team_members` that the membership helper read instead of the real one, so she saw another team's project. The new rules report the first as High and the second as Low.

The miss-hunting agent found 8 more ways past them, all fixed: the registry looked up with `select ... into`, read through a view, looped over with `for r in select`, or written through a `SECURITY DEFINER` RPC instead of a policy; and for `pg_temp`, a table after a comma in `FROM`, after `MERGE ... USING`, inside a helper the function calls, or inside the text the function hands to `EXECUTE`. A helper does not need owner rights for this: an invoker helper that a policy calls resolves its tables through the caller's own path, and in a test variant the same temporary table changed what carol could see, so those are reported too. The noise-hunting agent found 5 false alarms and a bad hint. I fixed four: `FOR UPDATE SKIP LOCKED` read as a table named `skip`, cursors and CTE column lists, a writable user setting that only fed a `LIMIT`, and a registry only app admins can write (now Low). The fifth, a registry column limited by an enum, stays reported: the export has no column types. The hint said `search_path = ''`, which breaks functions that call extension functions such as `gen_random_bytes()`; when the path lists `extensions`, it now suggests appending `pg_temp` instead.

**Round 6** split the work by area instead: seven agents took the policy rules, function misses, function noise, secrets and `search_path`, robustness, the known limits, and the docs. A second agent re-ran each case before it counted, and 54 held up. In policies, `user_metadata` inside a restrictive policy went unreported, `auth.jwt() is not null` passed as a "signed in" check although the anon key's JWT passes it too, and a membership check written as `= any(array(select ...))` dropped to `review` even with no team binding. In functions, an RPC hid its `EXECUTE` in a private helper of the same name, read notes through an invoker view, used `auth.uid()` only as a default or in a log row, wrote `"auth"."users"` in quotes, took the schema name from `user_metadata` or a request header, or put its SQL in dollar quotes. Secrets hid inside webhook URLs and JSON header strings, in comments, as the key argument of `pgp_sym_decrypt()` or `hmac()`, and in argument defaults, which the export did not include. Neither did it include column grants: in a test variant, bob had no table-level update on `team_members`, but `grant update (muted, role)` let him make himself owner.

The noise went the other way: an admin check read inline from a `user_roles` table users cannot write, `m.role in ('owner', 'admin')` where the matrix allows both, owner isolation written as a restrictive policy, `lower(p_table) not in (...)`, `RAISE ... USING ERRCODE` read as a table named `errcode`, and `*_key` variables holding storage paths and cache keys. The export now also carries column types, CHECK constraints, column grants, triggers and argument defaults, so a registry column that an enum or a CHECK limits to tables the callers may read anyway is no longer reported, and a trigger that freezes `role` turns the self-promotion finding into `review`. The robustness agent crashed the report with a Vietnamese policy name on a Windows pipe, made the whole export unreadable with one 176 KB function, slowed it to about ten seconds with a thousand variables built from caller input, and found that a matrix saved with a BOM or an export redirected by PowerShell 5.1 was rejected. All of it is fixed except two parts of one case: a uuid read from the caller's own rows and an enum parameter, spliced into the SQL text, are still reported as injection, because the checker does not know their types. The docs agent found that the tests for rounds 4 and 5 only checked the rule each variant targeted, so some safe variants still printed High rows; every variant now has its exact set of Medium-and-above findings pinned.

Every case became a regression test except Storage policies, which are out of scope. Most are SQL variants applied on top of the fixed lab, sometimes with their own matrix: 30 from the first two rounds, 7 I wrote alongside the first four function rules, 18 from round 3, 2 with the table-name rule, 23 from round 4, 21 from round 5 and 57 from round 6. The rest test hint text, messages and bad input. The suite requires each vulnerable variant to produce exactly the expected findings at Medium and above, no more and no fewer, and each safe variant to produce nothing at Medium or above; a new variant without an expected set fails it. One more came from the real-project check below, and eight from running it on other people's code (the section after that), for 167 in all.

What the agents could not fix is the method itself. `rlscheck` reads policy text with heuristics. It does not run the logic inside helper functions; it scans them for known-dangerous patterns and otherwise prints a `review` line for a person to read. The injection and secret rules are pattern matches on source text, not a data-flow analysis: SQL text read from a table and executed is followed, but a value that reaches `EXECUTE` through a dynamically named function can be missed, and a key in an unknown format is found only when its variable or JSON key name says key, secret, token or password, when it is the key argument of `pgp_sym_*` or `hmac()`, or when it follows `Bearer`. Allow-lists are recognised only in common shapes. A table name in `EXECUTE` text is checked for `pg_temp` only when it is a constant. A trigger that locks a column is recognised only in two shapes, and anything else in it needs a person. Storage policies, Edge Functions and client code are out of scope.

## Running it on a real Supabase project

Everything so far ran against a shim I wrote. So I created an empty project on the free plan (`select version()` said PostgreSQL 17.12), ran the lab migration in the SQL Editor, exported, applied `fix.sql`, and exported again.

**The exports matched PGlite row for row** before the fix: same policy text, same grants. After the fix they differ only in sequence `USAGE`, because I later changed `fix.sql` to keep it (revoking it breaks `serial` inserts) and the real run used the older revoke-all line. Two caveats: I had to turn on one project option to get the lab's grants (point 2 below), and the export now skips the platform's own default privileges (point 3). `rlscheck` gave the same result on both. Those two real exports are now part of the test suite.

Then I fired the six exploits through the project's real REST API, with only the public key. To get back to the vulnerable state I ran `rollback.sql`, which also confirmed the rollback works on real Supabase. The test users were anonymous sign-ins: they get the `authenticated` role and a real `auth.uid()`, and nobody needs a password. I enabled anonymous sign-ins for the test and turned them off afterwards.

| | Vulnerable | After `fix.sql` |
|---|---|---|
| BUG-1 mallory reads and edits alice's note | exploited | blocked |
| BUG-2 carol reads team Alpha's roadmap | exploited | blocked |
| BUG-3 mallory adds herself to Alpha as owner | exploited (`201`) | blocked (`403`, `42501`) |
| BUG-4 mallory deletes alice's post | exploited | blocked |
| BUG-5 mallory sets `user_metadata.role = admin`, refreshes, reads settings | exploited | blocked |
| BUG-6 anon reads the waitlist | exploited | blocked |
| controls: alice reads her note, anon reads posts, anon joins the waitlist | work | work |

The real project also showed three things my shim got wrong or did not model.

**1. RLS fails silently.** After the fix, mallory's read, update and delete all returned `200` with zero rows (I asked PostgREST to return the affected rows; without that, update and delete return `204` either way). Only the insert that broke `with check` returned an error. A wrong policy that blocks too much looks exactly like an empty table, and one that allows too much looks exactly like a working feature. Neither shows up in logs. Test policies by counting rows as each user, not by watching for errors.

**2. New projects may no longer grant API access to new tables by default.** The project creation form I used had a "Grant API access to new tables automatically" option, and it was off. A second option, "Enable RLS on new tables automatically", was off too. My lab assumed the older behaviour, so I turned it on to reproduce BUG-6. On a project with it off, a table without RLS is not reachable through the API until someone grants access. That is a real improvement, but it is one `grant` away from the old problem. `rlscheck` used to call every table without RLS High. It now reads the actual grants: High when `anon` or `authenticated` hold them, Low when they do not.

**3. Default privileges have two owners.** Default privileges decide which grants a new object gets automatically, and Postgres keeps them per creating role. The export showed every default privilege twice. One set belongs to `postgres`, the role the SQL Editor and migrations run as. The other belongs to `supabase_admin`, which only applies to objects the platform creates. `alter default privileges` in my fix changed only the first set, and that is the one that matters for user tables. The export now ignores the platform's set: a user cannot change it, and it does not apply to the tables they create.

The SQL Editor also now warns when a statement creates a table without RLS, and offers to enable it. That catches BUG-6 at creation time, unless the user clicks past it. Nothing warned about the other five.

## Running it on code I did not write

Every test so far used schemas I or the agents wrote for the purpose. So I took 15 open-source projects with a `supabase/migrations` folder, applied their migrations to PGlite, and ran the checker with a new `--no-matrix` mode, since I could not know each project's intended access. An independent agent labelled every finding at Medium and above without seeing my labels; we agreed on all 27. The full numbers are in [eval-results.md](eval-results.md).

It never crashed. Of the first 8 High findings, 2 were real. Three false alarms came from shapes worth fixing: a "signed in" guard that hid the membership helper called after it, and the Supabase CLI's published local key reported as a leak. Two real problems it had missed came from the same run: an RPC anyone can call that deletes Storage objects with the service role key over HTTP (it reads no table, so it was Low), and write policies that are simply `using (true)`, which Supabase's own Security Advisor flags and my matrix-free mode skipped. After those fixes, 6 of 9 High findings were real, but the 15 new Medium ones were all in one CRM that blocks self sign-up, so every account there is staff and the open policies are by design. That is 25% precision at Medium and above, far from the 80% I had set as the bar for trusting it alone.

Seeded bugs told the other side: 55 of 55 caught at the expected severity, but those are the shapes I wrote rules for. Three of the projects have holes someone could use today; they stay unnamed until their maintainers have been told.

Those numbers came from the projects the fixes were drawn from, so I froze the tool and ran it on 15 more. 10 of 15 High findings were real. At Medium and above it reached 83%, but one project held 16 of the 29 findings; without it, 62%. Agents that read the migrations by hand found 9 real problems it had missed, among them a table of API tokens anyone could read. Most misses were reads of personal data, the shape `--no-matrix` cannot judge.

So I added a rule for exactly that shape, froze the tool again, and ran it on a third set of 15. It did worse: 6 of 19 High findings were real, 32%, and the new rule fired once, on a contact address users publish on purpose. Most false alarms were definer functions that are meant to be public, such as leaderboard statistics and newsletter sign-ups; nothing in a schema says which ones are. The misses were Storage policies tied only to the bucket and owners who can raise their own credit balance. The lesson I take from three samples: a rule tuned on one sample tells you little about the next one, and only a matrix written by someone who knows the app makes the output trustworthy.

## What I would check first in any Supabase app

1. Every table in `public` has RLS on, and you know why each grant to `anon` or `authenticated` exists.
2. No policy reads `user_metadata` (or `raw_user_meta_data`) to decide anything. Roles live in `app_metadata` or in a table users cannot write.
3. Every owner policy compares the row's own owner column to `auth.uid()`, in both `using` and `with check`.
4. Every membership check is tied to the row's own team, and invites check the caller's own role.
5. Every `OR` branch in a policy is safe on its own.
6. Views use `security_invoker = true`, and `SECURITY DEFINER` functions are either out of the exposed schema or check the caller.
7. Policies are tested by counting rows as each kind of user, because a blocked read, update or delete is not an error.
8. No function pastes caller input into `EXECUTE`; values go through `format('%L')` or `USING`, names through `format('%I')`, and a table name from the caller is checked against a fixed list first.
9. Nothing the API can reach returns other users' rows from `auth.users` or reads `vault.decrypted_secrets`, and no function, view or policy holds a key. Rotate any key that was ever written into SQL, then keep it in Vault (read only by code the API cannot call) or in Edge Function secrets.

## Limits

- The lab is small and the bugs were planted by me. Real schemas are messier.
- `rlscheck` is a static check of policy text and function source. It catches common patterns; it does not prove an app is secure.
- I verified on Postgres 17 only. Older projects on Postgres 15 may print policies differently.
- The red team was made of AI agents with executed proofs. That is useful, but it is not a manual penetration test.
