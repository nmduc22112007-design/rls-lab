# Real-world evaluation: results

Plan: [eval-plan.md](eval-plan.md). How to reproduce: [eval/README.md](../eval/README.md). Run on 2026-12-11.

**Short version.** On 15 open-source Supabase projects it did not know, `rlscheck` never crashed and ran in under
0.3 s per project. Two thirds of its High findings were real; its Medium findings in `--no-matrix` mode were all
by design in one project. It caught every seeded bug, but those were textbook shapes. It does not meet the bar I set
for "usable on its own" (80% precision at Medium and above). It is a pre-review tool: read every finding.

## Sample

15 public repositories with a `supabase/migrations` folder, found through the GitHub topic `supabase`: SaaS and
Stripe starters, AI chat and document apps, a CRM, a form builder, a messaging CRM, an app for a hardware device.
Repository names are not listed here, because three of them have real, unreported holes (see "Real problems found").

- 4,498 migration statements; 27 skipped (extensions PGlite lacks), 297 failed, mostly `hnsw` indexes and objects
  in non-`public` schemas. 13 projects applied with at most 3 failures. 130 tables in `public`.
- One project keeps every table in its own schema; `rlscheck` stops on it with exit 2 ("no tables in the export"),
  since only `public` is checked.

## Precision (without a matrix)

Every finding at Medium and above was labelled by hand, by reading the function, view or policy and its helpers,
and again by an independent agent that did not see my labels. The two agreed on all 27 findings.

| Run | Findings | Real | Precision |
|---|---|---|---|
| Before this round's fixes | 8 High | 2 | 25% |
| After the fixes, High | 9 | 6 | 67% |
| After the fixes, Medium | 15 | 0 | 0% |
| After the fixes, Medium and above | 24 | 6 | 25% |

The "after" numbers are on the same sample the fixes came from, so they flatter the checker.

**False alarms that led to fixes** (each is a general shape, with a test variant):

- a `SECURITY DEFINER` RPC that first checks "signed in" and then calls a membership helper that raises: the
  signed-in guard hid the real check (2 findings);
- the Supabase CLI's published local `service_role` key (`iss: supabase-demo`) reported as a leaked key: now Low.

**False alarms left as they are:**

- an RPC that returns an invitation only to a caller who passes its token hash (the token is the access check);
- a definer view that returns `count(*)` over `LIMIT 1`, i.e. whether the app is set up;
- an RPC that returns the Vault secret holding the project URL, which is public anyway;
- 15 write policies with `using (true)` for `authenticated` in a CRM where a trigger on `auth.users` blocks
  self sign-up, so every account is staff. Without a matrix the checker cannot know that.

`--no-matrix` also printed 140 Low findings, not labelled. Most are the same on every project (default privileges,
sequence grants, `search_path`, definer functions that do check the caller), so they are noise for a first read.

## Recall

**Seeded bugs.** One bug at a time was added as a last migration, then the project was exported and checked:
8 matrix-free classes (RLS off, a definer RPC dumping a table, `user_metadata` in a policy, a hard-coded
`service_role` JWT, SQL injection, an always-true update policy for anon, a definer view, an `app_metadata`
writer) on 5 projects, and 5 policy classes (open select, "any signed-in user" select, update without check, open
insert, open delete) on 3 projects with a matrix written from their README. **55 of 55 were found at the expected
severity.** These are the shapes the rules were written for, by the same author, so this shows the rules work end to
end on real schemas, not that the checker finds what nobody anticipated.

**Misses found in the wild**, which say more:

- a definer RPC that anyone can call and that sends an HTTP request to the Storage API with a `service_role` key:
  it read no table, so it was Low. Now High (Medium without a credential in the call);
- always-true write policies: with a matrix they are judged, but `--no-matrix` skipped policies entirely. Splinter
  flags them (`rls_policy_always_true`). Now High for anon, Medium for signed-in users, Low for insert-only;
- still missed: a `select using (true)` policy that exposes personal columns, and a wrapper RPC that only calls the
  HTTP-sending one. Without a matrix the first is indistinguishable from a public catalogue.

## Comparison with the Supabase Security Advisor (splinter)

Splinter's SQL ran on the same PGlite databases: 288 security warnings and errors. 153 are `search_path` warnings on
every function, invoker or not, and 102 flag every `SECURITY DEFINER` function that anon or authenticated can run,
whether or not it checks the caller. `rlscheck` reports those as Low unless the function has no check, which is what
cuts its High list to 9. Splinter found one class `rlscheck --no-matrix` missed (always-true write policies, now
added). `rlscheck` found three things splinter does not: which definer RPCs lack a caller check, the HTTP-sending
RPC, and the hard-coded key. The two are complementary: splinter is broad and shallow, `rlscheck` is narrow and
reads function bodies.

## With a matrix

On the three projects with a hand-written matrix (simple owner-only and public-catalogue templates), `rlscheck`
reported nothing at Medium or above, which matched their policies. The sample is too small and too simple to measure
precision of the policy rules on real code; the lab and the 159 variants remain the main evidence for those.

## Against the bar in the plan

| Criterion | Target | Result |
|---|---|---|
| No crash, under 10 s | all projects | met (max 0.26 s; one informative exit 2) |
| Precision, Medium and above | at least 80% | not met: 25% |
| Precision, High and Critical | at least 90% | not met: 67% |
| Recall on seeded bugs | at least 90% | met: 100%, with the caveat above |

## Real problems found

Three projects have problems an attacker could use today: anyone with the anon key can rewrite other users' rows and
read and write every conversation in one; anyone can delete any Storage object through an RPC in another (once the
real key is set as its README says); a third leaks which organisations and projects any user belongs to (ids only).
They are listed by name only in my private notes. They are being disclosed privately to the maintainers, and
nothing identifying a project will be published until each has had a reasonable time to fix it.

## Hold-out run (2026-12-13)

The numbers above were measured on the projects the fixes came from. To get an honest number, `rlscheck` was frozen
at commit `162d4ff` and run with `--no-matrix` on 15 different projects, with no change to the tool before or after
measuring.

- **Selection, fixed before looking at results:** GitHub search for Supabase projects, sorted by stars, skipping
  the first sample, forks and archived repositories. The first 15 whose `supabase/migrations` hold at least 3
  `create policy` and 3 `create table` were taken (181 candidates were looked at to get them).
- **Applying:** every project exported. Three applied only in part (about 49%, 27% and 36% of their statements
  failed in PGlite), so the checker saw an incomplete schema there.
- **Labelling:** two agents labelled every finding at medium and above independently, and agreed on all 29. Two
  more agents read the migrations looking for real problems the checker missed. A fifth tried to refute each claimed
  miss, and confirmed 9 of them. I re-checked the most severe one by hand.

| | Findings | Real | Precision |
|---|---|---|---|
| Medium and above | 29 | 24 | 83% |
| High and Critical | 15 | 10 | 67% |
| Medium | 14 | 14 | 100% |
| Medium and above, without the project with the most findings | 13 | 8 | 62% |

The headline 83% is carried by one multi-tenant project with open sign-up. 16 of the 29 findings were there, and its
always-true write policies were all real. The other 13 findings put precision at 62%.

**False alarms (5 findings):**
- a table without RLS in a project whose later migration shows Supabase's automatic RLS trigger was active;
- a definer RPC whose check is a hashed shared secret;
- two `EXECUTE` calls built from constants stored in a table no API role can write;
- a definer RPC that only adds 1 to a view counter.

**Misses (9 confirmed, in 3 projects):**
- 1 critical: a table of plaintext API tokens readable by anon, where those tokens unlock full access through other
  policies. The checker reported only the always-true delete on that table.
- 2 high: profile and subscriber emails readable by anon.
- 6 medium: invitee emails and other users' to-do items readable by anyone; signed-in users can add themselves to
  any project; the submitter's email is exposed through a public catalogue; an owner can approve their own listing;
  Storage write policies are tied only to the bucket.

Most misses are reads: `select using (true)` on tables that hold personal data or secrets. Without a matrix the
checker cannot tell those from a public catalogue, and it stays silent. The Storage policy is outside its scope.

**Recall** on what was found: 24 of 33 real problems, 73%. This is a ceiling, not a measurement. Recall can only be
lower, because the hunt for misses was done by agents and was not exhaustive.

| Criterion (from the plan) | Target | Hold-out result |
|---|---|---|
| No crash, under 10 s | all | met (max 3.2 s, on 8,121 statements) |
| Precision, medium and above | 80% | met only because one project dominates; 62% without it |
| Precision, high and critical | 90% | not met: 67% |
| Recall on real problems | 90% | not met: at most 73% |

Four of the 15 projects have problems that someone could exploit today. They are not named here.

## Third sample (2026-12-13)

After the hold-out run, one rule was added for its most common miss: `select using (true)` on tables whose column
names look like secrets or personal data (commit `35593bc`). The tool was then frozen at that commit and run with
`--no-matrix` on 15 more projects, picked by the same rule, skipping every project already looked at (198
candidates).

- **Applying:** all 15 exported, with at most 5 failed statements per project. Slowest check 1.2 s.
- **Labelling:** same method as the hold-out run. Two agents agreed on 20 of 22 findings. I settled the other two by
  reading the migrations, and counted both as false alarms. Two agents hunted for misses and a fifth tried to refute
  them; all 9 claimed misses survived.

| | Findings | Real | Precision |
|---|---|---|---|
| Medium and above | 22 | 6 | 27% |
| High and Critical | 19 | 6 | 32% |
| Medium | 3 | 0 | 0% |
| Medium and above, without the project with the most findings | 15 | 6 | 40% |

**Real (6):** four definer RPCs that add, remove or grant credits for any workspace without checking the caller, one
that drains another user's credits, and a users table without RLS (emails, Stripe ids, subscription level).

**False alarms (16):**
- 9 definer RPCs that do what the app shows publicly: leaderboard and site statistics, a newsletter sign-up, a
  public profile search, the project URL;
- 2 definer RPCs for an intended anonymous flow (joining a public interview, or an invite checked by a secret token);
- 1 definer RPC that trusts a caller-supplied user id, but needs two UUIDs that nothing in the schema exposes;
- 2 `EXECUTE` calls whose table names come from a constant list through `format('%I')`, with every argument bound;
- 1 `update using (true)`. Postgres also applies the select policies when an UPDATE has a WHERE clause, and here
  select is limited to the owner, so a stranger reaches no rows. The checker does not model this;
- 1 hit of the new rule: a contact address that users publish on purpose for a public hiring page.

**Misses (9 confirmed, in 6 projects):**
- 4 Storage policies tied only to the bucket, including one `for all` on `storage.buckets`. Out of the checker's scope;
- 2 owners who can raise their own credit balance (update policy tied to the owner, no column limit);
- 1 secret invite token readable by anon through a policy that is not literally `true`
  (`token is not null or ...`);
- 1 insert into any running session's messages;
- 1 account email copied into a public `username` column, which the column-name rule cannot see.

**Recall** on what was found: 6 of 15, 40% at most. Without the Storage misses, 6 of 11.

The new rule fired once, on a false alarm, and caught nothing real here. On the hold-out projects it would have
reported 7 findings, all real, but that sample is where the rule came from, so it does not count.

| Criterion (from the plan) | Target | Third sample |
|---|---|---|
| No crash, under 10 s | all | met (max 1.2 s) |
| Precision, medium and above | 80% | not met: 27% |
| Precision, high and critical | 90% | not met: 32% |
| Recall on real problems | 90% | not met: at most 40% |

Across three samples the precision of definer-RPC findings swings with how the project is written: most are either
real privilege bugs or deliberate public endpoints, and names and grants alone cannot tell them apart. The checker
stays a first pass that points a reviewer at functions and tables to read, not a verdict.

Seven of the 15 projects have problems that someone could exploit today. They are not named here.

### After the third sample

One false alarm above, `update using (true)` on a table whose select policy is owner-only, was a modelling gap: Postgres
also applies the select policies to an UPDATE or DELETE with a WHERE clause, and Supabase rejects one without. The
checker now reports an always-true update or delete as low when every select policy for those roles is tied to the
caller (`auth.uid()` or `auth.jwt()`), or when there is none. Re-running all 45 projects changed exactly that one
finding. It came from this sample, so it is not a new measurement.

## Sample size

45 projects in three samples of 15, 75 findings at medium and above, 3 matrices. Treat every percentage here as a rough signal.
