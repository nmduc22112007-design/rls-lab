# Project summary

Status: finished, in maintenance (2026-12-13). Changes from here on only follow up on disclosed reports.

## What it is

- **A lab.** A Supabase schema with six deliberate Row Level Security bugs (BUG-1 to BUG-6 in the
  [README](../README.md)), fake users, tests that prove each exploit in PGlite, and a one-transaction fix with an exact
  rollback. All six exploits were also reproduced, and then blocked, on a real Supabase project over REST.
- **A checker.** [`rlscheck`](../cli/rlscheck.py), one Python file using only the standard library. It reads a CSV export
  of policies, grants, functions, views and columns, and compares them with an access matrix (who may do what to which
  rows). Without a matrix (`--no-matrix`) it runs only the rules that need no intent: RLS off, definer functions callable
  through the API, secrets in function source, `user_metadata` in policies, dynamic SQL, always-true policies.
- **A measurement.** The checker was run on 45 open-source projects in three samples of 15, applied from their
  migrations into PGlite. No live system was contacted.

## How it was built

| Stage | What happened |
|---|---|
| Lab and audit | six bugs, exploit tests, fix and rollback, matrix, report |
| Checker | matrix comparison, then function, view, grant and secret rules |
| Six red-team rounds | agents tried to fool the checker; every confirmed bypass became a regression variant (167 now) |
| Real-world sample 1 | `--no-matrix` mode; the tool was fixed against this sample, so its numbers are optimistic |
| Sample 2 (tool frozen) | the first honest number |
| Read rule | `select using (true)` on secret or personal column names, from sample 2's misses |
| Sample 3 (tool frozen again) | checked whether that rule generalises |
| Write-reach fix | always-true update/delete judged against the select policies, from a sample 3 false alarm |

## Results

| | Sample 1 (tuned on it) | Sample 2 (frozen) | Sample 3 (frozen) |
|---|---|---|---|
| Precision, medium and above | 25% | 83% (62% without one project) | 27% |
| Precision, high and critical | 6 of 9 | 67% | 32% |
| Recall, at most | not measured | 73% | 40% |
| Runtime | under 0.3 s | max 3.2 s | max 1.2 s |

Seeded bugs: 55 of 55 caught at the expected severity. Details: [eval-results.md](eval-results.md).

## What I learned

1. **A schema does not say what is intended.** Most false alarms were functions and tables that are public on purpose:
   leaderboards, newsletter sign-ups, catalogues. Names and grants alone cannot tell them from a leak. Only a matrix
   written by someone who knows the app makes the output trustworthy.
2. **A rule tuned on one sample says little about the next.** The read rule would have caught 7 real problems in the
   sample it came from, and caught none in the next one.
3. **Freeze the tool before measuring.** Sample 1 and sample 2 differ by a factor of three in precision; only frozen
   runs give a number worth quoting.
4. **RLS fails silently.** A blocked read returns 200 with no rows, so broken policies never show up in logs.
5. **Postgres applies select policies to filtered writes.** An always-true update policy is only dangerous when select
   also shows the rows, which the checker learnt from a false alarm.

## Limits

- Without a matrix, expect roughly one real problem in every three or four findings, and expect it to miss more than
  half of the real ones.
- Out of scope: Storage policies, Edge Functions, application code, keys leaked in the frontend.
- Recall numbers are ceilings: misses were hunted by agents, not exhaustively.

## Responsible disclosure

Real problems found in other people's projects were reported privately (a GitHub security advisory and email), with a
fix tested on a minimal reproduction. Those projects are not named anywhere in this repository until their maintainers
have fixed them or agreed.
