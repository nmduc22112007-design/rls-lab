# Real-world evaluation

How `rlscheck` behaves on schemas it was not written against. Plan: [docs/eval-plan.md](../docs/eval-plan.md).
Results: [docs/eval-results.md](../docs/eval-results.md).

Only public migration files are read, and only into a local PGlite database. No live project is contacted.
Schemas, exports and per-project labels of other people's projects are not committed here.

## Reproduce

```powershell
git clone --depth 1 --filter=blob:none --sparse https://github.com/<owner>/<repo> repos/<owner>_<repo>
git -C repos/<owner>_<repo> sparse-checkout set supabase
node eval/run.mjs repos/<owner>_<repo> out/<owner>_<repo>.csv [splinter.sql]
python cli/rlscheck.py out/<owner>_<repo>.csv --no-matrix
```

`eval/run.mjs` applies `test/supabase-shim.sql`, then `eval/supabase-extra.sql` (Storage, Vault, `pg_net`, cron,
extra `auth.users` columns, a `real[]` stand-in for pgvector), then every `supabase/migrations/*.sql` file in name
order, one statement at a time. A statement PGlite cannot run (an `hnsw` index, an extension it lacks) is logged in
`<out>.log.json` and skipped. With `splinter.sql` from [supabase/splinter](https://github.com/supabase/splinter)
(the Supabase Security Advisor lints), its rows go to `<out>.splinter.json` for comparison.

`eval/matrices/` holds the access matrices written for three projects from their READMEs, before reading the
checker's output.
