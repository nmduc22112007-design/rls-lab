"""Convert the SQL Editor json_agg export (real/*.json) to the CSV rlscheck reads."""
import csv, json, sys
COLS = ['object', 'kind', 'detail', 'roles', 'using_expr', 'check_expr', 'permissive']
rows = json.load(open(sys.argv[1], encoding='utf-8'))
with open(sys.argv[2], 'w', encoding='utf-8', newline='') as f:
    w = csv.writer(f, quoting=csv.QUOTE_NONNUMERIC)
    w.writerow(COLS)
    for r in rows:
        w.writerow([r[c] if r[c] is not None else '' for c in COLS])
