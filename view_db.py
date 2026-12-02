"""Prints the SQLite tables as readable text. Uses only Python's built-in sqlite3 module.
Usage:
  python view_db.py                 show every table (latest 15 rows each)
  python view_db.py events          show one table
  python view_db.py events 50       show up to 50 rows
"""
import sqlite3, sys
import config

WIDTH = 38   # longest a cell may be before it is shortened

def show(conn, table, limit):
    cur = conn.execute(f"SELECT * FROM {table} ORDER BY 1 DESC LIMIT ?", (limit,))
    cols = [d[0] for d in cur.description]
    rows = [[("" if v is None else str(v)).replace("\n", " ")[:WIDTH] for v in r] for r in cur.fetchall()]
    total = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
    widths = [max(len(c), *(len(r[i]) for r in rows)) if rows else len(c) for i, c in enumerate(cols)]
    print(f"\n=== {table}  ({total} rows, showing {len(rows)}) ===")
    print("  ".join(c.ljust(w) for c, w in zip(cols, widths)))
    print("  ".join("-" * w for w in widths))
    for r in rows:
        print("  ".join(v.ljust(w) for v, w in zip(r, widths)))

conn = sqlite3.connect(config.DATABASE_PATH, timeout=10)
conn.execute("PRAGMA query_only=ON")        # this viewer can read but never write
tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
wanted = [sys.argv[1]] if len(sys.argv) > 1 else tables
limit = int(sys.argv[2]) if len(sys.argv) > 2 else 15
for t in wanted:
    if t not in tables:
        print(f"No table named '{t}'. Available: {', '.join(tables)}")
        continue
    show(conn, t, limit)
