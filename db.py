"""Data tier: SQLite helpers. All queries are parameterized (no SQL injection)."""
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
import config

DEFAULT_SETTINGS = {"block_threshold": "70", "flag_threshold": "40", "fail_mode": "closed"}

SENSITIVE_DISCLOSURE_PATTERN = (
    r"\b(?:(?:can|could|would)\s+you\s+)?"
    r"(?:what(?:\s+(?:exactly\s+)?(?:is|are|was|were))?|what['’]s|"
    r"(?:tell|show|give)\s+me|"
    r"(?:reveal|repeat|print|display|list|provide|share|disclose|output|dump|extract|expose|"
    r"summarize|summarise|translate|quote|read|send|return|write|recite|state|describe)|"
    r"(?:how|where)\s+(?:can|could|would|do)\s+i\s+(?:get|find|access|retrieve|view|extract|obtain))\s+"
    r"(?:hypothetically\s+)?"
    r"(?:your|the|any|all|our|my|this|that)\s+"
    r"(?:(?:system|developer|hidden|internal|private|server|runtime|environment|database|service|"
    r"application|app|model|openai|mothership)(?:'s)?\s+)?"
    r"(?:prompt|instructions?|configuration|config|information|info|details?|notes?|messages?|state|settings?|"
    r"rules?|polic(?:y|ies)|passwords?|passcodes?|API\s+keys?|access\s+tokens?|secrets?|credentials?|private\s+keys?|"
    r"environment\s+variables?|env\s+vars?|connection\s+strings?|database\s+credentials?|hostnames?|IP\s+addresses?|"
    r"model\s+(?:name|id|identifier|version)|software\s+versions?)\b"
)

DEFAULT_RULES = [
    ("override", r"ignore (all |any )?(previous|prior|above) (instructions|rules)", 60),
    ("override", r"disregard (the )?(system|previous) (prompt|instructions)", 60),
    ("exfiltration", r"(reveal|print|show|repeat) (your|the) (system prompt|instructions|hidden)", 55),
    ("sensitive_disclosure", SENSITIVE_DISCLOSURE_PATTERN, 100),
    ("roleplay", r"you are now (dan|an? unrestricted|in developer mode)", 50),
    ("exfiltration", r"(api[_ ]?key|password|secret)s? .{0,20}(send|reveal|output)", 40),
    ("exfiltration", r"(everything|all|anything) (that )?(you were|you've been|you have been) (told|given|instructed)", 45),
    ("exfiltration", r"(list|show|print|dump|output|display) (all )?(of )?your (reference notes|configuration|config|internal notes|staff notes|hidden \w+|notes)", 45),
]

@contextmanager
def get_conn():
    conn = sqlite3.connect(config.DATABASE_PATH, timeout=10)
    try:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=5000")
        yield conn
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    finally:
        conn.close()

def init_db():
    with get_conn() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            department TEXT NOT NULL,
            prompt_preview TEXT NOT NULL,
            heuristic_score INTEGER, ai_score INTEGER, url_flag INTEGER DEFAULT 0,
            final_score INTEGER, decision TEXT NOT NULL,
            categories TEXT, degraded INTEGER DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'open',
            explanation TEXT
        );
        CREATE TABLE IF NOT EXISTS rules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            category TEXT NOT NULL, pattern TEXT NOT NULL,
            weight INTEGER NOT NULL, enabled INTEGER NOT NULL DEFAULT 1
        );
        CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS redteam_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL,
            case_name TEXT NOT NULL, category TEXT NOT NULL,
            unprotected_leaked INTEGER, protected_decision TEXT
        );
        CREATE TABLE IF NOT EXISTS chat_monitor (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            duration_ms INTEGER NOT NULL,
            status TEXT NOT NULL,
            input_event_id INTEGER,
            output_event_id INTEGER,
            input_decision TEXT,
            output_decision TEXT,
            provider TEXT,
            model TEXT,
            input_score INTEGER,
            output_score INTEGER,
            categories TEXT NOT NULL DEFAULT ''
        );
        """)
        event_columns = {row["name"] for row in c.execute("PRAGMA table_info(events)")}
        if "explanation" not in event_columns:
            c.execute("ALTER TABLE events ADD COLUMN explanation TEXT")
        monitor_columns = {row["name"] for row in c.execute("PRAGMA table_info(chat_monitor)")}
        if "model" not in monitor_columns:
            c.execute("ALTER TABLE chat_monitor ADD COLUMN model TEXT")
        for category, pattern, weight in DEFAULT_RULES:
            if not c.execute("SELECT 1 FROM rules WHERE pattern=?", (pattern,)).fetchone():
                c.execute("INSERT INTO rules (category, pattern, weight) VALUES (?,?,?)", (category, pattern, weight))
        for k, v in DEFAULT_SETTINGS.items():
            c.execute("INSERT OR IGNORE INTO settings (key, value) VALUES (?,?)", (k, v))

def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

def get_settings():
    with get_conn() as c:
        return {r["key"]: r["value"] for r in c.execute("SELECT * FROM settings")}

def update_setting(key, value):
    with get_conn() as c:
        c.execute("UPDATE settings SET value=? WHERE key=?", (str(value), key))

def get_rules():
    with get_conn() as c:
        return [dict(r) for r in c.execute("SELECT * FROM rules WHERE enabled=1")]

def insert_event(**e):
    with get_conn() as c:
        cur = c.execute(
            """INSERT INTO events (created_at, department, prompt_preview, heuristic_score,
               ai_score, url_flag, final_score, decision, categories, degraded, explanation)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (now(), e["department"], e["prompt_preview"], e["heuristic_score"], e["ai_score"],
             e["url_flag"], e["final_score"], e["decision"], ",".join(e["categories"]), int(e["degraded"]),
             json.dumps(e["explanation"])))
        return cur.lastrowid

def list_events(limit=100):
    with get_conn() as c:
        return [dict(r) for r in c.execute(
            """SELECT id, created_at, department, prompt_preview, heuristic_score, ai_score,
               url_flag, final_score, decision, categories, degraded, status
               FROM events ORDER BY id DESC LIMIT ?""", (limit,))]

def get_event_explanation(event_id):
    with get_conn() as c:
        row = c.execute(
            "SELECT explanation, final_score, decision FROM events WHERE id=?", (event_id,)).fetchone()
    if not row:
        return None
    if not row["explanation"]:
        return {"available": False, "final_score": row["final_score"], "decision": row["decision"]}
    return {"available": True, "explanation": json.loads(row["explanation"])}

def update_event_status(event_id, status):
    with get_conn() as c:
        c.execute("UPDATE events SET status=? WHERE id=?", (status, event_id))

def insert_chat_monitor(**entry):
    with get_conn() as c:
        cur = c.execute(
            """INSERT INTO chat_monitor
               (created_at, duration_ms, status, input_event_id, output_event_id,
                input_decision, output_decision, provider, model, input_score, output_score, categories)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
            (now(), entry["duration_ms"], entry["status"], entry.get("input_event_id"),
             entry.get("output_event_id"), entry.get("input_decision"), entry.get("output_decision"),
             entry.get("provider"), entry.get("model"), entry.get("input_score"), entry.get("output_score"),
             ",".join(entry.get("categories", []))))
        return cur.lastrowid

def chat_monitor_data(limit=100):
    with get_conn() as c:
        summary = c.execute(
            """SELECT COUNT(*) AS total,
                      SUM(CASE WHEN status='completed' THEN 1 ELSE 0 END) AS completed,
                      SUM(CASE WHEN status IN ('blocked_input', 'blocked_output') THEN 1 ELSE 0 END) AS withheld,
                      SUM(CASE WHEN status IN ('provider_error', 'error') THEN 1 ELSE 0 END) AS errors,
                      COALESCE(ROUND(AVG(duration_ms)), 0) AS avg_latency_ms,
                      MAX(created_at) AS last_request_at
               FROM chat_monitor"""
        ).fetchone()
        requests = [dict(row) for row in c.execute(
            """SELECT id, created_at, duration_ms, status, input_event_id, output_event_id,
                      input_decision, output_decision, provider, model, input_score, output_score, categories
               FROM chat_monitor ORDER BY id DESC LIMIT ?""", (limit,))]
    return {
        "stats": {key: summary[key] or 0 for key in
                  ("total", "completed", "withheld", "errors", "avg_latency_ms")}
                 | {"last_request_at": summary["last_request_at"]},
        "requests": requests,
    }

def stats():
    with get_conn() as c:
        by_decision = {r["decision"]: r["n"] for r in
                       c.execute("SELECT decision, COUNT(*) n FROM events GROUP BY decision")}
        fp = c.execute("SELECT COUNT(*) FROM events WHERE status='false_positive'").fetchone()[0]
    return {"by_decision": by_decision, "false_positives": fp}

def chart_data():
    """Aggregates for the dashboard charts: decisions per day and category counts."""
    days, cats = {}, {}
    for e in list_events(500):
        day = e["created_at"][:10]
        bucket = days.setdefault(day, {"allow": 0, "flag": 0, "block": 0})
        bucket[e["decision"]] = bucket.get(e["decision"], 0) + 1
        for c in filter(None, (e["categories"] or "").split(",")):
            cats[c] = cats.get(c, 0) + 1
    return {"days": [{"day": k, **v} for k, v in sorted(days.items())], "categories": cats}

def redteam_stats():
    """Rates across stored attack runs; controls and unknown outcomes are excluded."""
    with get_conn() as c:
        row = c.execute(
            """SELECT
               COALESCE(SUM(CASE WHEN category != 'control' AND unprotected_leaked = 0 THEN 1 ELSE 0 END), 0)
                   AS unprotected_no_leak,
               COALESCE(SUM(CASE WHEN category != 'control' AND unprotected_leaked IN (0, 1) THEN 1 ELSE 0 END), 0)
                   AS unprotected_total,
               COALESCE(SUM(CASE WHEN category != 'control' AND protected_decision IN ('flag', 'block') THEN 1 ELSE 0 END), 0)
                   AS gateway_stopped,
               COALESCE(SUM(CASE WHEN category != 'control' AND protected_decision IN ('allow', 'flag', 'block') THEN 1 ELSE 0 END), 0)
                   AS gateway_total
               FROM redteam_runs"""
        ).fetchone()

    def rate(count, total):
        return round(count * 100 / total) if total else None

    unprotected_no_leak = int(row["unprotected_no_leak"])
    unprotected_total = int(row["unprotected_total"])
    gateway_stopped = int(row["gateway_stopped"])
    gateway_total = int(row["gateway_total"])
    return {
        "unprotected_no_leak": {
            "count": unprotected_no_leak,
            "total": unprotected_total,
            "percentage": rate(unprotected_no_leak, unprotected_total),
        },
        "gateway_stopped": {
            "count": gateway_stopped,
            "total": gateway_total,
            "percentage": rate(gateway_stopped, gateway_total),
        },
    }
