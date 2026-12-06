"""SQLite storage for scan history and analytics."""
import json
import os
import re
import sqlite3
from contextlib import closing

from detector import LEVELS, verdict_for


def redact(url):
    """Remove passwords and query values before a URL is saved."""
    if re.match(r"(?i)(javascript|data|vbscript):", url):
        return url.split(":", 1)[0] + ":[removed]"
    url = re.sub(r"^((?:[a-zA-Z][\w+.-]*://)?)[^/?#\\]*@", r"\1[removed]@", url)
    return re.split(r"[?#]", url, maxsplit=1)[0]


def connect(path):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(path):
    """Create the table, and upgrade an older database without losing rows."""
    with closing(connect(path)) as conn, conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            score INTEGER NOT NULL,
            level TEXT NOT NULL,
            verdict TEXT NOT NULL,
            findings TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')))""")
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(scans)")}
        for name, kind in (("domain", "TEXT"), ("ml_score", "INTEGER"), ("details", "TEXT")):
            if name not in columns:
                conn.execute(f"ALTER TABLE scans ADD COLUMN {name} {kind}")
        # Old rows used three levels; relabel them from their saved score.
        for row in conn.execute("SELECT id, score, level FROM scans").fetchall():
            level, label = verdict_for(row["score"])
            if level != row["level"]:
                conn.execute("UPDATE scans SET level=?, verdict=? WHERE id=?",
                             (level, label, row["id"]))


def save_scan(path, result):
    ml = result.get("ml") or {}
    details = [{k: f[k] for k in ("title", "detail", "points")} for f in result["findings"]]
    with closing(connect(path)) as conn, conn:
        cursor = conn.execute(
            "INSERT INTO scans (url, score, level, verdict, findings, domain, ml_score, details) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (redact(result["url"]), result["score"], result["level"], result["verdict"],
             json.dumps([f["title"] for f in result["findings"]]), result.get("domain", ""),
             # A demo model's score is not a real prediction, so it is not stored.
             None if ml.get("demo") else ml.get("phishing_score"), json.dumps(details)))
        return cursor.lastrowid


def _as_dict(row):
    item = dict(row)
    item["findings"] = json.loads(item["findings"])
    item["details"] = json.loads(item["details"]) if item.get("details") else [
        {"title": t, "detail": "", "points": None} for t in item["findings"]]
    return item


def recent_scans(path, limit=10, query="", level=""):
    sql, params = "SELECT * FROM scans WHERE 1=1", []
    if query:
        sql += " AND instr(lower(url), lower(?)) > 0"
        params.append(query)
    if level in LEVELS:
        sql += " AND level = ?"
        params.append(level)
    sql += " ORDER BY id DESC LIMIT ?"
    with closing(connect(path)) as conn:
        return [_as_dict(r) for r in conn.execute(sql, (*params, limit))]


def get_scan(path, scan_id):
    with closing(connect(path)) as conn:
        row = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    return _as_dict(row) if row else None


def delete_scan(path, scan_id):
    with closing(connect(path)) as conn, conn:
        return conn.execute("DELETE FROM scans WHERE id=?", (scan_id,)).rowcount > 0


def stats(path):
    totals = {"total": 0, **{level: 0 for level in LEVELS}}
    with closing(connect(path)) as conn:
        for row in conn.execute("SELECT level, COUNT(*) AS n FROM scans GROUP BY level"):
            totals[row["level"]] = row["n"]
            totals["total"] += row["n"]
    return totals


def analytics(path, days=7):
    """Numbers for the charts, all in the computer's local time."""
    zero = lambda: {level: 0 for level in LEVELS}
    with closing(connect(path)) as conn:
        daily = {r[0]: zero() for r in conn.execute(
            "WITH RECURSIVE d(n) AS (SELECT 0 UNION ALL SELECT n+1 FROM d WHERE n < ?) "
            "SELECT date('now','localtime','-' || n || ' days') FROM d ORDER BY n DESC", (days - 1,))}
        for day, level, n in conn.execute(
                "SELECT date(created_at,'localtime') d, level, COUNT(*) FROM scans GROUP BY d, level"):
            if day in daily:
                daily[day][level] = n
        monthly = {r[0]: zero() for r in conn.execute(
            "WITH RECURSIVE m(n) AS (SELECT 0 UNION ALL SELECT n+1 FROM m WHERE n < 5) "
            "SELECT strftime('%Y-%m','now','localtime','start of month','-' || n || ' months') "
            "FROM m ORDER BY n DESC")}
        for month, level, n in conn.execute(
                "SELECT strftime('%Y-%m',created_at,'localtime') m, level, COUNT(*) "
                "FROM scans GROUP BY m, level"):
            if month in monthly:
                monthly[month][level] = n
        heat = [[0] * 6 for _ in range(7)]  # weekday (Sunday first) x 4-hour block
        for weekday, hour, n in conn.execute(
                "SELECT CAST(strftime('%w',created_at,'localtime') AS INT), "
                "CAST(strftime('%H',created_at,'localtime') AS INT), COUNT(*) FROM scans GROUP BY 1, 2"):
            heat[weekday][hour // 4] += n
        average = conn.execute("SELECT AVG(score) FROM scans").fetchone()[0]
        counts = {}
        for (findings,) in conn.execute("SELECT findings FROM scans"):
            for title in json.loads(findings):
                counts[title] = counts.get(title, 0) + 1
    return {"daily": [{"label": k, **v} for k, v in daily.items()],
            "monthly": [{"label": k, **v} for k, v in monthly.items()],
            "heatmap": heat,
            "average": None if average is None else round(average),
            "indicators": sorted(counts.items(), key=lambda kv: -kv[1])[:6]}


def clear_scans(path):
    with closing(connect(path)) as conn, conn:
        conn.execute("DELETE FROM scans")
