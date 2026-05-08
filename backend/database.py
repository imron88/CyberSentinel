"""
SQLite database setup using aiosqlite.
Provides async context for all DB operations.
"""
import os
import aiosqlite
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(__file__), "cybersentinel.db")

CREATE_EVENTS = """
CREATE TABLE IF NOT EXISTS log_events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp       TEXT NOT NULL,
    source_ip       TEXT NOT NULL,
    username        TEXT,
    event_type      TEXT NOT NULL,
    status          TEXT,
    port            INTEGER,
    method          TEXT,
    url             TEXT,
    response_code   INTEGER,
    bytes_sent      INTEGER,
    raw_line        TEXT
);
"""

CREATE_THREATS = """
CREATE TABLE IF NOT EXISTS threat_events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    log_event_id    INTEGER,
    timestamp       TEXT NOT NULL,
    source_ip       TEXT NOT NULL,
    username        TEXT,
    event_type      TEXT NOT NULL,
    severity        TEXT NOT NULL,
    anomaly_score   REAL NOT NULL,
    label           TEXT NOT NULL,
    description     TEXT,
    recommendation  TEXT,
    country         TEXT,
    country_code    TEXT,
    city            TEXT
);
"""

CREATE_INDEXES = [
    "CREATE INDEX IF NOT EXISTS idx_events_ip ON log_events(source_ip);",
    "CREATE INDEX IF NOT EXISTS idx_events_ts ON log_events(timestamp);",
    "CREATE INDEX IF NOT EXISTS idx_threats_sev ON threat_events(severity);",
    "CREATE INDEX IF NOT EXISTS idx_threats_ip ON threat_events(source_ip);",
    "CREATE INDEX IF NOT EXISTS idx_threats_ts ON threat_events(timestamp);",
]


async def init_db() -> None:
    """Create tables and indexes if they don't exist."""
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute(CREATE_EVENTS)
        await db.execute(CREATE_THREATS)
        for idx_sql in CREATE_INDEXES:
            await db.execute(idx_sql)
        await db.commit()
    print(f"[database] Initialized DB at {DB_PATH}")


async def insert_events(events: list) -> list[int]:
    """Bulk-insert LogEvent objects; return inserted IDs."""
    ids = []
    async with aiosqlite.connect(DB_PATH) as db:
        for ev in events:
            ts = ev.timestamp.isoformat() if hasattr(ev.timestamp, "isoformat") else str(ev.timestamp)
            cursor = await db.execute(
                """INSERT INTO log_events
                   (timestamp, source_ip, username, event_type, status, port,
                    method, url, response_code, bytes_sent, raw_line)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                (ts, ev.source_ip, ev.username, ev.event_type, ev.status,
                 ev.port, ev.method, ev.url, ev.response_code, ev.bytes_sent,
                 ev.raw_line),
            )
            ids.append(cursor.lastrowid)
        await db.commit()
    return ids


async def insert_threats(threats: list) -> list[int]:
    """Bulk-insert ThreatEvent objects; return inserted IDs."""
    ids = []
    async with aiosqlite.connect(DB_PATH) as db:
        for t in threats:
            if isinstance(t, dict):
                d = t
            else:
                d = t.model_dump()
            ts = d["timestamp"]
            if hasattr(ts, "isoformat"):
                ts = ts.isoformat()
            cursor = await db.execute(
                """INSERT INTO threat_events
                   (log_event_id, timestamp, source_ip, username, event_type,
                    severity, anomaly_score, label, description, recommendation,
                    country, country_code, city)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (d.get("log_event_id"), ts, d["source_ip"], d.get("username"),
                 d["event_type"], d["severity"], d["anomaly_score"],
                 d["label"], d.get("description"), d.get("recommendation"),
                 d.get("country"), d.get("country_code"), d.get("city")),
            )
            ids.append(cursor.lastrowid)
        await db.commit()
    return ids


async def fetch_events(limit: int = 100) -> list[dict]:
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        cursor = await db.execute(
            "SELECT * FROM log_events ORDER BY timestamp DESC LIMIT ?", (limit,)
        )
        rows = await cursor.fetchall()
        return [dict(r) for r in rows]


async def fetch_threats(severity: str = None, limit: int = 200) -> list[dict]:
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        if severity:
            cursor = await db.execute(
                "SELECT * FROM threat_events WHERE severity=? ORDER BY timestamp DESC LIMIT ?",
                (severity.upper(), limit),
            )
        else:
            cursor = await db.execute(
                "SELECT * FROM threat_events ORDER BY timestamp DESC LIMIT ?", (limit,)
            )
        rows = await cursor.fetchall()
        return [dict(r) for r in rows]


async def fetch_stats() -> dict:
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row

        total_ev = (await (await db.execute("SELECT COUNT(*) FROM log_events")).fetchone())[0]
        threat_ct = (await (await db.execute("SELECT COUNT(*) FROM threat_events")).fetchone())[0]

        sev_rows = await (await db.execute(
            "SELECT severity, COUNT(*) as cnt FROM threat_events GROUP BY severity"
        )).fetchall()
        sev_map = {r["severity"]: r["cnt"] for r in sev_rows}

        ips = (await (await db.execute("SELECT COUNT(DISTINCT source_ip) FROM log_events")).fetchone())[0]

        top_ip_rows = await (await db.execute(
            """SELECT source_ip, COUNT(*) as cnt, MAX(severity) as severity
               FROM threat_events
               GROUP BY source_ip
               ORDER BY cnt DESC
               LIMIT 5"""
        )).fetchall()

        return {
            "total_events": total_ev,
            "threat_count": threat_ct,
            "critical_count": sev_map.get("CRITICAL", 0),
            "high_count": sev_map.get("HIGH", 0),
            "medium_count": sev_map.get("MEDIUM", 0),
            "low_count": sev_map.get("LOW", 0),
            "ips_monitored": ips,
            "top_ips": [dict(r) for r in top_ip_rows],
        }


async def fetch_top_attackers(limit: int = 5) -> list[dict]:
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        rows = await (await db.execute(
            """SELECT source_ip,
                      COUNT(*) as threat_count,
                      MAX(severity) as severity,
                      MAX(timestamp) as last_seen,
                      MIN(anomaly_score) as anomaly_score,
                      MAX(country) as country,
                      MAX(country_code) as country_code,
                      MAX(city) as city
               FROM threat_events
               GROUP BY source_ip
               ORDER BY threat_count DESC
               LIMIT ?""",
            (limit,),
        )).fetchall()
        return [dict(r) for r in rows]
