"""Stores what an endpoint's own antivirus (Microsoft Defender) reports."""

import sqlite3

from processStore import connect, utc_text

_COLUMNS = (
    "agent_id", "event_key", "hostname", "product", "status", "threat_name", "category",
    "severity", "verdict", "resource", "process_name", "username", "detected_at", "updated_at",
)


def initialize(connection: sqlite3.Connection) -> None:
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS antivirus_alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            agent_id TEXT NOT NULL,
            event_key TEXT NOT NULL,
            hostname TEXT NOT NULL DEFAULT '',
            product TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL,
            threat_name TEXT NOT NULL DEFAULT '',
            category TEXT NOT NULL DEFAULT '',
            severity TEXT NOT NULL DEFAULT 'unknown',
            verdict TEXT NOT NULL,
            resource TEXT NOT NULL DEFAULT '',
            process_name TEXT NOT NULL DEFAULT '',
            username TEXT NOT NULL DEFAULT '',
            detected_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE (agent_id, event_key)
        )
        """
    )
    connection.execute("CREATE INDEX IF NOT EXISTS ix_antivirus_alerts_detected ON antivirus_alerts(detected_at)")


def record(db_path, event) -> dict | None:
    """Store a report and return the alert, or None when it says nothing new.

    The antivirus reports a detection first and its outcome afterwards, and the Agent
    repeats recent reports after every start.
    """
    occurred_at = utc_text(event.occurred_at)
    row = {
        **event.model_dump(exclude={"occurred_at"}),
        # Turning protection off is often an administrator's choice, so it is not called malicious.
        "verdict": "malicious" if event.severity in {"critical", "high"} and event.status != "protection_off" else "suspicious",
        "detected_at": occurred_at,
        "updated_at": occurred_at,
    }
    with connect(db_path) as connection:
        changed = connection.execute(
            f"""
            INSERT INTO antivirus_alerts ({', '.join(_COLUMNS)})
            VALUES ({', '.join(f':{column}' for column in _COLUMNS)})
            ON CONFLICT (agent_id, event_key) DO UPDATE
            SET status = excluded.status, updated_at = excluded.updated_at
            WHERE excluded.status NOT IN ('detected', antivirus_alerts.status)
              AND excluded.updated_at >= antivirus_alerts.updated_at
            """,
            row,
        ).rowcount
        if not changed:
            return None
        stored = connection.execute(
            "SELECT * FROM antivirus_alerts WHERE agent_id = ? AND event_key = ?", (event.agent_id, event.event_key)
        ).fetchone()
        return dict(stored)


def list_alerts(db_path, agent_id=None, query=None, limit=200) -> list[dict]:
    clauses, parameters = [], []
    if agent_id:
        clauses.append("agent_id = ?")
        parameters.append(agent_id)
    if query:
        # instr() treats % and _ as ordinary characters, unlike LIKE.
        fields = "threat_name || ' ' || resource || ' ' || process_name || ' ' || username || ' ' || hostname"
        clauses.append(f"instr(lower({fields}), lower(?)) > 0")
        parameters.append(query)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with connect(db_path) as connection:
        rows = connection.execute(
            f"SELECT * FROM antivirus_alerts {where} ORDER BY detected_at DESC, id DESC LIMIT ?", (*parameters, limit)
        ).fetchall()
    return [dict(row) for row in rows]
