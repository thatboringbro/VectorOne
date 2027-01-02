"""Process telemetry storage, process trees, and the cross-source attack timeline."""

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import json
import re
import sqlite3

import ruleEngine

TREE_DEPTH = 32
TREE_NODES = 300
_FLAGGED = ("malicious", "suspicious")

# A file's verdict is the worst of its rule verdict and its threat-intelligence verdict.
EFFECTIVE_FILE_VERDICT = """
    CASE
        WHEN 'malicious' IN (event.verdict, checks.verdict) THEN 'malicious'
        WHEN 'suspicious' IN (event.verdict, checks.verdict) THEN 'suspicious'
        ELSE COALESCE(event.verdict, checks.verdict, 'unknown')
    END
"""


@contextmanager
def connect(db_path):
    """Open a connection that commits on success and is always closed."""
    connection = sqlite3.connect(db_path, timeout=15)
    connection.row_factory = sqlite3.Row
    try:
        with connection:
            yield connection
    finally:
        connection.close()


def utc_text(value: object = None) -> str:
    """Normalize a timestamp to fixed-width UTC text so stored values sort chronologically."""
    parsed = None
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        # .NET emits seven fractional digits and Z; Python 3.10 accepts neither.
        text = re.sub(r"(\.\d{6})\d+", r"\1", value.strip()).replace("Z", "+00:00")
        text = re.sub(r"\.(\d{1,5})(?=$|[+-])", lambda match: "." + match.group(1).ljust(6, "0"), text)
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            parsed = None
    if parsed is None:
        parsed = datetime.now(timezone.utc)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat(timespec="microseconds")


def initialize(connection: sqlite3.Connection) -> None:
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS process_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            process_guid TEXT NOT NULL UNIQUE,
            parent_guid TEXT,
            agent_id TEXT NOT NULL,
            hostname TEXT NOT NULL DEFAULT '',
            pid INTEGER NOT NULL,
            ppid INTEGER NOT NULL,
            name TEXT NOT NULL,
            image_path TEXT NOT NULL DEFAULT '',
            command_line TEXT NOT NULL DEFAULT '',
            username TEXT NOT NULL DEFAULT '',
            started_at TEXT NOT NULL,
            ended_at TEXT,
            is_baseline INTEGER NOT NULL DEFAULT 0,
            verdict TEXT NOT NULL DEFAULT 'new',
            rule_matches TEXT NOT NULL DEFAULT '[]',
            mitre_context TEXT
        )
        """
    )
    for name, columns in (
        ("ix_process_events_parent", "parent_guid"),
        ("ix_process_events_agent_started", "agent_id, started_at"),
        ("ix_process_events_started", "started_at"),
    ):
        connection.execute(f"CREATE INDEX IF NOT EXISTS {name} ON process_events({columns})")


def _evaluate_batch(connection: sqlite3.Connection, batch) -> dict[str, dict]:
    """Run the rules on every new process in a batch and return the rows to store, by process."""
    rows = {}
    for event in batch.events:
        if event.event_type == "exit" or event.process_guid in rows:
            continue
        baseline = event.event_type == "baseline"
        record = {
            "process_guid": event.process_guid,
            "parent_guid": event.parent_guid,
            "agent_id": batch.agent_id,
            "hostname": batch.hostname,
            "pid": event.pid,
            "ppid": event.ppid,
            "name": event.name,
            "image_path": event.image_path,
            "command_line": event.command_line,
            "username": event.username,
            "started_at": utc_text(event.started_at),
            "is_baseline": int(baseline),
        }
        matches, verdict = [], "new"
        context = {"source": "local_heuristic", "techniques": []}
        # Processes that were already running when the Agent started are context, not detections.
        if not baseline:
            # The parent is either stored already or earlier in this batch.
            parent = connection.execute(
                "SELECT image_path, command_line, name FROM process_events WHERE process_guid = ?",
                (event.parent_guid,),
            ).fetchone() or rows.get(event.parent_guid)
            telemetry = {
                **record,
                "event_category": "process_creation",
                "os_product": batch.os_product,
                "parent_image": (parent["image_path"] or parent["name"]) if parent else None,
                "parent_command_line": parent["command_line"] if parent else None,
                "original_file_name": event.original_file_name,
                "file_description": event.file_description,
                "file_product": event.file_product,
                "file_company": event.file_company,
            }
            matches = ruleEngine.evaluate_sigma(telemetry)
            verdict = ruleEngine.elevate_verdict("new", matches)
            context = ruleEngine.merge_mitre_techniques(context, matches)
        rows[event.process_guid] = {**record, "verdict": verdict, "rule_matches": matches, "mitre_context": context}
    return rows


def record_batch(db_path, batch) -> list[dict]:
    """Store a batch of process events and return newly detected suspicious processes."""
    alerts = []
    with connect(db_path) as connection:
        # The first write locks the database for everyone else, so all rules run before it.
        rows = _evaluate_batch(connection, batch)
        for event in batch.events:
            if event.event_type == "exit":
                connection.execute(
                    "UPDATE process_events SET ended_at = ? "
                    "WHERE process_guid = ? AND agent_id = ? AND ended_at IS NULL",
                    (utc_text(event.ended_at), event.process_guid, batch.agent_id),
                )
                continue

            row = rows[event.process_guid]
            # A resent batch must not duplicate rows or alerts.
            inserted = connection.execute(
                """
                INSERT OR IGNORE INTO process_events
                    (process_guid, parent_guid, agent_id, hostname, pid, ppid, name, image_path,
                     command_line, username, started_at, is_baseline, verdict, rule_matches, mitre_context)
                VALUES
                    (:process_guid, :parent_guid, :agent_id, :hostname, :pid, :ppid, :name, :image_path,
                     :command_line, :username, :started_at, :is_baseline, :verdict, :rule_matches, :mitre_context)
                """,
                {
                    **row,
                    "rule_matches": json.dumps(row["rule_matches"]),
                    "mitre_context": json.dumps(row["mitre_context"]),
                },
            ).rowcount
            if inserted and row["verdict"] in _FLAGGED:
                alerts.append(row)
    return alerts


_COLUMNS = """
    process.id, process.process_guid, process.parent_guid, process.agent_id, process.hostname,
    process.pid, process.ppid, process.name, process.image_path, process.command_line,
    process.username, process.started_at, process.ended_at, process.is_baseline, process.verdict,
    process.rule_matches, process.mitre_context
"""


def _public(row: sqlite3.Row) -> dict:
    record = dict(row)
    record["is_baseline"] = bool(record["is_baseline"])
    record["rule_matches"] = json.loads(record["rule_matches"] or "[]")
    record["mitre_context"] = json.loads(record["mitre_context"] or "null") or {
        "source": "local_heuristic",
        "techniques": [],
    }
    return record


def list_processes(db_path, agent_id=None, verdict=None, query=None, limit=200) -> list[dict]:
    clauses, parameters = ["process.is_baseline = 0"], []
    if agent_id:
        clauses.append("process.agent_id = ?")
        parameters.append(agent_id)
    if verdict == "flagged":
        clauses.append("process.verdict IN ('malicious', 'suspicious')")
    elif verdict:
        clauses.append("process.verdict = ?")
        parameters.append(verdict)
    if query:
        escaped = query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        fields = ("name", "image_path", "command_line", "username", "hostname")
        clauses.append("(" + " OR ".join(f"process.{field} LIKE ? ESCAPE '\\'" for field in fields) + ")")
        parameters.extend([f"%{escaped}%"] * len(fields))
    with connect(db_path) as connection:
        rows = connection.execute(
            f"""
            SELECT {_COLUMNS}, parent.name AS parent_name
            FROM process_events AS process
            LEFT JOIN process_events AS parent ON parent.process_guid = process.parent_guid
            WHERE {' AND '.join(clauses)}
            ORDER BY process.started_at DESC, process.id DESC
            LIMIT ?
            """,
            (*parameters, limit),
        ).fetchall()
    return [_public(row) for row in rows]


def get_process(db_path, process_guid: str) -> dict | None:
    with connect(db_path) as connection:
        row = connection.execute(
            f"SELECT {_COLUMNS} FROM process_events AS process WHERE process.process_guid = ?",
            (process_guid,),
        ).fetchone()
    return _public(row) if row else None


def process_tree(db_path, process_guid: str) -> dict | None:
    """Return a process with every known ancestor and descendant."""
    with connect(db_path) as connection:
        if connection.execute(
            "SELECT 1 FROM process_events WHERE process_guid = ?", (process_guid,)
        ).fetchone() is None:
            return None
        # UNION (not UNION ALL) plus a depth limit keeps malformed parent links from looping.
        ancestors = connection.execute(
            f"""
            WITH RECURSIVE lineage(guid, depth) AS (
                SELECT parent_guid, 1 FROM process_events WHERE process_guid = ?
                UNION
                SELECT parent.parent_guid, lineage.depth + 1
                FROM process_events AS parent JOIN lineage ON parent.process_guid = lineage.guid
                WHERE lineage.depth < {TREE_DEPTH}
            )
            SELECT DISTINCT {_COLUMNS} FROM process_events AS process
            WHERE process.process_guid IN (SELECT guid FROM lineage)
            """,
            (process_guid,),
        ).fetchall()
        descendants = connection.execute(
            f"""
            WITH RECURSIVE offspring(guid, depth) AS (
                SELECT ?, 0
                UNION
                SELECT child.process_guid, offspring.depth + 1
                FROM process_events AS child JOIN offspring ON child.parent_guid = offspring.guid
                WHERE offspring.depth < {TREE_DEPTH}
            )
            SELECT {_COLUMNS} FROM process_events AS process
            WHERE process.process_guid IN (SELECT guid FROM offspring)
            ORDER BY (process.process_guid = ?) DESC, process.started_at
            LIMIT {TREE_NODES + 1}
            """,
            (process_guid, process_guid),
        ).fetchall()
    nodes = {row["process_guid"]: _public(row) for row in (*ancestors, *descendants[:TREE_NODES])}
    return {
        "selected": process_guid,
        "nodes": sorted(nodes.values(), key=lambda node: (node["started_at"], node["id"])),
        "truncated": len(descendants) > TREE_NODES,
    }


def prune(db_path, days: int) -> int:
    """Delete unflagged processes older than the retention window."""
    cutoff = utc_text(datetime.now(timezone.utc) - timedelta(days=days))
    with connect(db_path) as connection:
        return connection.execute(
            "DELETE FROM process_events WHERE verdict = 'new' AND started_at < ? "
            "AND (ended_at IS NOT NULL OR is_baseline = 0)",
            (cutoff,),
        ).rowcount


_ACTION_LABELS = {
    "quarantine": "Quarantine",
    "restore": "Restore",
    "purge": "Purge",
    "kill_process": "Kill process",
    "isolate_host": "Isolate host",
    "release_host": "Release host",
}


_ANTIVIRUS_OUTCOMES = {
    "detected": "outcome not reported yet",
    "cleaned": "cleaned",
    "quarantined": "quarantined",
    "removed": "removed",
    "blocked": "blocked",
    "allowed": "allowed by the user",
    "no_action": "no action taken",
    "not_found": "already gone",
    "failed": "could not be removed",
}


def timeline(db_path, agent_id=None, hours=24, notable=True, limit=300) -> dict:
    """Merge file, process, antivirus, and response activity into one chronological list."""
    since = utc_text(datetime.now(timezone.utc) - timedelta(hours=hours))
    entries = []
    with connect(db_path) as connection:
        file_filter = "AND verdict IN ('malicious', 'suspicious')" if notable else ""
        for row in connection.execute(
            f"""
            SELECT * FROM (
                SELECT event.id, event.filename, event.filepath, event.device_id, event.device_name,
                       event.username, event.observed_at, event.rule_matches,
                       {EFFECTIVE_FILE_VERDICT} AS verdict
                FROM file_events AS event
                LEFT JOIN integrity_checks AS checks ON checks.filehash = event.filehash
                WHERE event.observed_at >= ? AND (? IS NULL OR event.device_id = ?)
            ) WHERE 1 = 1 {file_filter}
            ORDER BY observed_at DESC LIMIT ?
            """,
            (since, agent_id, agent_id, limit + 1),
        ):
            entries.append(
                {
                    "kind": "file",
                    "id": f"file-{row['id']}",
                    "timestamp": row["observed_at"],
                    "agent_id": row["device_id"],
                    "hostname": row["device_name"],
                    "verdict": row["verdict"],
                    "title": f"File created: {row['filename']}",
                    "detail": row["filepath"],
                    "rules": _rule_titles(row["rule_matches"]),
                    "event_id": row["id"],
                }
            )

        process_filter = "AND process.verdict IN ('malicious', 'suspicious')" if notable else ""
        for row in connection.execute(
            f"""
            SELECT process.*, parent.name AS parent_name
            FROM process_events AS process
            LEFT JOIN process_events AS parent ON parent.process_guid = process.parent_guid
            WHERE process.is_baseline = 0 AND process.started_at >= ?
              AND (? IS NULL OR process.agent_id = ?) {process_filter}
            ORDER BY process.started_at DESC LIMIT ?
            """,
            (since, agent_id, agent_id, limit + 1),
        ):
            parent = row["parent_name"] or f"PID {row['ppid']}"
            entries.append(
                {
                    "kind": "process",
                    "id": f"process-{row['id']}",
                    "timestamp": row["started_at"],
                    "agent_id": row["agent_id"],
                    "hostname": row["hostname"],
                    "verdict": row["verdict"],
                    "title": f"{parent} started {row['name']}",
                    "detail": row["command_line"] or row["image_path"],
                    "rules": _rule_titles(row["rule_matches"]),
                    "process_guid": row["process_guid"],
                }
            )

        for row in connection.execute(
            """
            SELECT * FROM antivirus_alerts WHERE detected_at >= ? AND (? IS NULL OR agent_id = ?)
            ORDER BY detected_at DESC LIMIT ?
            """,
            (since, agent_id, agent_id, limit + 1),
        ):
            outcome = _ANTIVIRUS_OUTCOMES.get(row["status"])
            entries.append(
                {
                    "kind": "antivirus",
                    "id": f"antivirus-{row['id']}",
                    "timestamp": row["detected_at"],
                    "agent_id": row["agent_id"],
                    "hostname": row["hostname"],
                    "verdict": row["verdict"],
                    "title": f"{row['product']}: {row['threat_name']}" + (f" ({outcome})" if outcome else ""),
                    "detail": row["resource"],
                    "rules": [],
                }
            )

        for row in connection.execute(
            """
            SELECT command.id, command.action, command.status, command.filepath, command.created_at,
                   command.completed_at, command.details, analyst.email,
                   COALESCE(command.agent_id, record.agent_id, '') AS agent_id,
                   COALESCE(NULLIF(record.hostname, ''), agents.hostname, '') AS hostname
            FROM pending_commands AS command
            LEFT JOIN quarantine_records AS record ON record.quarantine_id = command.quarantine_id
            LEFT JOIN agents ON agents.agent_id = COALESCE(command.agent_id, record.agent_id)
            LEFT JOIN analysts AS analyst ON analyst.id = command.requested_by
            WHERE (command.created_at >= ? OR command.completed_at >= ?)
              AND (? IS NULL OR COALESCE(command.agent_id, record.agent_id) = ?)
            ORDER BY command.id DESC LIMIT ?
            """,
            (since, since, agent_id, agent_id, limit + 1),
        ):
            label = _ACTION_LABELS.get(row["action"], row["action"])
            common = {
                "kind": "response",
                "agent_id": row["agent_id"],
                "hostname": row["hostname"],
                "verdict": "response",
                "rules": [],
            }
            if row["created_at"] >= since:
                entries.append(
                    {
                        **common,
                        "id": f"command-{row['id']}-requested",
                        "timestamp": utc_text(row["created_at"]),
                        "title": f"{label} requested by {row['email'] or 'analyst'}",
                        "detail": row["filepath"],
                    }
                )
            if row["completed_at"] and row["completed_at"] >= since:
                entries.append(
                    {
                        **common,
                        "id": f"command-{row['id']}-completed",
                        "timestamp": utc_text(row["completed_at"]),
                        "verdict": "failed" if row["status"] == "failed" else "response",
                        "title": f"{label}: {row['status'].replace('_', ' ')}",
                        "detail": row["details"] or row["filepath"],
                    }
                )

    entries.sort(key=lambda entry: entry["timestamp"])
    return {"entries": entries[-limit:], "truncated": len(entries) > limit}


def _rule_titles(serialized: str | None) -> list[str]:
    try:
        matches = json.loads(serialized or "[]")
    except json.JSONDecodeError:
        return []
    return [match.get("title") or match.get("rule_name") or "Rule" for match in matches]
