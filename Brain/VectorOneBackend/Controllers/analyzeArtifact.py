import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode
from urllib import error, request
from dotenv import dotenv_values

BASE_DIR = Path(__file__).resolve().parents[1]
DOTENV_SETTINGS = dotenv_values(BASE_DIR / ".env")
DB_PATH = BASE_DIR / "vectorone_brain.db"

MITRE_TECHNIQUES = {
    "T1547.001": {
        "name": "Registry Run Keys / Startup Folder",
        "tactic": "Persistence",
        "description": "File path indicates a startup or autostart location.",
    },
    "T1059": {
        "name": "Command and Scripting Interpreter",
        "tactic": "Execution",
        "description": "File extension indicates an executable script or interpreter input.",
    },
    "T1204.002": {
        "name": "Malicious File",
        "tactic": "Execution",
        "description": "Archive or staged payload may require user execution.",
    },
    "T1074.001": {
        "name": "Local Data Staging",
        "tactic": "Collection",
        "description": "File path indicates temporary or download staging.",
    },
}


def initialize_database() -> None:
    with closing(sqlite3.connect(DB_PATH)) as connection, connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS file_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                filename TEXT,
                username TEXT,
                filetype TEXT,
                file_size INTEGER,
                datecreated TEXT,
                filehash TEXT UNIQUE,
                mitre_id TEXT,
                mitre_tactics TEXT,
                mitre_context TEXT
            )
            """
        )
        columns = {
            row[1] for row in connection.execute("PRAGMA table_info(file_events)")
        }
        if "filepath" not in columns:
            connection.execute("ALTER TABLE file_events ADD COLUMN filepath TEXT NOT NULL DEFAULT ''")
        if "device_name" not in columns:
            connection.execute("ALTER TABLE file_events ADD COLUMN device_name TEXT NOT NULL DEFAULT ''")
        if "device_id" not in columns:
            connection.execute("ALTER TABLE file_events ADD COLUMN device_id TEXT NOT NULL DEFAULT ''")
        if "file_size" not in columns:
            connection.execute("ALTER TABLE file_events ADD COLUMN file_size INTEGER")
        if "mitre_id" not in columns:
            connection.execute("ALTER TABLE file_events ADD COLUMN mitre_id TEXT")
        if "mitre_tactics" not in columns:
            connection.execute("ALTER TABLE file_events ADD COLUMN mitre_tactics TEXT")
        if "mitre_context" not in columns:
            connection.execute("ALTER TABLE file_events ADD COLUMN mitre_context TEXT")
        if "rule_matches" not in columns:
            connection.execute("ALTER TABLE file_events ADD COLUMN rule_matches TEXT")
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS integrity_checks (
                filehash TEXT PRIMARY KEY,
                virustotal_result TEXT NOT NULL,
                abuse_ch_result TEXT NOT NULL,
                verdict TEXT NOT NULL,
                checked_at TEXT NOT NULL,
                mitre_context TEXT,
                mitre_checked_at TEXT
            )
            """
        )
        integrity_columns = {
            row[1] for row in connection.execute("PRAGMA table_info(integrity_checks)")
        }
        if "mitre_context" not in integrity_columns:
            connection.execute("ALTER TABLE integrity_checks ADD COLUMN mitre_context TEXT")
        if "mitre_checked_at" not in integrity_columns:
            connection.execute("ALTER TABLE integrity_checks ADD COLUMN mitre_checked_at TEXT")
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS pending_commands (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                filepath TEXT NOT NULL,
                action TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                created_at TEXT NOT NULL
            )
            """
        )
        command_columns = {
            row[1] for row in connection.execute("PRAGMA table_info(pending_commands)")
        }
        if "requested_by" not in command_columns:
            connection.execute("ALTER TABLE pending_commands ADD COLUMN requested_by INTEGER")
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS endpoint_assets (
                device_id TEXT PRIMARY KEY,
                device_name TEXT NOT NULL,
                username TEXT NOT NULL DEFAULT '',
                os_version TEXT NOT NULL DEFAULT '',
                domain_name TEXT NOT NULL DEFAULT '',
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS agents (
                agent_id TEXT PRIMARY KEY,
                hostname TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                os_version TEXT NOT NULL,
                status TEXT NOT NULL,
                last_seen TEXT NOT NULL
            )
            """
        )
def _get_api_key(*names: str) -> str | None:
    for name in names:
        value = DOTENV_SETTINGS.get(name)
        if value and value.strip():
            return value.strip()
    return None


def _request_json(
    url: str,
    headers: dict[str, str] | None = None,
    method: str = "GET",
    payload: dict | None = None,
    form_payload: bool = False,
):
    data = None
    if payload is not None:
        if form_payload:
            data = urlencode(payload).encode("utf-8")
        else:
            data = json.dumps(payload).encode("utf-8")

    req = request.Request(url, data=data, headers=headers or {}, method=method)

    try:
        with request.urlopen(req, timeout=15) as response:
            response_text = response.read().decode("utf-8")
            body = json.loads(response_text) if response_text else {}
            return {"ok": True, "data": body}
    except error.HTTPError as exc:
        response_text = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(response_text) if response_text else {}
        except json.JSONDecodeError:
            parsed = {"error": response_text}
        return {"ok": False, "status_code": exc.code, "error": parsed}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def check_virustotal(file_hash: str) -> dict:
    """Check the file hash against VirusTotal when an API key is configured."""
    api_key = _get_api_key("VT_API_KEY", "VIRUSTOTAL_API_KEY")
    if not api_key:
        return {"available": False, "malicious": 0, "suspicious": 0, "error": "missing VT_API_KEY"}

    url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
    response = _request_json(
        url,
        headers={"x-apikey": api_key, "Accept": "application/json"},
        method="GET",
    )

    if not response.get("ok"):
        return {"available": False, "malicious": 0, "suspicious": 0, "error": response.get("error")}

    attrs = response["data"].get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    malicious = int(stats.get("malicious", 0) or 0)
    suspicious = int(stats.get("suspicious", 0) or 0)
    return {"available": True, "malicious": malicious, "suspicious": suspicious, "stats": stats}


def normalize_virustotal_mitre_trees(payload: dict) -> dict:
    """Flatten VirusTotal's sandbox-nested ATT&CK tree response."""
    data = payload.get("data", payload)
    if not isinstance(data, dict):
        data = {}

    techniques: dict[str, dict] = {}
    for sandbox_name, sandbox_report in data.items():
        if not isinstance(sandbox_report, dict):
            continue
        tactics = sandbox_report.get("tactics", [])
        if not isinstance(tactics, list):
            continue
        for tactic_report in tactics:
            if not isinstance(tactic_report, dict):
                continue
            tactic_name = tactic_report.get("name") or tactic_report.get("tactic")
            if not isinstance(tactic_name, str):
                tactic_name = "Unknown"
            tactic_techniques = tactic_report.get("techniques", [])
            if not isinstance(tactic_techniques, list):
                continue
            for technique_report in tactic_techniques:
                if not isinstance(technique_report, dict):
                    continue
                technique_id = technique_report.get("id") or technique_report.get("technique_id")
                if not isinstance(technique_id, str) or not technique_id.strip():
                    continue
                technique_id = technique_id.strip()
                technique_name = (
                    technique_report.get("name")
                    or technique_report.get("technique_name")
                )
                if not isinstance(technique_name, str):
                    technique_name = technique_id
                description = (
                    technique_report.get("description")
                    or technique_report.get("signature_description")
                )
                if not isinstance(description, str):
                    description = ""
                technique = techniques.setdefault(
                    technique_id,
                    {
                        "id": technique_id,
                        "name": technique_name,
                        "tactic": tactic_name,
                        "description": description,
                        "sandboxes": [],
                    },
                )
                if sandbox_name not in technique["sandboxes"]:
                    technique["sandboxes"].append(sandbox_name)
                if not technique["description"] and isinstance(description, str):
                    technique["description"] = description

    return {
        "source": "virustotal_sandbox",
        "techniques": sorted(techniques.values(), key=lambda item: item["id"]),
    }


def infer_local_mitre_techniques(file_path: str, file_name: str, verdict: str) -> dict:
    """Infer ATT&CK techniques from observable file metadata for offline labs."""
    techniques: dict[str, dict] = {}
    if verdict.casefold() not in {"malicious", "suspicious"}:
        return {"source": "local_heuristic", "techniques": []}

    combined_path = f"{file_path or ''}\\{file_name or ''}"
    normalized_path = combined_path.replace("/", "\\").casefold()
    path_segments = {segment for segment in normalized_path.split("\\") if segment}
    startup_path = bool(
        path_segments.intersection({"startup", "run", "launchagents"})
        or "/etc/init" in (file_path or "").casefold().replace("\\", "/")
        or "systemd" in path_segments
    )
    staged_path = bool(
        path_segments.intersection({"downloads", "temp", "tmp"})
        or "appdata\\local\\temp" in normalized_path
    )

    if startup_path:
        _add_local_technique(techniques, "T1547.001")

    file_extension = Path((file_name or file_path or "").replace("\\", "/")).suffix.casefold()
    if file_extension in {".ps1", ".bat", ".cmd", ".vbs", ".js", ".sh", ".py", ".hta"}:
        _add_local_technique(techniques, "T1059")

    if file_extension in {".zip", ".iso", ".img", ".rar", ".7z"}:
        _add_local_technique(techniques, "T1204.002")

    if staged_path:
        _add_local_technique(techniques, "T1074.001")
        _add_local_technique(techniques, "T1204.002")

    if not techniques:
        _add_local_technique(techniques, "T1204.002")

    return {"source": "local_heuristic", "techniques": list(techniques.values())}


def _add_local_technique(techniques: dict[str, dict], technique_id: str) -> None:
    metadata = MITRE_TECHNIQUES[technique_id]
    techniques[technique_id] = {
        "id": technique_id,
        "name": metadata["name"],
        "tactic": metadata["tactic"],
        "description": metadata["description"],
        "sandboxes": [],
    }


def fetch_virustotal_mitre_trees(
    file_hash: str,
    primary_vt: dict,
    force: bool = False,
) -> tuple[dict | None, str | None]:
    """Fetch sandbox behavior only for VT-flagged files, respecting the hash cache."""
    api_key = _get_api_key("VT_API_KEY", "VIRUSTOTAL_API_KEY")
    if not api_key:
        return None, None

    if not force:
        initialize_database()
        with sqlite3.connect(DB_PATH) as connection:
            cached = connection.execute(
                "SELECT mitre_context, mitre_checked_at FROM integrity_checks WHERE filehash = ?",
                (file_hash,),
            ).fetchone()
        if cached is not None and cached[1]:
            return _decode_mitre_context(cached[0]), None

    if not (
        primary_vt.get("available")
        and (primary_vt.get("malicious", 0) > 0 or primary_vt.get("suspicious", 0) > 0)
    ):
        return None, None

    response = _request_json(
        f"https://www.virustotal.com/api/v3/files/{file_hash}/behaviour_mitre_trees",
        headers={"x-apikey": api_key, "Accept": "application/json"},
        method="GET",
    )
    checked_at = datetime.now(timezone.utc).isoformat()
    if not response.get("ok"):
        return None, checked_at

    context = normalize_virustotal_mitre_trees(response.get("data", {}))
    return (context if context["techniques"] else None), checked_at


def _decode_mitre_context(serialized_context: str | None) -> dict | None:
    if not serialized_context:
        return None
    try:
        context = json.loads(serialized_context)
    except (TypeError, json.JSONDecodeError):
        return None
    if (
        isinstance(context, dict)
        and context.get("source") in {"virustotal_sandbox", "local_heuristic"}
        and isinstance(context.get("techniques"), list)
    ):
        return context
    return None


def mitre_context_for_event(file_hash: str, file_path: str, file_name: str, verdict: str) -> dict:
    """Return cached sandbox enrichment or a deterministic local mapping."""
    if file_hash:
        initialize_database()
        with sqlite3.connect(DB_PATH) as connection:
            cached = connection.execute(
                """
                SELECT mitre_context, mitre_checked_at, virustotal_result, verdict
                FROM integrity_checks WHERE filehash = ?
                """,
                (file_hash,),
            ).fetchone()
        if cached is not None:
            context = _decode_mitre_context(cached[0])
            if context is not None and context["techniques"]:
                return context
            if not cached[1]:
                try:
                    primary_vt = json.loads(cached[2])
                except (TypeError, json.JSONDecodeError):
                    primary_vt = {}
                context, checked_at = fetch_virustotal_mitre_trees(file_hash, primary_vt)
                if checked_at:
                    with sqlite3.connect(DB_PATH) as connection:
                        connection.execute(
                            """
                            UPDATE integrity_checks
                            SET mitre_context = ?, mitre_checked_at = ?
                            WHERE filehash = ?
                            """,
                            (json.dumps(context) if context else None, checked_at, file_hash),
                        )
                if context is not None:
                    return context
            if verdict.casefold() == "duplicate":
                verdict = cached[3]
    return infer_local_mitre_techniques(file_path, file_name, verdict)


def refresh_mitre_context(file_hash: str, file_path: str, file_name: str, verdict: str) -> dict:
    """Force a fresh VT lookup and persist the result, falling back locally if needed."""
    primary_vt = check_virustotal(file_hash)
    context, checked_at = fetch_virustotal_mitre_trees(file_hash, primary_vt, force=True)
    if context is None:
        context = infer_local_mitre_techniques(file_path, file_name, verdict)

    if file_hash:
        initialize_database()
        serialized_context = (
            json.dumps(context) if context["source"] == "virustotal_sandbox" else None
        )
        with sqlite3.connect(DB_PATH) as connection:
            connection.execute(
                """
                INSERT INTO integrity_checks
                    (filehash, virustotal_result, abuse_ch_result, verdict, checked_at,
                     mitre_context, mitre_checked_at)
                VALUES (?, ?, '{}', ?, ?, ?, ?)
                ON CONFLICT(filehash) DO UPDATE SET
                    mitre_context = excluded.mitre_context,
                    mitre_checked_at = COALESCE(excluded.mitre_checked_at, integrity_checks.mitre_checked_at)
                """,
                (
                    file_hash,
                    json.dumps(primary_vt),
                    verdict,
                    datetime.now(timezone.utc).isoformat(),
                    serialized_context,
                    checked_at,
                ),
            )
    return context


def persist_event_mitre_context(connection: sqlite3.Connection, event_id: int, context: dict) -> None:
    techniques = context.get("techniques", [])
    first_technique = techniques[0] if techniques else None
    connection.execute(
        """
        UPDATE file_events
        SET mitre_context = ?, mitre_id = ?, mitre_tactics = ?
        WHERE id = ?
        """,
        (
            json.dumps(context),
            first_technique["id"] if first_technique else None,
            first_technique["tactic"] if first_technique else None,
            event_id,
        ),
    )


def check_abuse_ch(file_hash: str) -> dict:
    """Check the file hash against abuse.ch MalwareBazaar when an API key is configured."""
    api_key = _get_api_key("ABUSE_CH_API_KEY", "ABUSECH_API_KEY")
    if not api_key:
        return {"available": False, "malicious": False, "error": "missing ABUSE_CH_API_KEY"}

    url = "https://mb-api.abuse.ch/api/v1/"
    response = _request_json(
        url,
        headers={"Auth-Key": api_key, "Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
        payload={"query": "get_info", "hash": file_hash},
        form_payload=True,
    )

    if not response.get("ok"):
        return {"available": False, "malicious": False, "error": response.get("error")}

    payload = response["data"]
    query_status = payload.get("query_status")
    if query_status in {"hash_not_found", "no_result"}:
        return {
            "available": True,
            "malicious": False,
            "query_status": query_status,
            "results": [],
        }
    if query_status != "ok":
        return {
            "available": False,
            "malicious": False,
            "query_status": query_status,
            "error": f"Unexpected MalwareBazaar query status: {query_status or 'missing'}",
        }

    data = payload.get("data") or payload.get("results") or []
    matches = data if isinstance(data, list) else [data] if data else []
    normalized_hash = file_hash.casefold()
    malicious = bool(
        matches
        and any(
            str(item.get("sha256_hash", "")).casefold() == normalized_hash
            for item in matches
            if isinstance(item, dict)
        )
    )
    return {
        "available": True,
        "malicious": malicious,
        "query_status": query_status,
        "results": matches,
    }


def analyze(file_hash: str) -> str:
    """Return a verdict based on local records and available external telemetry sources."""
    if not file_hash:
        return "unknown"

    initialize_database()
    with sqlite3.connect(DB_PATH) as connection:
        cached = connection.execute(
            "SELECT verdict FROM integrity_checks WHERE filehash = ?",
            (file_hash,),
        ).fetchone()
        if cached is not None and cached[0] == "malicious":
            return cached[0]

        row = connection.execute(
            "SELECT 1 FROM file_events WHERE filehash = ? LIMIT 1",
            (file_hash,),
        ).fetchone()
        if row is not None:
            return "duplicate"

        if cached is not None:
            return cached[0]

    return _run_and_store_integrity_checks(file_hash)


def ensure_integrity_check(file_hash: str) -> None:
    """Fetch and cache both CTI providers only when no snapshot exists for a hash."""
    if not file_hash:
        return
    initialize_database()
    with sqlite3.connect(DB_PATH) as connection:
        cached = connection.execute(
            "SELECT 1 FROM integrity_checks WHERE filehash = ?",
            (file_hash,),
        ).fetchone()
    if cached is None:
        _run_and_store_integrity_checks(file_hash)


def _run_and_store_integrity_checks(file_hash: str) -> str:
    vt = check_virustotal(file_hash)
    abuse = check_abuse_ch(file_hash)
    mitre_context, mitre_checked_at = fetch_virustotal_mitre_trees(file_hash, vt)

    if vt.get("malicious", 0) > 0 or abuse.get("malicious") is True:
        verdict = "malicious"

    elif vt.get("suspicious", 0) > 0:
        verdict = "suspicious"
    else:
        verdict = "new"

    with sqlite3.connect(DB_PATH) as connection:
        connection.execute(
            """
            INSERT OR REPLACE INTO integrity_checks
                (filehash, virustotal_result, abuse_ch_result, verdict, checked_at,
                 mitre_context, mitre_checked_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                file_hash,
                json.dumps(vt),
                json.dumps(abuse),
                verdict,
                datetime.now(timezone.utc).isoformat(),
                json.dumps(mitre_context) if mitre_context else None,
                mitre_checked_at,
            ),
        )

    return verdict


def check_virustotal_status():
    """Compatibility wrapper kept for older call sites."""
    return check_virustotal