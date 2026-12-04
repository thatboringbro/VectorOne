from datetime import datetime, timedelta, timezone
from contextlib import asynccontextmanager, closing
import hmac
import json
import logging
from pathlib import Path
import sqlite3
import time
from uuid import uuid4

from dotenv import dotenv_values
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from loggingConfig import configure_logging

configure_logging()

from Controllers import analyzeArtifact
from Models.payload import (
    AgentCommandResult,
    AgentHeartbeat,
    AnalystLogin,
    CommandRequest,
    EndpointHeartbeat,
    Payload,
    QuarantineActionRequest,
    RuleTestRequest,
)
import ruleEngine
import siemForwarder
from security import (
    authenticate_analyst,
    create_session,
    get_session_analyst,
    initialize_auth_database,
    revoke_session,
)

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "vectorone_brain.db"
AGENT_TOKEN = (dotenv_values(BASE_DIR / ".env").get("VECTORONE_AGENT_TOKEN") or "").strip()
logger = logging.getLogger(__name__)
siem_forwarder = siemForwarder.SIEMForwarder(lambda: DB_PATH)


@asynccontextmanager
async def lifespan(_: FastAPI):
    await siem_forwarder.startup()
    try:
        yield
    finally:
        await siem_forwarder.shutdown()


app = FastAPI(title="VectorOne Backend", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=r"https?://(localhost|127\.0\.0\.1):\d+",
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "Authorization", "X-Agent-Token", "X-Agent-Id"],
)

analyzeArtifact.initialize_database()
initialize_auth_database(DB_PATH)
RULES_DIRECTORY = BASE_DIR.parent / "rules"
ruleEngine.reload_rules(RULES_DIRECTORY)
bearer_scheme = HTTPBearer(auto_error=False)


def initialize_quarantine_database() -> None:
    with sqlite3.connect(DB_PATH) as connection:
        command_columns = {
            row[1] for row in connection.execute("PRAGMA table_info(pending_commands)")
        }
        for column_name, declaration in (
            ("event_id", "INTEGER"),
            ("quarantine_id", "TEXT"),
            ("target_path", "TEXT"),
        ):
            if column_name not in command_columns:
                connection.execute(
                    f"ALTER TABLE pending_commands ADD COLUMN {column_name} {declaration}"
                )

        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS quarantine_records (
                quarantine_id TEXT PRIMARY KEY,
                event_id INTEGER,
                command_id INTEGER UNIQUE,
                agent_id TEXT NOT NULL DEFAULT '',
                hostname TEXT NOT NULL DEFAULT '',
                original_path TEXT NOT NULL,
                file_name TEXT NOT NULL,
                sha256 TEXT NOT NULL DEFAULT '',
                file_size INTEGER NOT NULL DEFAULT 0,
                vault_path TEXT,
                status TEXT NOT NULL,
                isolated_at TEXT,
                updated_at TEXT NOT NULL,
                FOREIGN KEY(event_id) REFERENCES file_events(id),
                FOREIGN KEY(command_id) REFERENCES pending_commands(id)
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS quarantine_audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                quarantine_id TEXT NOT NULL,
                action TEXT NOT NULL,
                actor TEXT NOT NULL,
                details TEXT,
                timestamp TEXT NOT NULL,
                FOREIGN KEY(quarantine_id) REFERENCES quarantine_records(quarantine_id)
            )
            """
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS ix_quarantine_records_status ON quarantine_records(status)"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS ix_quarantine_audit_quarantine_id "
            "ON quarantine_audit_logs(quarantine_id, id)"
        )


initialize_quarantine_database()


def get_current_analyst(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> dict:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(status_code=401, detail="Analyst authentication required")
    analyst = get_session_analyst(DB_PATH, credentials.credentials)
    if analyst is None:
        raise HTTPException(status_code=401, detail="Analyst session is invalid or expired")
    return analyst


def require_agent_token(x_agent_token: str | None = Header(default=None)) -> None:
    if not AGENT_TOKEN:
        raise HTTPException(status_code=503, detail="Agent authentication is not configured")
    if x_agent_token is None or not hmac.compare_digest(x_agent_token, AGENT_TOKEN):
        raise HTTPException(status_code=401, detail="Agent authentication failed")


@app.post("/api/auth/login")
def login(credentials: AnalystLogin):
    analyst = authenticate_analyst(DB_PATH, credentials.email, credentials.password)
    if analyst is None:
        raise HTTPException(status_code=401, detail="Email or password is incorrect")
    token, expires_at = create_session(DB_PATH, analyst["id"])
    return {"access_token": token, "token_type": "bearer", "expires_at": expires_at, "analyst": analyst}


@app.get("/api/auth/me")
def current_analyst(analyst: dict = Depends(get_current_analyst)):
    return analyst


@app.post("/api/auth/logout")
def logout(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    analyst: dict = Depends(get_current_analyst),
):
    del analyst
    revoke_session(DB_PATH, credentials.credentials)
    return {"status": "signed_out"}


@app.post("/api/telemetry")
def receive_telemetry(payload: Payload, _: None = Depends(require_agent_token)):
    started_at = time.perf_counter()
    try:
        verdict = analyzeArtifact.analyze(payload.filehash)
        rule_matches = ruleEngine.evaluate_telemetry(payload.model_dump())
        if rule_matches:
            base_verdict = verdict
            if verdict == "duplicate":
                with closing(sqlite3.connect(DB_PATH)) as connection, connection:
                    cached_verdict = connection.execute(
                        "SELECT verdict FROM integrity_checks WHERE filehash = ?",
                        (payload.filehash,),
                    ).fetchone()
                base_verdict = cached_verdict[0] if cached_verdict else "new"
            verdict = ruleEngine.elevate_verdict(base_verdict, rule_matches)
            if verdict in {"malicious", "suspicious"} and payload.filehash:
                with closing(sqlite3.connect(DB_PATH)) as connection, connection:
                    connection.execute(
                        """
                        UPDATE integrity_checks SET verdict = ?
                        WHERE filehash = ?
                          AND (verdict NOT IN ('malicious', 'suspicious')
                               OR (? = 'malicious' AND verdict = 'suspicious'))
                        """,
                        (verdict, payload.filehash, verdict),
                    )
        mitre_context = analyzeArtifact.mitre_context_for_event(
            payload.filehash,
            payload.filepath,
            payload.filename,
            verdict,
        )
        mitre_context = ruleEngine.merge_mitre_techniques(mitre_context, rule_matches)
        techniques = mitre_context["techniques"]
        first_technique = techniques[0] if techniques else None
        with closing(sqlite3.connect(DB_PATH)) as connection, connection:
            cursor = connection.execute(
                """
                INSERT OR IGNORE INTO file_events
                        (filename, username, filetype, file_size, datecreated, filehash, filepath, device_name, device_id,
                     mitre_id, mitre_tactics, mitre_context)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                    payload.filename,
                    payload.username,
                    payload.filetype,
                    payload.file_size,
                    payload.datecreated,
                    payload.filehash,
                    payload.filepath,
                    payload.device_name,
                    payload.device_id,
                    first_technique["id"] if first_technique else None,
                    first_technique["tactic"] if first_technique else None,
                    json.dumps(mitre_context),
                ),
            )
            inserted = cursor.rowcount > 0
            if not inserted and (
                payload.filepath
                or payload.device_name
                or payload.device_id
                or payload.file_size is not None
            ):
                connection.execute(
                    """
                    UPDATE file_events
                    SET filepath = CASE WHEN filepath IS NULL OR filepath = '' THEN ? ELSE filepath END,
                        device_name = CASE WHEN device_name IS NULL OR device_name = '' THEN ? ELSE device_name END,
                        device_id = CASE WHEN device_id IS NULL OR device_id = '' THEN ? ELSE device_id END,
                        file_size = CASE WHEN file_size IS NULL OR file_size = 0 THEN ? ELSE file_size END
                    WHERE filehash = ?
                      AND ((filepath IS NULL OR filepath = '')
                           OR (device_name IS NULL OR device_name = '')
                           OR (device_id IS NULL OR device_id = '')
                           OR (file_size IS NULL OR file_size = 0))
                    """,
                    (
                        payload.filepath,
                        payload.device_name,
                        payload.device_id,
                        payload.file_size,
                        payload.filehash,
                    ),
                )
            connection.execute(
                "UPDATE file_events SET rule_matches = ? WHERE filehash = ?",
                (json.dumps(rule_matches), payload.filehash),
            )
            event = connection.execute(
                "SELECT id FROM file_events WHERE filehash = ?",
                (payload.filehash,),
            ).fetchone()
            event_id = event[0] if event is not None else None
            vt_result = None
            if payload.filehash:
                cached_vt = connection.execute(
                    "SELECT virustotal_result FROM integrity_checks WHERE filehash = ?",
                    (payload.filehash,),
                ).fetchone()
                vt_result = cached_vt[0] if cached_vt else None
            if event is not None:
                analyzeArtifact.persist_event_mitre_context(connection, event[0], mitre_context)

        siem_payload = payload.model_dump(exclude={"content_b64"})
        siem_payload.update(
            {
                "event_id": event_id,
                "verdict": verdict,
                "mitre_context": mitre_context,
                "rule_matches": rule_matches,
                "virustotal_result": vt_result,
            }
        )
        siem_forwarder.enqueue("detection", siem_payload)
        logger.info(
            "File detection ingested",
            extra={
                "event_type": "detection.ingested",
                "event_id": event_id,
                "agent_id": payload.device_id or None,
                "duration_ms": round((time.perf_counter() - started_at) * 1000, 2),
            },
        )
        return {
            "status": "success",
            "verdict": verdict,
            "action": "logged" if inserted else "duplicate",
            "mitre_context": mitre_context,
            "rule_matches": rule_matches,
        }
    except Exception as exc:
        logger.exception(
            "Telemetry ingestion failed",
            extra={"event_type": "detection.ingestion_failed"},
        )
        return {"status": "error", "message": str(exc)}


@app.get("/api/events")
def list_events(_: dict = Depends(get_current_analyst)):
    with sqlite3.connect(DB_PATH) as connection:
        missing_checks = connection.execute(
            """
            SELECT event.filehash
            FROM file_events AS event
            LEFT JOIN integrity_checks AS checks ON checks.filehash = event.filehash
            WHERE checks.filehash IS NULL
            ORDER BY event.id DESC
            LIMIT 50
            """
        ).fetchall()
    for (file_hash,) in missing_checks:
        analyzeArtifact.ensure_integrity_check(file_hash)

    with sqlite3.connect(DB_PATH) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            """
            SELECT event.id, event.filename, event.username, event.filetype, event.file_size,
                   event.datecreated, event.filehash, event.filepath, event.device_name,
                   event.mitre_id, event.mitre_tactics, event.mitre_context,
                   event.rule_matches,
                   COALESCE(checks.verdict, 'unknown') AS verdict,
                   checks.virustotal_result, checks.abuse_ch_result,
                   (
                       SELECT command.status
                       FROM pending_commands AS command
                       WHERE command.filepath = event.filepath
                         AND command.action IN ('delete', 'quarantine')
                       ORDER BY command.id DESC
                       LIMIT 1
                   ) AS response_status
            FROM file_events AS event
            LEFT JOIN integrity_checks AS checks ON checks.filehash = event.filehash
            ORDER BY event.id DESC
            LIMIT 1000
            """
        ).fetchall()
    events = []
    for row in rows:
        event = dict(row)
        context = analyzeArtifact._decode_mitre_context(event["mitre_context"])
        if context is None or (
            event["verdict"] in {"malicious", "suspicious"}
            and not context["techniques"]
        ):
            context = analyzeArtifact.mitre_context_for_event(
                event["filehash"],
                event["filepath"],
                event["filename"],
                event["verdict"],
            )
            with sqlite3.connect(DB_PATH) as connection:
                analyzeArtifact.persist_event_mitre_context(connection, event["id"], context)
        event["mitre_context"] = context
        try:
            event["rule_matches"] = json.loads(event["rule_matches"] or "[]")
        except (TypeError, json.JSONDecodeError):
            event["rule_matches"] = []
        events.append(event)
    return events


@app.post("/api/detections/{event_id}/enrich-mitre")
def enrich_detection_mitre(event_id: int, analyst: dict = Depends(get_current_analyst)):
    del analyst
    with sqlite3.connect(DB_PATH) as connection:
        connection.row_factory = sqlite3.Row
        row = connection.execute(
            """
            SELECT event.id, event.filename, event.username, event.filetype, event.file_size,
                   event.datecreated, event.filehash, event.filepath, event.device_name,
                   event.mitre_id, event.mitre_tactics,
                   event.mitre_context, event.rule_matches,
                   COALESCE(checks.verdict, 'unknown') AS verdict,
                   checks.virustotal_result, checks.abuse_ch_result,
                   (
                       SELECT command.status
                       FROM pending_commands AS command
                       WHERE command.filepath = event.filepath
                         AND command.action IN ('delete', 'quarantine')
                       ORDER BY command.id DESC
                       LIMIT 1
                   ) AS response_status
            FROM file_events AS event
            LEFT JOIN integrity_checks AS checks ON checks.filehash = event.filehash
            WHERE event.id = ?
            """,
            (event_id,),
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="detection event not found")

    event = dict(row)
    context = analyzeArtifact.refresh_mitre_context(
        event["filehash"],
        event["filepath"],
        event["filename"],
        event["verdict"],
    )
    with sqlite3.connect(DB_PATH) as connection:
        analyzeArtifact.persist_event_mitre_context(connection, event_id, context)
    event["mitre_context"] = context
    try:
        event["rule_matches"] = json.loads(event["rule_matches"] or "[]")
    except (TypeError, json.JSONDecodeError):
        event["rule_matches"] = []
    techniques = context["techniques"]
    first_technique = techniques[0] if techniques else None
    event["mitre_id"] = first_technique["id"] if first_technique else None
    event["mitre_tactics"] = first_technique["tactic"] if first_technique else None
    return event


@app.get("/api/detections/{event_id}/ecs")
def get_detection_ecs(event_id: int, _: dict = Depends(get_current_analyst)):
    connection = sqlite3.connect(DB_PATH)
    try:
        connection.row_factory = sqlite3.Row
        row = connection.execute(
            """
            SELECT event.id, event.filename, event.filetype, event.file_size, event.datecreated,
                   event.filehash, event.filepath, event.device_name, event.device_id,
                   event.mitre_context, event.rule_matches,
                   COALESCE(checks.verdict, 'unknown') AS verdict,
                   checks.virustotal_result
            FROM file_events AS event
            LEFT JOIN integrity_checks AS checks ON checks.filehash = event.filehash
            WHERE event.id = ?
            """,
            (event_id,),
        ).fetchone()
    finally:
        connection.close()
    if row is None:
        raise HTTPException(status_code=404, detail="detection event not found")
    event = dict(row)
    event["mitre_context"] = analyzeArtifact._decode_mitre_context(event["mitre_context"]) or {}
    try:
        event["rule_matches"] = json.loads(event["rule_matches"] or "[]")
    except (TypeError, json.JSONDecodeError):
        event["rule_matches"] = []
    return siemForwarder.normalize_to_ecs("detection", event)


@app.get("/api/siem/status")
def get_siem_status(_: dict = Depends(get_current_analyst)):
    return siem_forwarder.status()


@app.post("/api/siem/test")
async def send_siem_test_event(_: dict = Depends(get_current_analyst)):
    return await siem_forwarder.send_test_event()


@app.get("/api/rules")
def get_rules(_: dict = Depends(get_current_analyst)):
    return ruleEngine.list_rules()


@app.post("/api/rules/reload")
def reload_rules(_: dict = Depends(get_current_analyst)):
    counts = ruleEngine.reload_rules(RULES_DIRECTORY)
    return {"status": "reloaded", **counts, **ruleEngine.list_rules()}


@app.post("/api/rules/test")
def test_rule(request: RuleTestRequest, _: dict = Depends(get_current_analyst)):
    telemetry = dict(request.telemetry)
    sample = request.sample_text.encode("utf-8")[:ruleEngine.MAX_SAMPLE_BYTES] if request.sample_text is not None else None
    if request.event_id is not None:
        with sqlite3.connect(DB_PATH) as connection:
            connection.row_factory = sqlite3.Row
            event = connection.execute(
                """
                SELECT filename, filetype, filehash, filepath, device_name, device_id,
                       datecreated
                FROM file_events WHERE id = ?
                """,
                (request.event_id,),
            ).fetchone()
        if event is None:
            raise HTTPException(status_code=404, detail="detection event not found")
        telemetry.update(dict(event))
        telemetry.setdefault("event_type", "FileCreate")
        if sample is None and request.rule_type.casefold() == "yara":
            sample = ruleEngine._decode_sample(None, None, event["filepath"])
            if sample is None:
                raise HTTPException(
                    status_code=422,
                    detail="No readable sample is available for this event; provide sample_text.",
                )
    try:
        matches = ruleEngine.evaluate_custom_rule(
            request.rule_type,
            request.rule_content,
            sample,
            telemetry,
        )
    except (RuntimeError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {"rule_type": request.rule_type.upper(), "event_id": request.event_id, "matches": matches}


@app.get("/api/endpoints")
def list_endpoints(_: dict = Depends(get_current_analyst)):
    with sqlite3.connect(DB_PATH) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            """
            SELECT asset.device_id, asset.device_name, asset.username, asset.os_version,
                   asset.domain_name, asset.first_seen, asset.last_seen,
                   COALESCE(stats.event_count, 0) AS event_count,
                   COALESCE(stats.malicious_count, 0) AS malicious_count,
                   COALESCE(stats.suspicious_count, 0) AS suspicious_count,
                   COALESCE(stats.observed_files, 0) AS observed_files
            FROM endpoint_assets AS asset
            LEFT JOIN (
                SELECT event.device_id,
                       COUNT(*) AS event_count,
                       SUM(CASE WHEN checks.verdict = 'malicious' THEN 1 ELSE 0 END) AS malicious_count,
                       SUM(CASE WHEN checks.verdict = 'suspicious' THEN 1 ELSE 0 END) AS suspicious_count,
                       COUNT(DISTINCT event.filehash) AS observed_files
                FROM file_events AS event
                LEFT JOIN integrity_checks AS checks ON checks.filehash = event.filehash
                WHERE event.device_id <> ''
                GROUP BY event.device_id
            ) AS stats ON stats.device_id = asset.device_id
            ORDER BY asset.last_seen DESC
            LIMIT 1000
            """
        ).fetchall()
    return [dict(row) for row in rows]


@app.post("/api/agents/heartbeat")
def agent_heartbeat(heartbeat: AgentHeartbeat, _: None = Depends(require_agent_token)):
    agent_id = heartbeat.agent_id.strip()
    hostname = heartbeat.hostname.strip()
    if not agent_id or not hostname:
        raise HTTPException(status_code=422, detail="agent_id and hostname are required")

    last_seen = datetime.now(timezone.utc).isoformat()
    with sqlite3.connect(DB_PATH) as connection:
        connection.execute(
            """
            INSERT INTO agents (agent_id, hostname, ip_address, os_version, status, last_seen)
            VALUES (?, ?, ?, ?, 'online', ?)
            ON CONFLICT(agent_id) DO UPDATE SET
                hostname = excluded.hostname,
                ip_address = excluded.ip_address,
                os_version = excluded.os_version,
                status = 'online',
                last_seen = excluded.last_seen
            """,
            (
                agent_id,
                hostname,
                heartbeat.ip_address.strip(),
                heartbeat.os_version.strip(),
                last_seen,
            ),
        )
    siem_forwarder.enqueue("agent_heartbeat", heartbeat.model_dump())
    logger.info(
        "Agent heartbeat received",
        extra={"event_type": "agent.heartbeat", "agent_id": agent_id},
    )
    return {"status": "online", "agent_id": agent_id, "last_seen": last_seen}


@app.get("/api/agents")
def list_agents(_: dict = Depends(get_current_analyst)):
    now = datetime.now(timezone.utc)
    offline_before = now - timedelta(seconds=180)
    with sqlite3.connect(DB_PATH) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            "SELECT agent_id, hostname, ip_address, os_version, status, last_seen FROM agents"
        ).fetchall()
        statuses = {}
        for row in rows:
            last_seen = datetime.fromisoformat(row["last_seen"].replace("Z", "+00:00"))
            if last_seen.tzinfo is None:
                last_seen = last_seen.replace(tzinfo=timezone.utc)
            else:
                last_seen = last_seen.astimezone(timezone.utc)
            status = "offline" if last_seen < offline_before else "online"
            statuses[row["agent_id"]] = status
            if status != row["status"]:
                connection.execute(
                    "UPDATE agents SET status = ? WHERE agent_id = ?",
                    (status, row["agent_id"]),
                )

        return [
            {
                "agent_id": row["agent_id"],
                "hostname": row["hostname"],
                "ip_address": row["ip_address"],
                "os_version": row["os_version"],
                "status": statuses[row["agent_id"]],
                "last_seen": row["last_seen"],
            }
            for row in rows
        ]


@app.post("/api/endpoints/heartbeat")
def endpoint_heartbeat(heartbeat: EndpointHeartbeat, _: None = Depends(require_agent_token)):
    device_id = heartbeat.device_id.strip()
    device_name = heartbeat.device_name.strip()
    if not device_id or not device_name:
        raise HTTPException(status_code=422, detail="device_id and device_name are required")

    now = datetime.now(timezone.utc).isoformat()
    with sqlite3.connect(DB_PATH) as connection:
        connection.execute(
            """
            INSERT INTO endpoint_assets
                (device_id, device_name, username, os_version, domain_name, first_seen, last_seen)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(device_id) DO UPDATE SET
                device_name = excluded.device_name,
                username = excluded.username,
                os_version = excluded.os_version,
                domain_name = excluded.domain_name,
                last_seen = excluded.last_seen
            """,
            (
                device_id,
                device_name,
                heartbeat.username.strip(),
                heartbeat.os_version.strip(),
                heartbeat.domain_name.strip(),
                now,
                now,
            ),
        )
    return {"status": "registered", "device_id": device_id, "last_seen": now}


@app.post("/api/commands/issue", status_code=201)
def issue_command(command: CommandRequest, analyst: dict = Depends(get_current_analyst)):
    filepath = command.filepath.strip()
    if not filepath:
        raise HTTPException(status_code=422, detail="filepath must not be empty")
    if command.action != "quarantine":
        raise HTTPException(status_code=422, detail="unsupported action")

    quarantine_id = str(uuid4())
    now = datetime.now(timezone.utc).isoformat()
    with sqlite3.connect(DB_PATH) as connection:
        connection.row_factory = sqlite3.Row
        if command.event_id is not None:
            event = connection.execute(
                """
                SELECT id, filename, filehash, device_id, device_name, filepath
                FROM file_events WHERE id = ?
                """,
                (command.event_id,),
            ).fetchone()
            if event is None:
                raise HTTPException(status_code=404, detail="detection event not found")
            if event["filepath"] and event["filepath"] != filepath:
                raise HTTPException(status_code=422, detail="filepath does not match the detection event")
        else:
            event = connection.execute(
                """
                SELECT id, filename, filehash, device_id, device_name, filepath
                FROM file_events WHERE filepath = ?
                ORDER BY id DESC LIMIT 1
                """,
                (filepath,),
            ).fetchone()

        cursor = connection.execute(
            """
            INSERT INTO pending_commands
                (filepath, action, status, created_at, requested_by, event_id,
                 quarantine_id, target_path)
            VALUES (?, 'quarantine', 'pending', ?, ?, ?, ?, NULL)
            """,
            (
                filepath,
                now,
                analyst["id"],
                event["id"] if event is not None else None,
                quarantine_id,
            ),
        )
        command_id = cursor.lastrowid
        connection.execute(
            """
            INSERT INTO quarantine_records
                (quarantine_id, event_id, command_id, agent_id, hostname, original_path,
                 file_name, sha256, file_size, status, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, 'pending_isolation', ?)
            """,
            (
                quarantine_id,
                event["id"] if event is not None else None,
                command_id,
                event["device_id"] if event is not None else "",
                event["device_name"] if event is not None else "",
                filepath,
                event["filename"] if event is not None and event["filename"] else Path(filepath).name,
                event["filehash"] if event is not None and event["filehash"] else "",
                now,
            ),
        )
        _append_quarantine_audit(
            connection,
            quarantine_id,
            "ISOLATE_REQUESTED",
            "analyst",
            {"event_id": event["id"] if event is not None else None, "command_id": command_id},
            now,
        )

    return {
        "id": command_id,
        "filepath": filepath,
        "action": "quarantine",
        "status": "pending",
        "created_at": now,
        "quarantine_id": quarantine_id,
    }


@app.get("/api/commands/pending")
def list_pending_commands(
    x_agent_id: str | None = Header(default=None),
    _: None = Depends(require_agent_token),
):
    with sqlite3.connect(DB_PATH) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            """
            SELECT command.id, command.filepath, command.action, command.status,
                   command.created_at, command.event_id, command.quarantine_id,
                   command.target_path, record.sha256
            FROM pending_commands AS command
            LEFT JOIN quarantine_records AS record
                ON record.quarantine_id = command.quarantine_id
            WHERE command.status = 'pending'
              AND (? IS NULL OR record.agent_id IS NULL OR record.agent_id = ''
                   OR record.agent_id = ?)
            ORDER BY command.id ASC
            """,
            (x_agent_id, x_agent_id),
        ).fetchall()
    return [dict(row) for row in rows]


def _append_quarantine_audit(
    connection: sqlite3.Connection,
    quarantine_id: str,
    action: str,
    actor: str,
    details: dict | None,
    timestamp: str | None = None,
) -> None:
    connection.execute(
        """
        INSERT INTO quarantine_audit_logs (quarantine_id, action, actor, details, timestamp)
        VALUES (?, ?, ?, ?, ?)
        """,
        (
            quarantine_id,
            action,
            actor,
            json.dumps(details) if details is not None else None,
            timestamp or datetime.now(timezone.utc).isoformat(),
        ),
    )


def _quarantine_audit_history(connection: sqlite3.Connection, quarantine_id: str) -> list[dict]:
    connection.row_factory = sqlite3.Row
    rows = connection.execute(
        """
        SELECT id, quarantine_id, action, actor, details, timestamp
        FROM quarantine_audit_logs
        WHERE quarantine_id = ?
        ORDER BY id ASC
        """,
        (quarantine_id,),
    ).fetchall()
    history = []
    for row in rows:
        entry = dict(row)
        try:
            entry["details"] = json.loads(entry["details"]) if entry["details"] else None
        except json.JSONDecodeError:
            pass
        history.append(entry)
    return history


def _queue_quarantine_action(
    quarantine_id: str,
    action: str,
    analyst: dict,
    target_path: str | None = None,
) -> dict:
    now = datetime.now(timezone.utc).isoformat()
    requested_status = "pending_restore" if action == "restore" else "pending_purge"
    requested_audit_action = "RESTORE_REQUESTED" if action == "restore" else "PURGE_REQUESTED"
    with sqlite3.connect(DB_PATH) as connection:
        connection.row_factory = sqlite3.Row
        record = connection.execute(
            "SELECT * FROM quarantine_records WHERE quarantine_id = ?",
            (quarantine_id,),
        ).fetchone()
        if record is None:
            raise HTTPException(status_code=404, detail="quarantine record not found")
        if record["status"] != "isolated":
            raise HTTPException(status_code=409, detail="only isolated files can be restored or purged")

        normalized_target = target_path.strip() if target_path and target_path.strip() else None
        cursor = connection.execute(
            """
            INSERT INTO pending_commands
                (filepath, action, status, created_at, requested_by, event_id,
                 quarantine_id, target_path)
            VALUES (?, ?, 'pending', ?, ?, ?, ?, ?)
            """,
            (
                record["original_path"],
                action,
                now,
                analyst["id"],
                record["event_id"],
                quarantine_id,
                normalized_target,
            ),
        )
        command_id = cursor.lastrowid
        connection.execute(
            """
            UPDATE quarantine_records
            SET status = ?, updated_at = ?
            WHERE quarantine_id = ?
            """,
            (requested_status, now, quarantine_id),
        )
        _append_quarantine_audit(
            connection,
            quarantine_id,
            requested_audit_action,
            "analyst",
            {"command_id": command_id, "target_path": normalized_target},
            now,
        )
        result = dict(record)
        result.update(
            {
                "status": requested_status,
                "updated_at": now,
                "command_id": command_id,
                "target_path": normalized_target,
            }
        )
    return result


@app.get("/api/quarantine")
def list_quarantine_records(_: dict = Depends(get_current_analyst)):
    with sqlite3.connect(DB_PATH) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            """
            SELECT quarantine_id, event_id, command_id, agent_id, hostname, original_path,
                   file_name, sha256, file_size, vault_path, status, isolated_at, updated_at
            FROM quarantine_records
            ORDER BY updated_at DESC
            LIMIT 1000
            """
        ).fetchall()
        records = []
        for row in rows:
            record = dict(row)
            record["audit_history"] = _quarantine_audit_history(connection, record["quarantine_id"])
            records.append(record)
    return records


@app.get("/api/quarantine/{quarantine_id}/audit")
def get_quarantine_audit(
    quarantine_id: str,
    _: dict = Depends(get_current_analyst),
):
    with sqlite3.connect(DB_PATH) as connection:
        exists = connection.execute(
            "SELECT 1 FROM quarantine_records WHERE quarantine_id = ?",
            (quarantine_id,),
        ).fetchone()
        if exists is None:
            raise HTTPException(status_code=404, detail="quarantine record not found")
        return _quarantine_audit_history(connection, quarantine_id)


@app.post("/api/quarantine/{quarantine_id}/restore")
def restore_quarantined_file(
    quarantine_id: str,
    request: QuarantineActionRequest | None = None,
    analyst: dict = Depends(get_current_analyst),
):
    return _queue_quarantine_action(
        quarantine_id,
        "restore",
        analyst,
        request.target_path if request else None,
    )


@app.post("/api/quarantine/{quarantine_id}/purge")
def purge_quarantined_file(
    quarantine_id: str,
    analyst: dict = Depends(get_current_analyst),
):
    return _queue_quarantine_action(quarantine_id, "purge", analyst)


@app.post("/api/commands/result/{command_id}")
def report_command_result(
    command_id: int,
    result: AgentCommandResult,
    _: None = Depends(require_agent_token),
):
    with sqlite3.connect(DB_PATH) as connection:
        connection.row_factory = sqlite3.Row
        command = connection.execute(
            """
            SELECT id, action, status, quarantine_id
            FROM pending_commands WHERE id = ?
            """,
            (command_id,),
        ).fetchone()
        if command is None:
            raise HTTPException(status_code=404, detail="command not found")
        if command["status"] != "pending":
            return {"id": command_id, "status": command["status"]}

        expected_statuses = {
            "quarantine": {"isolated", "failed"},
            "restore": {"restored", "failed"},
            "purge": {"purged", "failed"},
        }
        if result.status not in expected_statuses.get(command["action"], {"failed"}):
            raise HTTPException(status_code=422, detail="result status does not match the command action")
        if command["action"] not in expected_statuses:
            connection.execute(
                "UPDATE pending_commands SET status = 'failed' WHERE id = ?",
                (command_id,),
            )
            return {"id": command_id, "status": "failed"}
        if result.quarantine_id != command["quarantine_id"]:
            raise HTTPException(status_code=409, detail="quarantine ID does not match the command")

        record = connection.execute(
            "SELECT * FROM quarantine_records WHERE quarantine_id = ?",
            (command["quarantine_id"],),
        ).fetchone()
        if record is None:
            raise HTTPException(status_code=404, detail="quarantine record not found")
        if record["agent_id"] and result.agent_id != record["agent_id"]:
            raise HTTPException(status_code=403, detail="Agent does not own this quarantine record")

        expected_record_states = {
            "quarantine": "pending_isolation",
            "restore": "pending_restore",
            "purge": "pending_purge",
        }
        if record["status"] != expected_record_states[command["action"]]:
            raise HTTPException(status_code=409, detail="quarantine record is not awaiting this result")

        status = result.status
        if status != "failed" and record["sha256"] and result.sha256 and (
            result.sha256.casefold() != record["sha256"].casefold()
        ):
            status = "failed"
        if status == "isolated" and (not result.sha256 or not result.vault_path):
            status = "failed"

        now = datetime.now(timezone.utc).isoformat()
        audit_action = {
            "isolated": "ISOLATED",
            "restored": "RESTORED",
            "purged": "PURGED",
        }.get(status, "FAILED")
        connection.execute(
            """
            UPDATE quarantine_records
            SET status = ?,
                vault_path = COALESCE(?, CASE WHEN ? IN ('restored', 'purged')
                                              THEN NULL ELSE vault_path END),
                sha256 = CASE WHEN sha256 = '' AND ? <> ''
                                                        THEN ? ELSE sha256 END,
                file_size = CASE WHEN ? IS NOT NULL THEN ? ELSE file_size END,
                hostname = CASE WHEN ? <> '' THEN ? ELSE hostname END,
                isolated_at = CASE WHEN ? = 'isolated'
                                   THEN COALESCE(isolated_at, ?) ELSE isolated_at END,
                updated_at = ?
            WHERE quarantine_id = ?
            """,
            (
                status,
                result.vault_path,
                status,
                result.sha256 or "",
                result.sha256 or "",
                result.file_size,
                result.file_size,
                result.hostname,
                result.hostname,
                status,
                now,
                now,
                command["quarantine_id"],
            ),
        )
        details = result.model_dump(exclude_none=True)
        if status == "failed" and result.status != "failed":
            details["details"] = "Agent result hash did not match the detection record."
        _append_quarantine_audit(
            connection,
            command["quarantine_id"],
            audit_action,
            "agent",
            details,
            now,
        )
        connection.execute(
            "UPDATE pending_commands SET status = ? WHERE id = ?",
            (status, command_id),
        )

    if status in {"isolated", "restored", "purged"}:
        siem_payload = {
            "quarantine_id": command["quarantine_id"],
            "event_id": record["event_id"],
            "agent_id": result.agent_id or record["agent_id"],
            "hostname": result.hostname or record["hostname"],
            "original_path": result.original_path or record["original_path"],
            "file_name": result.file_name or record["file_name"],
            "sha256": result.sha256 or record["sha256"],
            "file_size": result.file_size if result.file_size is not None else record["file_size"],
            "action": audit_action,
            "actor": "agent",
            "timestamp": now,
            "details": details,
        }
        siem_forwarder.enqueue("quarantine_audit", siem_payload)
        logger.info(
            "Quarantine state transition recorded",
            extra={
                "event_type": "quarantine.transition",
                "event_id": record["event_id"],
                "agent_id": result.agent_id or record["agent_id"],
                "quarantine_id": command["quarantine_id"],
            },
        )

    return {"id": command_id, "quarantine_id": command["quarantine_id"], "status": status}


@app.get("/api/commands/history")
def list_command_history(_: dict = Depends(get_current_analyst)):
    with sqlite3.connect(DB_PATH) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            """
                 SELECT command.id, command.filepath, command.action, command.status,
                     command.created_at, command.requested_by,
                     analyst.full_name AS requested_by_name,
                     analyst.email AS requested_by_email,
                   event.filename, event.username, event.filehash,
                   COALESCE(checks.verdict, 'unknown') AS verdict
            FROM pending_commands AS command
                 LEFT JOIN analysts AS analyst ON analyst.id = command.requested_by
            LEFT JOIN file_events AS event ON event.filepath = command.filepath
            LEFT JOIN integrity_checks AS checks ON checks.filehash = event.filehash
            ORDER BY command.id DESC
            LIMIT 1000
            """
        ).fetchall()
    return [dict(row) for row in rows]


@app.post("/api/commands/complete/{command_id}")
def complete_command(command_id: int, _: None = Depends(require_agent_token)):
    with sqlite3.connect(DB_PATH) as connection:
        cursor = connection.execute(
            "UPDATE pending_commands SET status = 'completed' WHERE id = ? AND status = 'pending'",
            (command_id,),
        )
        if cursor.rowcount == 0:
            row = connection.execute(
                "SELECT status FROM pending_commands WHERE id = ?",
                (command_id,),
            ).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail="command not found")
    return {"id": command_id, "status": "completed"}
