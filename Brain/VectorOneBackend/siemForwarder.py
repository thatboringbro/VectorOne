import asyncio
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import logging
import os
from pathlib import Path
import socket
import sqlite3
import threading
import time
from typing import Callable
from urllib.parse import urlsplit, urlunsplit

import httpx
from dotenv import dotenv_values

logger = logging.getLogger(__name__)
BASE_DIR = Path(__file__).resolve().parent
ENV_SETTINGS = dotenv_values(BASE_DIR / ".env")
METRICS_TABLE = "siem_delivery_metrics"
_ALERT_VERDICTS = {"malicious", "suspicious"}
_RETRYABLE_STATUSES = {408, 425, 429, 500, 502, 503, 504}


def _env_value(name: str, default: str = "") -> str:
    return os.environ.get(name, str(ENV_SETTINGS.get(name) or default)).strip()


def _env_bool(name: str, default: bool) -> bool:
    value = _env_value(name, str(default)).casefold()
    return value in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class SIEMConfig:
    enabled: bool = False
    sink_type: str = "http_webhook"
    endpoint_url: str = ""
    auth_token: str = ""
    index: str = "main"
    syslog_host: str = "127.0.0.1"
    syslog_port: int = 514
    syslog_protocol: str = "udp"
    verify_tls: bool = True
    forward_clean_events: bool = False
    configuration_error: str | None = None

    @classmethod
    def from_environment(cls) -> "SIEMConfig":
        sink_type = _env_value("SIEM_TYPE", "http_webhook").casefold()
        configuration_error = None
        if sink_type not in {"splunk_hec", "http_webhook", "syslog"}:
            configuration_error = "SIEM_TYPE must be splunk_hec, http_webhook, or syslog"
        try:
            syslog_port = int(_env_value("SIEM_SYSLOG_PORT", "514"))
            if not 1 <= syslog_port <= 65535:
                raise ValueError
        except ValueError:
            syslog_port = 514
            configuration_error = "SIEM_SYSLOG_PORT must be between 1 and 65535"
        syslog_protocol = _env_value("SIEM_SYSLOG_PROTOCOL", "udp").casefold()
        if syslog_protocol not in {"udp", "tcp"}:
            syslog_protocol = "udp"
            configuration_error = "SIEM_SYSLOG_PROTOCOL must be udp or tcp"
        return cls(
            enabled=_env_bool("SIEM_ENABLED", False),
            sink_type=sink_type,
            endpoint_url=_env_value("SIEM_ENDPOINT_URL"),
            auth_token=_env_value("SIEM_AUTH_TOKEN"),
            index=_env_value("SIEM_INDEX", "main") or "main",
            syslog_host=_env_value("SIEM_SYSLOG_HOST", "127.0.0.1"),
            syslog_port=syslog_port,
            syslog_protocol=syslog_protocol,
            verify_tls=_env_bool("SIEM_VERIFY_TLS", True),
            forward_clean_events=_env_bool("SIEM_FORWARD_CLEAN_EVENTS", False),
            configuration_error=configuration_error,
        )


def _parse_timestamp(value: object) -> datetime:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        try:
            parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError:
            parsed = datetime.now(timezone.utc)
    else:
        parsed = datetime.now(timezone.utc)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _decode_json(value: object) -> dict:
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        try:
            result = json.loads(value)
            return result if isinstance(result, dict) else {}
        except json.JSONDecodeError:
            return {}
    return {}


def normalize_to_ecs(event_kind: str, payload: dict) -> dict:
    """Convert VectorOne detection, quarantine, heartbeat, or test data to ECS."""
    kind = event_kind.casefold()
    details = payload.get("details") if isinstance(payload.get("details"), dict) else {}
    verdict = str(payload.get("verdict") or "").casefold()
    action_value = str(payload.get("action") or "").upper()
    if kind == "detection":
        event_action = "file-detected"
        categories = ["file", "malware"]
        event_kind_value = "alert" if verdict in _ALERT_VERDICTS else "event"
    elif kind == "quarantine_audit":
        event_action = {
            "ISOLATED": "file-isolated",
            "RESTORED": "file-restored",
            "PURGED": "file-purged",
        }.get(action_value, action_value.casefold().replace("_", "-") or "quarantine-audit")
        categories = ["file"]
        event_kind_value = "event"
    elif kind == "agent_heartbeat":
        event_action = "heartbeat"
        categories = ["host"]
        event_kind_value = "event"
    elif kind == "process":
        event_action = "process-started"
        categories = ["process"]
        event_kind_value = "alert" if verdict in _ALERT_VERDICTS else "event"
    elif kind == "antivirus":
        event_action = f"antivirus-{payload.get('status')}".replace("_", "-")
        categories = ["configuration"] if payload.get("status") == "protection_off" else ["malware"]
        event_kind_value = "alert"
    elif kind == "response":
        event_action = action_value.casefold().replace("_", "-") or "response"
        categories = ["process"] if action_value == "KILL_PROCESS" else ["host"]
        event_kind_value = "event"
    else:
        event_action = "vectorone-siem-test"
        categories = ["configuration"]
        event_kind_value = "event"

    timestamp = _parse_timestamp(
        payload.get("timestamp")
        or payload.get("observed_at")
        or payload.get("started_at")
        or payload.get("updated_at")
        or payload.get("datecreated")
        or payload.get("last_seen")
    ).isoformat().replace("+00:00", "Z")
    hostname = (
        payload.get("hostname")
        or payload.get("device_name")
        or details.get("hostname")
        or ""
    )
    host_id = payload.get("agent_id") or payload.get("device_id") or ""
    file_name = payload.get("file_name") or payload.get("filename") or details.get("file_name")
    file_path = (
        payload.get("original_path")
        or payload.get("filepath")
        or payload.get("file_path")
        or details.get("original_path")
        or ""
    )
    sha256 = payload.get("sha256") or payload.get("filehash") or details.get("sha256")
    file_size = payload.get("file_size", details.get("file_size"))
    try:
        file_size = int(file_size) if file_size is not None else None
    except (TypeError, ValueError):
        file_size = None

    mitre_context = payload.get("mitre_context") or {}
    techniques = mitre_context.get("techniques", []) if isinstance(mitre_context, dict) else []
    techniques = [item for item in techniques if isinstance(item, dict)]
    rule_matches = payload.get("rule_matches") or []
    if isinstance(rule_matches, str):
        try:
            rule_matches = json.loads(rule_matches)
        except json.JSONDecodeError:
            rule_matches = []
    rule_matches = [item for item in rule_matches if isinstance(item, dict)] if isinstance(rule_matches, list) else []

    severity_by_verdict = {"malicious": (73, 90), "suspicious": (47, 50)}
    severity, risk_score = severity_by_verdict.get(verdict, (0, 0))
    vt_result = _decode_json(payload.get("virustotal_result"))
    vt_stats = payload.get("vt_stats") or vt_result.get("stats") or {}
    rule_names = [
        item.get("title") or item.get("rule_name") or item.get("rule_id")
        for item in rule_matches
        if item.get("title") or item.get("rule_name") or item.get("rule_id")
    ]
    rule_categories = sorted(
        {
            str(item.get("type", "")).casefold()
            for item in rule_matches
            if item.get("type")
        }
    )
    rulesets = sorted(
        {
            str(item.get("ruleset") or item.get("type", "")).casefold()
            for item in rule_matches
            if item.get("ruleset") or item.get("type")
        }
    )

    document = {
        "@timestamp": timestamp,
        "ecs": {"version": "8.11.0"},
        "event": {
            "kind": event_kind_value,
            "category": categories,
            "action": event_action,
            "severity": severity,
            "risk_score": risk_score,
        },
        "host": {"name": hostname, "id": host_id},
        "vectorone": {
            "event_id": payload.get("event_id"),
            "verdict": verdict or None,
            "vt_stats": vt_stats,
            "quarantine_id": payload.get("quarantine_id"),
            "rule_matches": rule_matches,
        },
    }
    if file_name or file_path or sha256 or file_size is not None:
        file_document = {}
        if file_name:
            file_document["name"] = file_name
        if file_path:
            file_document["path"] = file_path
        if file_size is not None:
            file_document["size"] = file_size
        if sha256:
            file_document["hash"] = {"sha256": sha256}
        document["file"] = file_document
    if kind == "process":
        document["process"] = {
            "entity_id": payload.get("process_guid"),
            "pid": payload.get("pid"),
            "name": payload.get("name"),
            "executable": payload.get("image_path"),
            "command_line": payload.get("command_line"),
            "parent": {"pid": payload.get("ppid"), "entity_id": payload.get("parent_guid")},
        }
        document["user"] = {"name": payload.get("username")}
    if kind == "antivirus":
        document["message"] = payload.get("resource")
        document["user"] = {"name": payload.get("username")}
        document["rule"] = {
            "name": [payload.get("threat_name")],
            "category": ["antivirus"],
            "ruleset": [str(payload.get("product") or "").casefold()],
        }
    if kind == "response":
        document["event"]["outcome"] = "failure" if payload.get("status") == "failed" else "success"
        document["message"] = payload.get("target")
    if techniques:
        document["threat"] = {
            "technique": {
                "id": [item.get("id") for item in techniques if item.get("id")],
                "name": [item.get("name") for item in techniques if item.get("name")],
            },
            "tactic": {
                "name": [item.get("tactic") for item in techniques if item.get("tactic")],
            },
        }
    if rule_matches:
        document["rule"] = {
            "name": rule_names,
            "category": rule_categories,
            "ruleset": rulesets,
        }
    return document


def mask_endpoint_url(endpoint_url: str) -> str:
    if not endpoint_url:
        return ""
    try:
        parsed = urlsplit(endpoint_url)
        hostname = parsed.hostname or ""
        if ":" in hostname and not hostname.startswith("["):
            hostname = f"[{hostname}]"
        netloc = hostname
        if parsed.port:
            netloc = f"{netloc}:{parsed.port}"
        query = "…" if parsed.query else ""
        return urlunsplit((parsed.scheme, netloc, parsed.path, query, ""))
    except ValueError:
        return "configured"


class SIEMDeliveryError(Exception):
    def __init__(self, message: str, status_code: int | None = None):
        super().__init__(message)
        self.status_code = status_code


class SIEMForwarder:
    def __init__(
        self,
        db_path_provider: Callable[[], str | Path],
        config: SIEMConfig | None = None,
        queue_size: int = 1000,
        attempts: int = 3,
        timeout_seconds: float = 5.0,
        retry_base_seconds: float = 0.1,
    ):
        self._db_path_provider = db_path_provider
        self.config = config or SIEMConfig.from_environment()
        self._queue: asyncio.Queue[dict] = asyncio.Queue(maxsize=queue_size)
        self._attempts = max(1, attempts)
        self._timeout_seconds = timeout_seconds
        self._retry_base_seconds = retry_base_seconds
        self._loop: asyncio.AbstractEventLoop | None = None
        self._worker_task: asyncio.Task | None = None
        self._persistence_tasks: set[asyncio.Task] = set()
        self._persistence_lock: asyncio.Lock | None = None
        self._lock = threading.Lock()
        self._loaded_db_path: str | None = None
        self._metrics = {
            "total_queued": 0,
            "total_sent": 0,
            "total_failed": 0,
            "last_sent_at": None,
            "last_error": None,
        }

    @property
    def queue_depth(self) -> int:
        return self._queue.qsize()

    def _db_path(self) -> str:
        return str(self._db_path_provider())

    def _initialize_metrics(self) -> None:
        db_path = self._db_path()
        connection = sqlite3.connect(db_path)
        try:
            connection.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {METRICS_TABLE} (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    total_queued INTEGER NOT NULL DEFAULT 0,
                    total_sent INTEGER NOT NULL DEFAULT 0,
                    total_failed INTEGER NOT NULL DEFAULT 0,
                    last_sent_at TEXT,
                    last_error TEXT
                )
                """
            )
            connection.execute(
                f"INSERT OR IGNORE INTO {METRICS_TABLE} (id) VALUES (1)"
            )
            row = connection.execute(
                f"SELECT total_queued, total_sent, total_failed, last_sent_at, last_error "
                f"FROM {METRICS_TABLE} WHERE id = 1"
            ).fetchone()
            connection.commit()
        finally:
            connection.close()
        with self._lock:
            self._metrics = dict(
                zip(
                    ("total_queued", "total_sent", "total_failed", "last_sent_at", "last_error"),
                    row,
                )
            )
            self._loaded_db_path = db_path

    def _persist_metrics(self, metrics: dict) -> None:
        connection = sqlite3.connect(self._db_path())
        try:
            connection.execute(
                f"""
                INSERT INTO {METRICS_TABLE}
                    (id, total_queued, total_sent, total_failed, last_sent_at, last_error)
                VALUES (1, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    total_queued = excluded.total_queued,
                    total_sent = excluded.total_sent,
                    total_failed = excluded.total_failed,
                    last_sent_at = excluded.last_sent_at,
                    last_error = excluded.last_error
                """,
                (
                    metrics["total_queued"],
                    metrics["total_sent"],
                    metrics["total_failed"],
                    metrics["last_sent_at"],
                    metrics["last_error"],
                ),
            )
            connection.commit()
        finally:
            connection.close()

    def _snapshot(self) -> dict:
        with self._lock:
            return dict(self._metrics)

    def _record_metrics(self, increments: dict | None = None, **updates) -> dict:
        with self._lock:
            for name, amount in (increments or {}).items():
                self._metrics[name] += amount
            self._metrics.update(updates)
            return dict(self._metrics)

    def _schedule_persist(self) -> None:
        loop = self._loop
        if loop is None or loop.is_closed() or self._persistence_lock is None:
            return
        task = loop.create_task(self._persist_latest_metrics())
        self._persistence_tasks.add(task)
        task.add_done_callback(self._persistence_done)

    async def _persist_latest_metrics(self) -> None:
        if self._persistence_lock is None:
            return
        async with self._persistence_lock:
            await asyncio.to_thread(self._persist_metrics, self._snapshot())

    def _persistence_done(self, task: asyncio.Task) -> None:
        self._persistence_tasks.discard(task)
        if task.cancelled():
            return
        error = task.exception()
        if error is not None:
            logger.error(
                "Unable to persist SIEM delivery metrics",
                exc_info=(type(error), error, error.__traceback__),
                extra={"event_type": "siem.metrics_persistence_failed"},
            )

    async def startup(self) -> None:
        self._loop = asyncio.get_running_loop()
        self._persistence_lock = asyncio.Lock()
        await asyncio.to_thread(self._initialize_metrics)
        if self._worker_task is None or self._worker_task.done():
            self._worker_task = asyncio.create_task(self._run_worker(), name="vectorone-siem-forwarder")

    async def shutdown(self) -> None:
        if self._worker_task is not None:
            try:
                await asyncio.wait_for(self._queue.join(), timeout=2.0)
            except asyncio.TimeoutError:
                logger.warning("SIEM queue did not drain before shutdown", extra={"event_type": "siem.shutdown"})
            self._worker_task.cancel()
            try:
                await self._worker_task
            except asyncio.CancelledError:
                pass
            self._worker_task = None
        if self._persistence_tasks:
            await asyncio.gather(*self._persistence_tasks)
        self._loop = None
        self._persistence_lock = None

    def _should_forward(self, event_kind: str, payload: dict) -> bool:
        if not self.config.enabled:
            return False
        if self.config.forward_clean_events:
            return True
        if event_kind == "response":
            return True
        if event_kind in {"detection", "process"}:
            return str(payload.get("verdict", "")).casefold() in _ALERT_VERDICTS
        if event_kind == "quarantine_audit":
            return str(payload.get("action", "")).upper() in {"ISOLATED", "RESTORED", "PURGED"}
        return False

    def enqueue(self, event_kind: str, payload: dict) -> bool:
        if not self._should_forward(event_kind, payload):
            return False
        loop = self._loop
        if loop is None or loop.is_closed():
            logger.warning(
                "SIEM event not queued because its background worker is not running",
                extra={"event_type": "siem.queue_unavailable"},
            )
            return False
        document = normalize_to_ecs(event_kind, payload)
        loop.call_soon_threadsafe(self._enqueue_on_loop, document, event_kind)
        return True

    def _enqueue_on_loop(self, document: dict, event_kind: str) -> None:
        try:
            self._queue.put_nowait(document)
        except asyncio.QueueFull:
            self._record_metrics(
                {"total_failed": 1},
                last_error="SIEM delivery queue is full",
            )
            self._schedule_persist()
            logger.error(
                "SIEM delivery queue is full; event dropped",
                extra={"event_type": "siem.queue_full"},
            )
            return
        self._record_metrics({"total_queued": 1})
        self._schedule_persist()
        logger.info(
            "ECS event queued for SIEM delivery",
            extra={"event_type": "siem.event_queued", "context": {"event_kind": event_kind}},
        )

    async def _run_worker(self) -> None:
        while True:
            document = await self._queue.get()
            try:
                await self._deliver_with_retries(document)
                self._record_metrics(
                    {"total_sent": 1},
                    last_sent_at=datetime.now(timezone.utc).isoformat(),
                    last_error=None,
                )
                logger.info("ECS event delivered to SIEM", extra={"event_type": "siem.event_sent"})
            except Exception as exc:
                message = str(exc)[:500]
                self._record_metrics(
                    {"total_failed": 1},
                    last_error=message,
                )
                logger.error(
                    "SIEM delivery failed after retries",
                    extra={"event_type": "siem.event_failed", "context": {"error": message}},
                )
            finally:
                self._schedule_persist()
                self._queue.task_done()

    async def _deliver_with_retries(self, document: dict) -> dict:
        last_error: SIEMDeliveryError | None = None
        for attempt in range(self._attempts):
            try:
                return await self._deliver_once(document)
            except SIEMDeliveryError as exc:
                last_error = exc
                if exc.status_code not in _RETRYABLE_STATUSES:
                    break
            except (httpx.RequestError, OSError) as exc:
                last_error = SIEMDeliveryError(f"SIEM connection failed ({type(exc).__name__})")
            if attempt + 1 < self._attempts:
                await asyncio.sleep(self._retry_base_seconds * (2 ** attempt))
        if last_error is None:
            last_error = SIEMDeliveryError("SIEM delivery failed")
        raise last_error

    async def _deliver_once(self, document: dict) -> dict:
        configuration_error = self._configuration_error()
        if configuration_error:
            raise SIEMDeliveryError(configuration_error)
        if self.config.sink_type == "syslog":
            if not self.config.syslog_host:
                raise SIEMDeliveryError("SIEM_SYSLOG_HOST is not configured")
            started = time.monotonic()
            await asyncio.to_thread(self._send_syslog, document)
            return {"status_code": None, "latency_ms": round((time.monotonic() - started) * 1000, 2)}

        if not self.config.endpoint_url:
            raise SIEMDeliveryError("SIEM_ENDPOINT_URL is not configured")
        if self.config.sink_type == "splunk_hec":
            if not self.config.auth_token:
                raise SIEMDeliveryError("SIEM_AUTH_TOKEN is not configured")
            request_payload = self._splunk_envelope(document)
            authorization = f"Splunk {self.config.auth_token}"
        elif self.config.sink_type == "http_webhook":
            request_payload = document
            authorization = f"Bearer {self.config.auth_token}" if self.config.auth_token else None
        else:
            raise SIEMDeliveryError("Unsupported SIEM_TYPE")

        started = time.monotonic()
        headers = {"Content-Type": "application/json"}
        if authorization:
            headers["Authorization"] = authorization
        async with httpx.AsyncClient(
            verify=self.config.verify_tls,
            timeout=self._timeout_seconds,
        ) as client:
            response = await client.post(self.config.endpoint_url, json=request_payload, headers=headers)
        latency_ms = round((time.monotonic() - started) * 1000, 2)
        if response.status_code >= 400:
            raise SIEMDeliveryError(
                f"SIEM returned HTTP {response.status_code}",
                status_code=response.status_code,
            )
        return {"status_code": response.status_code, "latency_ms": latency_ms}

    def _splunk_envelope(self, document: dict) -> dict:
        timestamp = _parse_timestamp(document.get("@timestamp")).timestamp()
        return {
            "time": timestamp,
            "host": document.get("host", {}).get("name") or "vectorone",
            "source": "vectorone",
            "sourcetype": "_json",
            "index": self.config.index,
            "event": document,
        }

    def _send_syslog(self, document: dict) -> None:
        timestamp = document.get("@timestamp", datetime.now(timezone.utc).isoformat())
        hostname = document.get("host", {}).get("name") or "vectorone"
        message = f"<134>1 {timestamp} {hostname} vectorone - - - {json.dumps(document, separators=(',', ':'))}"
        payload = message.encode("utf-8")
        sock_type = socket.SOCK_DGRAM if self.config.syslog_protocol == "udp" else socket.SOCK_STREAM
        with socket.socket(socket.AF_INET, sock_type) as client:
            client.settimeout(self._timeout_seconds)
            if sock_type == socket.SOCK_DGRAM:
                client.sendto(payload, (self.config.syslog_host, self.config.syslog_port))
            else:
                client.connect((self.config.syslog_host, self.config.syslog_port))
                client.sendall(payload + b"\n")

    async def send_test_event(self) -> dict:
        document = normalize_to_ecs(
            "vectorone_siem_test",
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "hostname": socket.gethostname(),
                "action": "vectorone_siem_test",
            },
        )
        if not self.config.enabled:
            return {
                "ok": False,
                "status_code": None,
                "latency_ms": 0,
                "error": "SIEM forwarding is disabled",
            }
        self._record_metrics({"total_queued": 1})
        self._schedule_persist()
        started = time.monotonic()
        try:
            result = await self._deliver_once(document)
            self._record_metrics(
                {"total_sent": 1},
                last_sent_at=datetime.now(timezone.utc).isoformat(),
                last_error=None,
            )
            self._schedule_persist()
            return {
                "ok": True,
                "status_code": result["status_code"],
                "latency_ms": round((time.monotonic() - started) * 1000, 2),
                "error": None,
            }
        except Exception as exc:
            message = str(exc)[:500]
            self._record_metrics(
                {"total_failed": 1},
                last_error=message,
            )
            self._schedule_persist()
            return {
                "ok": False,
                "status_code": getattr(exc, "status_code", None),
                "latency_ms": round((time.monotonic() - started) * 1000, 2),
                "error": message,
            }

    def _configuration_error(self) -> str | None:
        if self.config.configuration_error:
            return self.config.configuration_error
        if not self.config.enabled:
            return None
        if self.config.sink_type == "syslog":
            return None if self.config.syslog_host else "SIEM_SYSLOG_HOST is not configured"
        if not self.config.endpoint_url:
            return "SIEM_ENDPOINT_URL is not configured"
        if self.config.sink_type == "splunk_hec" and not self.config.auth_token:
            return "SIEM_AUTH_TOKEN is not configured"
        return None

    def status(self) -> dict:
        db_path = self._db_path()
        if self._loaded_db_path != db_path:
            self._initialize_metrics()
        metrics = self._snapshot()
        configuration_error = self._configuration_error()
        if not self.config.enabled:
            forwarder_status = "disabled"
        elif configuration_error or metrics["last_error"] or self._worker_task is None or self._worker_task.done():
            forwarder_status = "degraded"
        else:
            forwarder_status = "connected"
        endpoint_url = self.config.endpoint_url
        if self.config.sink_type == "syslog":
            host = self.config.syslog_host
            if ":" in host and not host.startswith("["):
                host = f"[{host}]"
            endpoint_url = f"{self.config.syslog_protocol}://{host}:{self.config.syslog_port}"
        return {
            "status": forwarder_status,
            "enabled": self.config.enabled,
            "type": self.config.sink_type,
            "endpoint_url": mask_endpoint_url(endpoint_url),
            "auth_token_masked": "********" if self.config.auth_token else "",
            "index": self.config.index,
            "verify_tls": self.config.verify_tls,
            "forward_clean_events": self.config.forward_clean_events,
            "configuration_error": configuration_error,
            "queue_depth": self.queue_depth,
            **metrics,
            "sent": metrics["total_sent"],
            "failed": metrics["total_failed"],
        }
