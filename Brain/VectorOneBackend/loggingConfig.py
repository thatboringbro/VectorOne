import json
import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path
import sys
from datetime import datetime, timezone


LOG_DIRECTORY = Path(__file__).resolve().parents[1] / "logs"
LOG_FILE = LOG_DIRECTORY / "vectorone.jsonl"
_HANDLER_MARKER = "_vectorone_json_handler"
_CONTEXT_FIELDS = (
    "event_id",
    "agent_id",
    "quarantine_id",
    "duration_ms",
    "request_id",
)


class JsonLogFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        timestamp = datetime.fromtimestamp(record.created, timezone.utc).isoformat().replace("+00:00", "Z")
        entry = {
            "timestamp": timestamp,
            "level": record.levelname.lower(),
            "logger": record.name,
            "event_type": getattr(record, "event_type", "operational"),
            "message": record.getMessage(),
        }
        for field in _CONTEXT_FIELDS:
            if hasattr(record, field):
                entry[field] = getattr(record, field)
        context = getattr(record, "context", None)
        if isinstance(context, dict):
            entry["context"] = context
        if record.exc_info:
            entry["exception"] = self.formatException(record.exc_info)
        return json.dumps(entry, ensure_ascii=False, default=str)


def configure_logging() -> None:
    root_logger = logging.getLogger()
    root_logger.setLevel(logging.INFO)
    if any(getattr(handler, _HANDLER_MARKER, False) for handler in root_logger.handlers):
        return

    LOG_DIRECTORY.mkdir(parents=True, exist_ok=True)
    formatter = JsonLogFormatter()
    stdout_handler = logging.StreamHandler(sys.stdout)
    stdout_handler.setFormatter(formatter)
    file_handler = RotatingFileHandler(
        LOG_FILE,
        maxBytes=10 * 1024 * 1024,
        backupCount=5,
        encoding="utf-8",
    )
    file_handler.setFormatter(formatter)
    setattr(stdout_handler, _HANDLER_MARKER, True)
    setattr(file_handler, _HANDLER_MARKER, True)
    root_logger.addHandler(stdout_handler)
    root_logger.addHandler(file_handler)

    for logger_name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        service_logger = logging.getLogger(logger_name)
        service_logger.handlers.clear()
        service_logger.propagate = True
