"""Container request diagnostics. Only server-owned fields enter the log."""
import asyncio
import json
import logging
import os
import time
import uuid
from contextlib import contextmanager
from contextvars import ContextVar

from fastapi import Request

logger = logging.getLogger("mosa.diagnostics")
_request_id = ContextVar[str | None]("request_id", default=None)


@contextmanager
def trace_operation(operation: str, *, count: int, conflicts: tuple[type[Exception], ...] = ()):
    """Use a fixed operation name. Never include payloads or exception messages."""
    fields = {"operation": operation, "count": count}
    if request_id := _request_id.get():
        fields["request_id"] = request_id
    started = time.perf_counter()
    level, event = logging.DEBUG, "operation"
    try:
        yield
    except asyncio.CancelledError:
        event = "operation_cancelled"
        raise
    except conflicts:
        level, event = logging.INFO, "operation_conflict"
        raise
    except Exception as exc:
        fields["error_type"] = type(exc).__name__
        level, event = logging.ERROR, "operation_failed"
        raise
    finally:
        elapsed = (time.perf_counter() - started) * 1000
        if event == "operation" and elapsed >= 1000:
            level, event = logging.WARNING, "operation_slow"
        fields["duration_ms"] = round(elapsed, 2)
        logger.log(level, event, extra={"fields": fields})


def log_review_job(record: dict, duration_ms: float) -> None:
    """Whitelist fields from the server-owned job, excluding result and message."""
    fields = {
        "job_id": record["id"],
        "operation": record["kind"],
        "duration_ms": round(duration_ms, 2),
    }
    if request_id := _request_id.get():
        fields["request_id"] = request_id
    if record["status"] == "failed":
        fields["error_type"] = record.get("_error_type", "Interrupted")
        level, event = logging.ERROR, "review_job_failed"
    elif duration_ms >= 1000:
        level, event = logging.WARNING, "review_job_slow"
    else:
        level, event = logging.DEBUG, "review_job"
    logger.log(level, event, extra={"fields": fields})


def configure_diagnostics() -> None:
    # HTTPX otherwise emits entire upstream URLs at INFO through the root logger.
    for name in ("httpx", "httpcore"):
        upstream = logging.getLogger(name)
        upstream.setLevel(max(logging.WARNING, upstream.level))
    # Keep arbitrary application messages and third-party logs out of this stream.
    level = os.getenv("MOSA_LOG_LEVEL", "INFO").strip().upper()
    if level not in {"DEBUG", "INFO", "WARNING", "ERROR"}:
        raise ValueError("MOSA_LOG_LEVEL must be DEBUG, INFO, WARNING or ERROR")
    style = os.getenv("MOSA_LOG_FORMAT", "text").strip().lower()
    if style not in {"text", "json"}:
        raise ValueError("MOSA_LOG_FORMAT must be text or json")
    if not logger.handlers:
        logger.addHandler(logging.StreamHandler())
    logger.propagate = False
    logger.setLevel(level)
    logger.handlers[0].setFormatter(DiagnosticFormatter(style))
    logger.info("diagnostics_started")


class DiagnosticFormatter(logging.Formatter):
    def __init__(self, style: str):
        super().__init__()
        self.json = style == "json"

    def format(self, record: logging.LogRecord) -> str:
        fields = {"level": record.levelname, "event": record.msg, **getattr(record, "fields", {})}
        if self.json:
            return json.dumps(fields, separators=(",", ":"))
        return " ".join(f"{key}={value}" for key, value in fields.items())


async def trace_request(request: Request, call_next, *, query_stats):
    """Measure time to response headers, including queueing, even for streams."""
    request_id = uuid.uuid4().hex
    started = time.perf_counter()
    status = 500
    token = _request_id.set(request_id)
    try:
        response = await call_next(request)
        status = response.status_code
    except asyncio.CancelledError:
        status = None
        raise
    finally:
        _request_id.reset(token)
        elapsed = (time.perf_counter() - started) * 1000
        route = getattr(request.scope.get("route"), "path", "unmatched")
        fields = {
            "request_id": request_id,
            "route": route,
            "status": status,
            "duration_ms": round(elapsed, 2),
        }
        if status is None:
            level, event = logging.DEBUG, "request_cancelled"
        elif status >= 500:
            level, event = logging.ERROR, "request_failed"
        elif status == 429:
            level, event = logging.WARNING, "request_throttled"
            if route.endswith(("/tasks/{task_id}/groups", "/tasks/{task_id}/group-details")):
                stats = query_stats()
                fields.update(query_active=stats["active"], query_queued=stats["queued"],
                              query_capacity=stats["capacity"])
        elif elapsed >= 1000:
            level, event = logging.WARNING, "request_slow"
        elif status == 409:
            level, event = logging.INFO, "request_conflict"
        else:
            level, event = logging.DEBUG, "request"
        logger.log(level, event, extra={"fields": fields})

    response.headers["X-Request-ID"] = request_id
    response.headers.append("Server-Timing", f"app;dur={elapsed:.2f}")
    return response
