import asyncio
import io
import json
import logging
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from fastapi import Request, Response

from mosa import request_diagnostics as diagnostics


@pytest.fixture
def diagnostic_log(monkeypatch):
    monkeypatch.setattr(diagnostics, "logger", logging.Logger("test.diagnostics"))
    monkeypatch.setenv("MOSA_LOG_FORMAT", "json")
    monkeypatch.setenv("MOSA_LOG_LEVEL", "DEBUG")
    diagnostics.configure_diagnostics()
    output = io.StringIO()
    diagnostics.logger.handlers[0].setStream(output)
    return output.getvalue


def test_request_id_and_route_without_client_data(client, diagnostic_log):
    response = client.get("/api/tasks/secret-task?code=secret-code", headers={"X-Request-ID": "secret-id"})
    log = diagnostic_log()
    assert "secret" not in log
    entry = json.loads(log)
    assert entry["request_id"] == response.headers["X-Request-ID"]
    assert entry["route"].endswith("/tasks/{task_id}")
    assert entry["status"] == response.status_code
    assert "app;dur=" in response.headers["Server-Timing"]


@pytest.mark.parametrize(("status", "seconds", "event"), [
    (200, 1.1, "request_slow"), (409, 0.1, "request_conflict"),
    (429, 0.1, "request_throttled"), (503, 0.1, "request_failed"),
])
async def test_request_outcomes(status, seconds, event, diagnostic_log, monkeypatch):
    route = SimpleNamespace(path="/api/tasks/{task_id}/groups")
    request = Request({"type": "http", "route": route})
    monkeypatch.setattr(diagnostics, "time", SimpleNamespace(perf_counter=Mock(side_effect=[0, seconds])))

    async def respond(request):
        return Response(status_code=status)

    await diagnostics.trace_request(request, respond, query_stats=lambda: {"active": 4, "queued": 8, "capacity": 12})
    entry = json.loads(diagnostic_log())
    assert entry["event"] == event
    if status == 429:
        assert entry["query_queued"] == 8


async def test_operation_correlation_and_redaction(diagnostic_log, monkeypatch):
    clock = Mock(side_effect=[0, 0, 1.1, 1.2, 2, 2.1])
    monkeypatch.setattr(diagnostics, "time", SimpleNamespace(perf_counter=clock))

    def save():
        with diagnostics.trace_operation("assessment_save", count=3):
            pass

    async def respond(request):
        await asyncio.to_thread(save)
        return Response()

    request = Request({"type": "http"})
    response = await diagnostics.trace_request(request, respond, query_stats=dict)
    with pytest.raises(ValueError), diagnostics.trace_operation("assessment_export", count=1):
        raise ValueError("private source response")

    slow, http, failed = map(json.loads, diagnostic_log().splitlines())
    assert slow["event"] == "operation_slow"
    assert slow["count"] == 3 and slow["duration_ms"] == 1100
    assert slow["request_id"] == http["request_id"] == response.headers["X-Request-ID"]
    assert "request_id" not in failed
    assert failed["event"] == "operation_failed" and failed["error_type"] == "ValueError"
    assert "private" not in diagnostic_log()


def test_job_diagnostics_exclude_remote_details_and_disable_url_logs(diagnostic_log):
    diagnostics.log_review_job({
        "kind": "import_preview", "id": "test", "status": "failed",
        "_error_type": "ValueError", "error": "private text", "result": "secret",
    }, 1400)
    assert json.loads(diagnostic_log()) == {
        "level": "ERROR", "event": "review_job_failed", "operation": "import_preview",
        "job_id": "test", "duration_ms": 1400, "error_type": "ValueError",
    }
    assert not logging.getLogger("httpx").isEnabledFor(logging.INFO)
