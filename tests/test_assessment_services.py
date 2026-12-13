import asyncio
import logging
from types import SimpleNamespace

import pytest

from mosa.assessment_services import (
    AssessmentServiceDeps,
    collect_assessment_conflicts,
    fetch_current_assessment_analyses,
)


def _deps(cache_manager=None) -> AssessmentServiceDeps:
    return AssessmentServiceDeps(
        cache_manager=cache_manager,
        logger=logging.getLogger(__name__),
        calculate_aggregated_state=lambda _details: "NOT_SET",
        process_assessment_details=lambda *_args, **_kwargs: ("", "NOT_SET"),
    )


@pytest.mark.asyncio
async def test_assessment_reads_use_the_shared_io_limit(monkeypatch):
    active = 0
    max_active = 0

    class CacheManager:
        async def get_analysis(self, _client, **identity):
            nonlocal active, max_active
            active += 1
            max_active = max(max_active, active)
            await asyncio.sleep(0.005)
            active -= 1
            return {"analysisState": identity["vulnerability_uuid"]}

    monkeypatch.setenv("MOSA_ASSESSMENT_IO_CONCURRENCY", "2")
    request = SimpleNamespace(
        instances=[
            {
                "project_uuid": "project",
                "component_uuid": f"component-{index}",
                "vulnerability_uuid": f"vulnerability-{index}",
            }
            for index in range(12)
        ]
    )

    results = await fetch_current_assessment_analyses(
        _deps(CacheManager()),
        request,
        object(),
    )

    assert max_active == 2
    assert [result["analysisState"] for result in results] == [
        f"vulnerability-{index}" for index in range(12)
    ]


@pytest.mark.parametrize("remote_text, expected_conflicts", [
    ("Not invoked at runtime", 0),
    ("Invoked at runtime", 1),
])
def test_conflict_check_compares_exported_text(remote_text, expected_conflicts):
    request = SimpleNamespace(
        state="NOT_AFFECTED", details="Updated", suppressed=False,
        instances=[{"finding_uuid": "finding"}],
        original_analysis={"finding": {
            "analysisState": "NOT_AFFECTED",
            "analysisDetails": "Not invoked at runtime\u2060",
        }},
    )
    conflicts = collect_assessment_conflicts(_deps(), request, [{
        "analysisState": "NOT_AFFECTED", "analysisDetails": remote_text,
    }])
    assert len(conflicts) == expected_conflicts
