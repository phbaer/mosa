"""Check the evidence collected from streams without running Docker in pytest."""

import asyncio
import json
from types import SimpleNamespace

import pytest

from scripts.benchmark_container import collect_updates


async def frames():
    yield "event: hello"
    yield 'data: {"seq":0}'
    for seq, origin, project in [
        (1, "dt", "demo"),
        (2, "local", "other"),
        (3, "local", "demo"),
        (3, "local", "demo"),
        (4, "local", "demo"),
    ]:
        yield "data: " + json.dumps({
            "seq": seq, "type": "assessments.changed",
            "data": {"origin": origin, "project_uuids": [project]},
        })


@pytest.mark.asyncio
async def test_container_run_requires_distinct_local_updates_for_the_edited_project():
    assert await collect_updates(frames(), "demo", 2) == {3, 4}
    with pytest.raises(RuntimeError, match="2 of 3"):
        await collect_updates(frames(), "demo", 3)


@pytest.mark.asyncio
async def test_profile_keeps_worker_measurements_with_their_request():
    from scripts import review_timings

    async def request(name):
        samples = {}
        token = review_timings._current.set(samples)
        try:
            service = SimpleNamespace(lookup=lambda: name)
            review_timings._measure(service, "lookup", name)
            assert await asyncio.to_thread(service.lookup) == name
            assert set(samples) == {name}
            assert samples[name] >= 0
        finally:
            review_timings._current.reset(token)

    await asyncio.gather(request("first"), request("second"))
