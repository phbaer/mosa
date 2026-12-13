"""Measure grouped queries and SQLite assessment edits under concurrent review."""

import argparse
import asyncio
import json
import os
import platform
import sys
import tempfile
from contextlib import redirect_stdout
from pathlib import Path
from time import perf_counter

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from mosa.assessment_outbox_services import AssessmentOutboxStore
from mosa.python_runtime_services import get_python_runtime_status
from mosa.query_execution_services import BoundedQueryExecutor, QueryCapacityError
from mosa.task_group_query_services import (
    build_task_group_query_index,
    query_task_groups,
)
from scripts.benchmark_assessment_store import synthetic_text
from scripts.benchmark_group_queries import (
    _percentile,
    _positive_int,
    _query_options,
    build_synthetic_groups,
)


def latency(samples):
    return {
        "completed": len(samples),
        "p50_ms": round(_percentile(samples, 0.50), 3) if samples else None,
        "p95_ms": round(_percentile(samples, 0.95), 3) if samples else None,
    }


async def measure(groups, users, rounds, workers, pending, directory):
    index = build_task_group_query_index(groups)
    buckets = min(len(groups), 64)
    refresh = _query_options(
        query_number=0, buckets=buckets, include_counts=True, context_prefix="shared"
    )
    query_task_groups(index, **refresh)
    store = AssessmentOutboxStore(str(Path(directory) / "review.sqlite3"))
    records = [
        {"project_uuid": "demo", "component_uuid": str(i),
         "vulnerability_uuid": groups[i % len(groups)]["id"], "state": "IN_TRIAGE",
         "details": synthetic_text(i, 2000)}
        for i in range(users)
    ]
    # SQLite migrations print startup progress. Keep stdout machine-readable.
    with redirect_stdout(sys.stderr):
        store.enqueue_many(records)
    pool = BoundedQueryExecutor(
        workers_provider=lambda: workers, max_pending_provider=lambda: pending
    )
    samples = {name: [] for name in ("search", "refresh", "read", "save")}
    refused = {"search": 0, "refresh": 0}

    searches_by_user = [0] * users

    async def query(name, options):
        start = perf_counter()
        try:
            result = await pool.run(query_task_groups, index, probe_cache=True, **options)
        except QueryCapacityError:
            refused[name] += 1
            return False
        samples[name].append((perf_counter() - start) * 1000)
        if not result["items"]:
            raise RuntimeError("Synthetic search unexpectedly returned no matches")
        return True

    async def review(user):
        record = records[user]
        key = ("demo", str(user), record["vulnerability_uuid"])
        for turn in range(rounds):
            options = _query_options(
                query_number=turn * users + user, buckets=buckets,
                include_counts=True, context_prefix="new",
            )
            if await query("search", options):
                searches_by_user[user] += 1
            await query("refresh", refresh)
            start = perf_counter()
            fields = await asyncio.to_thread(store.get_fields, key)
            samples["read"].append((perf_counter() - start) * 1000)
            if fields is None:
                raise RuntimeError("Missing assessment fields")
            edit = {**record, "details": record["details"] + f"\nReview {turn}"}
            start = perf_counter()
            await asyncio.to_thread(
                store.enqueue_many, [edit], expected_revisions={key: turn + 1}
            )
            samples["save"].append((perf_counter() - start) * 1000)

    try:
        start = perf_counter()
        async with asyncio.TaskGroup() as tasks:
            for user in range(users):
                tasks.create_task(review(user))
        elapsed = perf_counter() - start
        # Verify persisted edits outside the sample, independently of the live cache.
        reopened = AssessmentOutboxStore(store.path)
        for user, record in enumerate(records):
            key = ("demo", str(user), record["vulnerability_uuid"])
            if reopened.get_revision(key) != rounds + 1:
                raise RuntimeError("Unexpected final assessment revision")
        return {
            "users": users,
            "elapsed_seconds": round(elapsed, 4),
            "completed_ops_per_second": round(sum(map(len, samples.values())) / elapsed, 2),
            "operations": {name: latency(values) for name, values in samples.items()},
            "refused": refused,
            "completed_searches_by_user": searches_by_user,
            "executor": pool.stats(),
        }
    finally:
        pool.shutdown()


def benchmark(groups, users, rounds, workers, pending):
    data = build_synthetic_groups(groups, buckets=min(groups, 64))
    cases = []
    for count in users:
        with tempfile.TemporaryDirectory(prefix="mosa-review-") as directory:
            cases.append(asyncio.run(measure(data, count, rounds, workers, pending, directory)))
    return {
        "schema_version": "mosa.mixed-review/v1",
        "runtime": get_python_runtime_status(),
        "platform": platform.platform(),
        "logical_cpus": os.process_cpu_count(),
        "parameters": dict(groups=groups, rounds=rounds, workers=workers, pending=pending),
        "cases": cases,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--groups", type=_positive_int, default=5000)
    parser.add_argument("--users", type=_positive_int, nargs="+", default=[1, 4, 8, 16])
    parser.add_argument("--rounds", type=_positive_int, default=10)
    parser.add_argument("--workers", type=_positive_int, default=4)
    parser.add_argument("--pending", type=int, default=8)
    args = parser.parse_args()
    if args.pending < 0:
        parser.error("--pending must be nonnegative")
    print(json.dumps(benchmark(**vars(args)), indent=2))


if __name__ == "__main__":
    main()
