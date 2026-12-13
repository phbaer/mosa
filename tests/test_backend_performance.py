"""Backend review fixtures. Timings are recorded; CI gates on bounded work."""
from statistics import median
from time import perf_counter

import pytest


@pytest.fixture
def measure(record_testsuite_property):
    def run(name, operation):
        operation()  # Warm caches once before sampling.
        samples = []
        for _ in range(3):
            start = perf_counter()
            result = operation()
            samples.append(1000 * (perf_counter() - start))
        record_testsuite_property(f"backend_perf.{name}.median_ms", round(median(samples), 3))
        return result

    return run


@pytest.fixture
def queue(make_cache_manager, tmp_path):
    manager = make_cache_manager(base_path=str(tmp_path / "benchmark"))
    manager._save_project_cache(manager._projects_path(), [{"uuid": "queued-project"}])
    manager.assessment_outbox.enqueue_many([
        {
            "project_uuid": "queued-project",
            "component_uuid": str(i),
            "vulnerability_uuid": "v",
            "state": "IN_TRIAGE",
            "details": "x" * 3000,
        }
        for i in range(500)
    ])
    return manager


def test_project_overlay_with_unrelated_exports(queue, measure, monkeypatch):
    findings = [{"component": {"uuid": str(i)}, "vulnerability": {"uuid": "v"}} for i in range(5000)]

    def reject_queue_scan():
        pytest.fail("Overlaying findings enumerated the unrelated pending queue")

    monkeypatch.setattr(queue.assessment_outbox, "list_pending", reject_queue_scan)
    overlaid = measure("overlay_5000", lambda: queue._overlay_local_analysis("other-project", findings))
    assert len(overlaid) == 5000
    assert all("analysis" not in row for row in overlaid)


def test_export_list_and_indexed_preview(queue, measure, monkeypatch):
    outbox = queue.assessment_outbox
    entries = measure("queue_500", lambda: queue.list_export_queue(include_texts=False))
    assert len(entries) == 500
    assert all("analysisDetails" not in row["local"] for row in entries)

    target = entries[-1]["update_id"]

    def preview():
        return outbox.pending_export_rows(include_texts=True, update_id=target)

    [row] = measure("single_preview", preview)
    assert row["update_id"] == target
    assert row["local"]["analysisDetails"] == "x" * 3000

    # A primary-key lookup needs far fewer VM instructions than a scan of 500 rows.
    connect = outbox._connect

    def bounded_connection():
        connection = connect()
        connection.set_progress_handler(lambda: 1, 1000)
        return connection

    monkeypatch.setattr(outbox, "_connect", bounded_connection)
    assert preview() == [row]
    assert list(outbox.export_selection({target})) == [target]
    [pending] = outbox.list_pending(update_ids={target})
    assert pending["id"] == target


def test_finding_labels_in_large_project(make_cache_manager, tmp_path, measure):
    store = make_cache_manager(base_path=str(tmp_path / "benchmark")).store
    connection = store._connection()
    with connection:
        connection.executemany(
            """INSERT INTO source_findings
               (project_uuid, position, component_uuid, vulnerability_uuid, vuln_id, payload_json)
               VALUES ('p', ?, ?, 'v', 'CVE-example', '{}')""",
            ((i, str(i)) for i in range(50000)),
        )
    keys = [("p", str(i), "v") for i in range(0, 50000, 5000)]
    labels = measure("ten_labels_in_50000", lambda: store.describe_findings(keys))
    assert set(labels) == set(keys)
    assert all(row["vuln_id"] == "CVE-example" for row in labels.values())

    # Allow generous per-key lookup work, while rejecting a project-wide scan.
    connection.set_progress_handler(lambda: 1, 5000)
    try:
        assert store.describe_findings(keys) == labels
    finally:
        connection.set_progress_handler(None, 0)
