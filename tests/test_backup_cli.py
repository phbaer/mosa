"""The command line: python -m mosa.backup."""

import json
import os
import subprocess
import sys

from mosa.backup.__main__ import main
from tests.backup_instance import backup_instance as instance  # noqa: F401 (pytest fixture)
from tests.backup_instance import configure_instance
from tests.dump_helpers import FIXTURE_V1, build_dump, pack_tree


def test_export_verify_inspect(instance, capsys):
    assert main(["export", "--label", "site"]) == 0
    out, err = capsys.readouterr()
    path = out.strip()
    assert os.path.basename(path).startswith("site-")
    assert "payload_raw" in err
    assert main(["verify", path]) == 0
    out, err = capsys.readouterr()
    assert out.startswith("OK: dump ")
    assert main(["inspect", path, "--json"]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["records"]["assessment"] == 7
    assert main(["inspect", path]) == 0
    assert "Contains credentials: no" in capsys.readouterr().out


def test_export_with_tokens_warns(instance, capsys, tmp_path):
    target = tmp_path / "out" / "x.zip"
    assert main(["export", "--out", str(target), "--include-access-tokens"]) == 0
    _out, err = capsys.readouterr()
    assert "access-token digests" in err
    assert target.exists() and (tmp_path / "out" / "x.zip.sha256").exists()


def test_refusals_exit_with_1(instance, capsys, tmp_path):
    (instance.dt_cache / ".mosa-restore-1.json").write_text("{}")
    assert main(["export"]) == 1
    assert "E6" in capsys.readouterr().err
    broken = build_dump(
        tmp_path / "broken.zip",
        change_manifest=lambda m: m["cut_point"]["sequences"].update(assessment_revisions=0),
    )
    assert main(["verify", str(broken)]) == 1
    assert "R6" in capsys.readouterr().err
    assert main(["audit-evidence", str(broken)]) == 1
    out, err = capsys.readouterr()
    assert not out and "R6" in err
    (tmp_path / "junk.zip").write_bytes(b"junk")
    assert main(["inspect", str(tmp_path / "junk.zip")]) == 1
    assert main(["verify", str(tmp_path / "missing.zip")]) == 1


def test_usage_errors_exit_with_2(capsys):
    assert main([]) == 2
    assert main(["export", "--out", "a", "--dir", "b"]) == 2
    assert main(["frobnicate"]) == 2


def test_module_entry_point(tmp_path):
    path = pack_tree(FIXTURE_V1, tmp_path / "fixture.zip")
    completed = subprocess.run(
        [sys.executable, "-m", "mosa.backup", "verify", str(path)],
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 0, completed.stderr
    assert "OK" in completed.stdout


def test_restore_and_recover_commands(instance, capsys, tmp_path, monkeypatch):
    assert main(["export", "--include-access-tokens"]) == 0
    path = capsys.readouterr().out.strip()
    configure_instance(monkeypatch, tmp_path / "target")
    assert main(["restore", path, "--dry-run"]) == 1
    out, err = capsys.readouterr()
    assert "Dry run" in out and "T7" in err
    assert main(["restore", path, "--new-instance"]) == 0
    out, _err = capsys.readouterr()
    assert "Restored dump" in out and "MOSA_SESSION_SECRET_KEY" in out
    assert main(["recover", "--resume"]) == 1
    assert "T2" in capsys.readouterr().err
    assert main(["recover"]) == 2
    assert main(["verify", path, "--deep"]) == 0
    assert "read back identically" in capsys.readouterr().out


def test_audit_evidence_distinguishes_gaps_removals_and_pending_work(instance, capsys):
    from mosa.backup.export import export_dump
    from mosa.code_evidence_services import CodeEvidenceStore
    from tests.backup_instance import P1

    key = (P1, "c1", "v1")
    finding = ":".join(key)
    store = CodeEvidenceStore(path_provider=lambda: instance.code_analysis_results)
    evidence = store.list_for_vulnerability("Imaging Suite", ["CVE-2026-0001"])[0]["evidence_id"]
    outbox = instance.outbox()
    payload = dict(project_uuid=P1, component_uuid="c1", vulnerability_uuid="v1",
                   state="IN_TRIAGE", details="Private rationale", suppressed=False)
    outbox.enqueue_many([payload], author="alice", origin="individual-assessment")
    outbox.enqueue_many([payload], author="alice", origin="individual-assessment", replace=True,
                        evidence={key: {"finding_uuid": finding, "selections": {"Core": None}}})
    for team, revision, selected in [("Core", 1, True), ("Other", 1, True), ("Other", 2, False),
                                     ("Third", 2, True), ("Core", 99, True)]:
        store.record_application(evidence_id=evidence, finding_uuid=finding, team=team,
                                 assessment_revision=revision, selected=selected, status="applied",
                                 applied_by="alice")
    path = export_dump().path
    capsys.readouterr()
    assert main(["audit-evidence", str(path)]) == 0
    output = capsys.readouterr().out
    assert "Private rationale" not in output and "alice" not in output
    report = json.loads(output)
    assert report["unversioned_links"] == 1
    assert report["completeness"] == "unverified"
    assert sorted((item["reason"], item["revision"], item.get("team")) for item in report["issues"]) == [
        ("pending", 3, None), ("possible_gap", 2, "Core"), ("unmatched_revision", 99, "Core"),
    ]
    assert main(["check-instance"]) == 0
    check = json.loads(capsys.readouterr().out)
    assert check["integrity"] == "passed"
    assert check["evidence"]["issues"] == report["issues"]
    assert check["evidence"]["counts"] == {"pending": 1, "possible_gap": 1, "unmatched_revision": 1}
    assert main(["inventory"]) == 0
    inventory = json.loads(capsys.readouterr().out)
    assert inventory["check"] == check
    assert os.path.basename(path) in inventory["files"]
