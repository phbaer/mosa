"""Run the device-review workflow checks against isolated fixtures. See docs/validation.md."""
import argparse
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WEB_INPUTS = (
    "frontend/src", "frontend/public", "frontend/scripts", "frontend/e2e",
    "frontend/index.html", "frontend/package*.json", "frontend/*.ts",
    "frontend/*.config.js", "frontend/tsconfig*.json", "data/mosa-favicon.svg",
    "data/melo-mascot.svg", "docs/images/mosa-ecosystem.svg",
    "mosa/resources/ssvc", "mosa/resources/theme.css",
)
BROWSERS = ("chromium", "firefox", "webkit")

# Workflow identifiers correspond to the acceptance criteria in docs/validation.md.
BACKEND = {
    "W1": ["source_sync::a_watched_product_is_imported_first_then_the_backfill",
           "dt_cache::a_finding_that_disappears_and_returns_keeps_its_assessment"],
    "W2": ["assessment_use_cases::an_analysts_save_always_waits_for_review[fields]",
           "assessment_use_cases::an_analysts_save_always_waits_for_review[replace]",
           "assessment_use_cases::analyst_cannot_change_other_team_evidence_associations",
           "assessment_use_cases::evidence_selection_survives_rationale_edits_and_deselection_is_revisioned",
           "assessment_use_cases::failed_evidence_write_reports_the_committed_revision",
           "assessment_use_cases::replay_after_lost_ack_keeps_the_original_evidence_link",
           "code_evidence_routes::evidence_attachment_routes_authorization_and_downloads",
           "code_evidence_services::attachment_versions_package_integrity_and_archive_round_trip",
           "code_evidence_services::package_reads_one_snapshot_during_a_concurrent_upload"],
    "W3": ["api::reviewer_can_return_team_assessment_from_its_grouped_view",
           "api::assessment_changes_review_api_uses_the_complete_task_group",
           "assessment_use_cases::only_a_reviewer_can_approve",
           "assessment_use_cases::approval_of_an_incomplete_vulnerability_is_refused",
           "assessment_use_cases::changes_request_preserves_verdict_and_blocks_forced_approval",
           "assessment_use_cases::explicit_resubmit_checks_scope_and_displayed_revisions"],
    "W4": ["main_assessment::a_stale_save_of_a_dependency_track_shaped_finding_is_rejected",
           "assessment_use_cases::stale_revision_is_a_conflict",
           "assessment_use_cases::a_save_without_a_view_fails_when_another_save_lands_first[missing-revision]",
           "assessment_use_cases::approval_revision_guard_covers_an_unwritten_sibling",
           "assessment_outbox_services::a_read_that_started_before_a_local_change_cannot_undo_it"],
    "W5": ["api::explicit_approval_records_reviewer_and_time_through_the_http_api",
           "assessment_use_cases::nonapproval_metadata_save_preserves_recorded_review_but_content_edit_invalidates_it[ANALYST]",
           "assessment_use_cases::nonapproval_metadata_save_preserves_recorded_review_but_content_edit_invalidates_it[REVIEWER]",
           "export::vdr_carries_the_local_assessments_not_yet_exported"],
    "W6": ["export::reviewer_exports_a_chosen_change_then_the_rest",
           "export::failed_exports_are_reported_with_their_error",
           "export::manual_export_retries_immediately_despite_backoff"],
    "W7": ["auth::logout_ends_every_session_of_the_user",
           "backup_restore::round_trip_gives_identical_records",
           "backup_restore::supporting_files_and_team_revision_links_survive_dump_restore",
           "backup_restore::a_restore_ends_restored_sessions_and_revives_no_revoked_one"],
}
UI = {
    "W2": "uploads a supporting file and downloads it from the evidence reader",
    "W3": "returns a team assessment for changes and waits for resubmission",
    "W4": "a concurrent assessment change rejects approval without offering a forced retry",
    "W5": "assessment history names previous approvers and withdrawal causes",
}


def capture(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True).strip()


def source_digest():
    # Include local fixes in the fingerprint without copying source or configuration.
    paths = capture("git", "ls-files", "-co", "--exclude-standard", "-z", "--",
                    "mosa", "tests", *WEB_INPUTS, "uv.lock", "pyproject.toml",
                    "scripts/validate_workflows.py", "docs/validation.md")
    digest = hashlib.sha256()
    for name in sorted(set(paths.split("\0")) - {""}):
        path = ROOT / name
        if path.is_file():
            digest.update(name.encode() + b"\0" + hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def browser_tests(suite):
    for spec in suite.get("specs", []):
        for test in spec["tests"]:
            yield spec["title"], test
    for child in suite.get("suites", []):
        yield from browser_tests(child)


def workflow_plan(workflow):
    backend = BACKEND if workflow is None else {workflow: BACKEND[workflow]}
    browser = {key: title for key, title in UI.items() if key in backend}
    return backend, browser


def assess_reports(nodes, xml, report, browser_plan):
    """Match every planned case exactly once. A missing result never implies success."""
    results = []
    cases = list(xml.iter("testcase"))
    for key, module, name in nodes:
        matches = [c for c in cases if c.get("classname", "").split(".")[-1] == f"test_{module}"
                   and c.get("name") == f"test_{name}"]
        passed = len(matches) == 1 and not any(
            matches[0].find(tag) is not None for tag in ("failure", "error", "skipped")
        )
        results.append((key, module, name, passed))
    checks = list(browser_tests(report))
    for key, title in browser_plan.items():
        for browser in BROWSERS:
            matches = [t for label, t in checks if label == title and t["projectName"] == browser]
            passed = (len(matches) == 1 and matches[0]["expectedStatus"] == "passed"
                      and [r["status"] for r in matches[0]["results"]] == ["passed"])
            results.append((key, browser, title, passed))
    return results


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--docker", action="store_true", help="Run the browser checks in the cached CI image")
    cli.add_argument("--workflow", choices=BACKEND, help="Run one workflow only (default: all)")
    args = cli.parse_args()
    backend, browser = workflow_plan(args.workflow)
    scope = f"{args.workflow} only" if args.workflow else "all workflows"
    os.umask(0o077)
    started = datetime.now(UTC)
    out = ROOT / "test-results" / started.strftime("workflows-%Y%m%dT%H%M%S.%fZ")
    out.mkdir(parents=True)
    print(out, flush=True)
    metadata = {
        "started_utc": started.isoformat(), "commit": capture("git", "rev-parse", "HEAD"),
        "dirty": bool(capture("git", "status", "--porcelain")), "source_sha256": source_digest(),
        "python": sys.version, "platform": platform.platform(), "scope": scope,
        "backend": backend, "browser": browser, "commands": [],
    }
    problems = []
    results = []

    def run(name, command, cwd, **env):
        metadata["commands"].append(command)
        with (out / f"{name}.log").open("w") as log:
            result = subprocess.run(command, cwd=cwd, env={**os.environ, **env},
                                    stdout=log, stderr=subprocess.STDOUT)
        if result.returncode:
            problems.append(f"{name} exited with {result.returncode}")

    nodes = [(key, *case.split("::")) for key, cases in backend.items() for case in cases]
    xml = out / "backend.xml"

    def run_browser():
        metadata["node"] = capture("node", "--version")
        metadata["playwright"] = capture("frontend/node_modules/.bin/playwright", "--version")
        browser_out = out / "browser"
        browser_out.mkdir()
        ui = browser_out / "browser.json"
        destination = Path("/evidence") if args.docker else browser_out
        command = ["npm", "run", "test:ui", "--", "code-evidence.spec.ts", "lifecycle-approval.spec.ts",
                   "--grep", "|".join(map(re.escape, browser.values())), "--retries=0", "--reporter=json",
                   "--output", str(destination / "artifacts")]
        env = {"PLAYWRIGHT_JSON_OUTPUT_NAME": str(destination / ui.name),
               "MOSA_E2E_PORT": os.getenv("MOSA_E2E_PORT", "5197")}
        if args.docker:
            version = metadata["playwright"].split()[-1]
            tag = f"mcr.microsoft.com/playwright:v{version}-noble"
            image = capture("docker", "image", "inspect", tag, "--format", "{{.Id}}")
            metadata["browser_image"] = {"tag": tag, "id": image}
            mounts = []
            for pattern in (*WEB_INPUTS, "frontend/node_modules"):
                for path in ROOT.glob(pattern):
                    mounts.extend(["-v", f"{path}:/inputs/{path.relative_to(ROOT)}:ro"])
            # Copy the allowlisted inputs inside the disposable container so Vite
            # can write its caches. No checkout secrets or live database mounted.
            command = ["docker", "run", "--rm", "--network=none", "--shm-size=1g",
                       "--user", f"{os.getuid()}:{os.getgid()}", "-e", "HOME=/tmp",
                       "-e", "MOSA_E2E_PORT", "-e", "PLAYWRIGHT_JSON_OUTPUT_NAME",
                       *mounts, "-v", f"{browser_out}:/evidence", image, "sh", "-ec",
                       'cp -R /inputs /tmp/work && cd /tmp/work/frontend && node -v && exec "$@"',
                       "sh", *command]
        run("browser", command, ROOT / "frontend", **env)
        return json.loads(ui.read_text())

    try:
        run("backend", [sys.executable, "-m", "pytest", "-q", "--tb=short", f"--junitxml={xml}",
                        *(f"tests/test_{module}.py::test_{name}" for _, module, name in nodes)], ROOT)
        report = run_browser() if browser else {}
        results = assess_reports(nodes, ET.parse(xml), report, browser)
        if source_digest() != metadata["source_sha256"]:
            problems.append("Source changed during execution")
    except (OSError, KeyError, ValueError, TypeError, ET.ParseError, subprocess.CalledProcessError) as error:
        problems.append(f"Incomplete evidence ({type(error).__name__}). Check the logs.")
    ok = not problems and bool(results) and all(row[-1] for row in results)
    metadata.update(finished_utc=datetime.now(UTC).isoformat(), passed=ok, problems=problems)
    (out / "run.json").write_text(json.dumps(metadata, indent=2) + "\n")
    status = "PASS" if ok else "FAIL OR INCOMPLETE"
    lines = [f"# Workflow checks — {scope} — {status}", "", "Engineering fixtures only. Site acceptance is pending.",
             "", *problems, "", "| Workflow | Suite | Check | Result |", "|---|---|---|---|"]
    for key, suite, check, passed in sorted(results):
        lines.append(f"| {key} | {suite} | {check} | {'PASS' if passed else 'CHECK'} |")
    (out / "summary.md").write_text("\n".join(lines) + "\n")
    files = sorted(p for p in out.rglob("*") if p.is_file())
    (out / "SHA256SUMS").write_text("".join(
        f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(out)}\n" for p in files))
    print(f"{scope}: {status}", *problems, sep="\n")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
