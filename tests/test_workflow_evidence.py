"""Known-answer challenges for the evidence reader, independent of application behavior."""
import xml.etree.ElementTree as ET

from scripts import validate_workflows as runner


def test_reader_rejects_missing_duplicate_skipped_and_failed_cases(monkeypatch):
    monkeypatch.setattr(runner, "BROWSERS", ("chromium",))
    nodes = [("W", "approval", "conflict")]
    case = '<testcase classname="tests.test_approval" name="test_conflict">{}</testcase>'
    browser = {"projectName": "chromium", "expectedStatus": "passed", "results": [{"status": "passed"}]}

    def outcomes(xml, tests):
        report = {"suites": [{"specs": [{"title": "review", "tests": tests}]}]}
        rows = runner.assess_reports(nodes, ET.fromstring(f"<testsuite>{xml}</testsuite>"), report, {"W": "review"})
        return [row[-1] for row in rows]

    good = case.format("")
    assert outcomes(good, [browser]) == [True, True]
    for xml in ("", good * 2, case.format("<failure/>"), case.format("<error/>"), case.format("<skipped/>")):
        assert outcomes(xml, [browser]) == [False, True]
    for tests in ([], [browser, browser], [dict(browser, projectName="other")],
                  [dict(browser, results=[{"status": "failed"}])],
                  [dict(browser, results=[{"status": "skipped"}])],
                  [dict(browser, results=[{"status": "failed"}, {"status": "passed"}])]):
        assert outcomes(good, tests) == [True, False]


def test_focused_plan_requires_only_the_selected_workflows_evidence():
    assert runner.workflow_plan(None) == (runner.BACKEND, runner.UI)
    backend, browser = runner.workflow_plan("W3")
    assert set(backend) == set(browser) == {"W3"}
    missing = runner.assess_reports([], ET.fromstring("<testsuite/>"), {}, browser)
    assert [row[1] for row in missing] == list(runner.BROWSERS)
    assert all(not row[-1] for row in missing)
    assert runner.workflow_plan("W1") == ({"W1": runner.BACKEND["W1"]}, {})
