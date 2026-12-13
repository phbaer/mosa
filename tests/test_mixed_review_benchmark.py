import json

from scripts.benchmark_mixed_review import main


def test_mixed_review_accounts_for_each_operation_and_drains_query_pool(monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", [
        "benchmark", "--groups", "20", "--users", "1", "3",
        "--rounds", "2", "--workers", "1", "--pending", "0",
    ])
    main()
    report = json.loads(capsys.readouterr().out)
    assert [case["users"] for case in report["cases"]] == [1, 3]
    for case in report["cases"]:
        attempts = 2 * case["users"]
        for name, metrics in case["operations"].items():
            assert metrics["completed"] + case["refused"].get(name, 0) == attempts
            if metrics["completed"]:
                assert metrics["p95_ms"] >= metrics["p50_ms"] >= 0
        assert sum(case["completed_searches_by_user"]) == case["operations"]["search"]["completed"]
        pool = case["executor"]
        assert pool["outstanding"] == 0
        assert pool["max_outstanding"] == 1
        assert pool["rejected_total"] == sum(case["refused"].values())
        assert pool["completed_total"] + pool["rejected_total"] == attempts * 2
