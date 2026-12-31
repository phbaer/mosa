import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_compose_defaults_to_fail_closed_free_threaded_image():
    compose = (ROOT / "compose.yml").read_text(encoding="utf-8")

    assert "dockerfile: Dockerfile.free-threaded" in compose
    assert 'MOSA_REQUIRE_FREE_THREADED: "true"' in compose


def test_compose_gil_override_is_an_explicit_fallback():
    override = (ROOT / "compose.gil.yml").read_text(encoding="utf-8")

    assert "dockerfile: Dockerfile" in override
    assert 'MOSA_REQUIRE_FREE_THREADED: "false"' in override


def test_pipeline_publishes_only_the_free_threaded_mosa_image():
    workflow = (ROOT / ".github/workflows/build-publish.yml").read_text(
        encoding="utf-8"
    )

    assert "Build mosa (free-threaded)" in workflow
    assert "--file Dockerfile.free-threaded" in workflow
    assert workflow.count("buildah build") == 1
    assert "--file Dockerfile " not in workflow
    assert "-freethreaded" not in workflow
    assert "-gil" not in workflow


def test_webkit_skips_pull_requests_and_gates_the_version_tag():
    workflow = (ROOT / ".github/workflows/build-publish.yml").read_text(
        encoding="utf-8"
    )

    def job(name):
        return re.search(rf"^  {name}:\n(.*?)(?=^  \S|\Z)", workflow, re.M | re.S)[1]

    assert "--project=webkit" not in job("test-e2e")
    webkit = job("test-e2e-webkit")
    assert webkit.count("--project=webkit") == 4
    assert "github.event_name != 'pull_request'" in webkit
    assert "needs: [test-backend, test-frontend, test-e2e, test-e2e-webkit, build-cli]" in job("check-version")
    # The nightly run is on main, which would otherwise publish images.
    assert "github.event_name != 'schedule'" in job("build-image")
    assert "github.event_name != 'schedule'" in job("build-push-images")


def test_no_job_runs_repository_code_next_to_a_secret():
    workflow = (ROOT / ".github/workflows/build-publish.yml").read_text(encoding="utf-8")
    jobs = dict(re.findall(r"^  ([\w-]+):\n(    .*?)(?=^  \S|\Z)", workflow, re.M | re.S))
    assert {"build-image", "build-push-images", "release"} <= set(jobs)

    with_secrets = {name for name, text in jobs.items() if "secrets." in text}
    assert with_secrets == {"create-tag", "build-push-images", "release", "delete-pr-images"}
    assert "actions/checkout" not in jobs["build-push-images"]
    for name, text in jobs.items():
        if name != "create-tag":
            assert text.count("actions/checkout@") == text.count("persist-credentials: false"), name
    # Text of others, such as commit subjects, must not become part of a script.
    assert "outputs.NOTES" not in workflow


def test_image_publication_waits_for_all_test_suites_and_avoids_redundant_setup():
    workflow = (ROOT / ".github/workflows/build-publish.yml").read_text(
        encoding="utf-8"
    )

    assert "needs: [test-backend, test-frontend, test-e2e]" in workflow
    assert workflow.count("uses: actions/setup-node@") == 5
    assert workflow.count("node-version: 26") == 5
    assert "docker/setup-qemu-action" not in workflow
    assert "docker-buildx-plugin" not in workflow
    assert "docker-compose-plugin" not in workflow
    assert "uv add --dev cyclonedx-bom" not in workflow
    assert "npm install --save-dev" not in workflow
    assert "cancel-in-progress: ${{ github.event_name == 'pull_request' }}" in workflow
