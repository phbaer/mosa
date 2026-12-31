"""mosa-upload against the real upload route, and the script that starts it in
the workflow action. The program has its own tests in cli/mosa-upload; these
need a build of it: MOSA_UPLOAD_BINARY=<file> (CI job build-cli)."""

import functools
import hashlib
import json
import os
import re
import shutil
import subprocess
import threading
import time
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import uvicorn
from fastapi import FastAPI

from mosa.access_token_services import AccessTokenStore, sbom_upload_scope
from mosa.direct_project_routes import create_direct_project_router
from mosa.sbom_upload_services import SbomUploadStore

ROOT = Path(__file__).resolve().parents[1]
ACTION = ROOT / "actions" / "upload-sbom"
BINARY = os.environ.get("MOSA_UPLOAD_BINARY", "")
needs_binary = pytest.mark.skipif(not BINARY, reason="MOSA_UPLOAD_BINARY names no build of mosa-upload")


def test_no_input_becomes_part_of_a_script_of_the_action():
    """An expression in a script would run a branch or tag name as shell code."""
    text = (ACTION / "action.yml").read_text()
    scripts = re.findall(r"^\s+run: (.*)$", text, re.M)
    assert len(scripts) == 2 and not any("${{" in script or script == "|" for script in scripts)


@pytest.fixture
def mosa(tmp_path):
    """The real upload route with one token for every version of the root "shop"."""
    uploads = SbomUploadStore(str(tmp_path / "mosa.sqlite"))
    uploads.create_direct_project("Shop API", created_by="admin")
    tokens = AccessTokenStore(str(tmp_path / "tokens.sqlite"))
    _record, plain = tokens.create(
        username="ci-shop", name="ci", scopes=[sbom_upload_scope("Shop API", "shop", any_version=True)],
    )

    async def authenticate(value):
        return tokens.verify(value)

    async def no_remote():
        return set()

    app = FastAPI()
    app.include_router(create_direct_project_router(
        store=uploads, get_session_user=lambda: "x", get_current_user=lambda: "x",
        authenticate_token=authenticate, is_sysadmin=lambda user: False, remote_project_names=no_remote,
        can_manage=lambda user: False, is_automation_user=lambda user: user == "ci-shop", max_bytes=1024 * 1024,
    ), prefix="/api")
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=0, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 15
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.02)
    assert server.started
    port = server.servers[0].sockets[0].getsockname()[1]
    yield {
        **{key: value for key, value in os.environ.items() if not key.startswith(("MOSA_", "GITHUB_"))},
        "MOSA_URL": f"http://127.0.0.1:{port}", "MOSA_PROJECT": "Shop API", "MOSA_VERSION": "1",
        "MOSA_UPLOAD_TOKEN": plain, "NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1",
    }
    server.should_exit = True
    thread.join(timeout=15)


def _bom(path, version="1", name="shop"):
    path.write_text(json.dumps({
        "bomFormat": "CycloneDX", "specVersion": "1.6", "components": [],
        "metadata": {"component": {"type": "application", "name": name, "version": version}},
    }))
    return str(path)


def _run(command, env, cwd):
    return subprocess.run(command, env=env, cwd=cwd, capture_output=True, text=True, timeout=60)


@needs_binary
def test_one_token_uploads_two_releases_to_the_real_route(mosa, tmp_path):
    answers = []
    for release in ("1.4.0", "1.5.0", "1.5.0"):
        done = _run([BINARY, _bom(tmp_path / "bom.json", release), "--version", release, "--json"], mosa, tmp_path)
        assert done.returncode == 0, done.stderr
        answers.append(json.loads(done.stdout))
    assert [answer["key"] for answer in answers] == ["shop@1.4.0", "shop@1.5.0", "shop@1.5.0"]
    assert answers[1]["upload_id"] == answers[2]["upload_id"]
    refused = _run([BINARY, _bom(tmp_path / "web.json", name="web")], mosa, tmp_path)
    assert refused.returncode == 1 and "may not upload SBOMs for the root web@1" in refused.stderr


@pytest.fixture
def action(mosa, tmp_path):
    """The environment of the action, with a release server that holds the build."""
    version = re.search(r'^version = "(.+)"$', (ROOT / "pyproject.toml").read_text(), re.M)[1]
    release = tmp_path / "releases" / f"v{version}"
    release.mkdir(parents=True)
    names = ["mosa-upload_linux_amd64", "mosa-upload_linux_arm64"]
    for name in names:
        shutil.copy(BINARY, release / name)
    digest = hashlib.sha256(Path(BINARY).read_bytes()).hexdigest()
    (release / "SHA256SUMS").write_text("".join(f"{digest}  {name}\n" for name in names))

    class Quiet(SimpleHTTPRequestHandler):
        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=str(tmp_path / "releases")))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    _bom(tmp_path / "my app.cdx.json")
    yield {
        **mosa, "GITHUB_ACTION_PATH": str(ACTION), "GITHUB_OUTPUT": str(tmp_path / "output"),
        "MOSA_ACTION_OUTPUT": "true", "MOSA_FILES": "*.cdx.json\n", "MOSA_UPLOAD_SHA256": "",
        "MOSA_UPLOAD_DOWNLOADS": f"http://127.0.0.1:{server.server_port}/",
    }
    server.shutdown()
    server.server_close()


@needs_binary
def test_the_action_fetches_checks_and_runs_the_program(action, tmp_path):
    done = _run(["sh", str(ACTION / "run.sh")], action, tmp_path)
    assert done.returncode == 0, done.stdout + done.stderr
    output = (tmp_path / "output").read_text()
    assert output.startswith("result=stored\nuploads<<END_OF_UPLOADS\n{") and '"key":"shop@1"' in output
    _bom(tmp_path / "web.cdx.json", name="web")
    assert _run(["sh", str(ACTION / "run.sh")], action, tmp_path).returncode == 1


@needs_binary
@pytest.mark.parametrize("change, reason", [
    ({"MOSA_UPLOAD_SHA256": "0" * 64}, "has the SHA-256"),
    ({"MOSA_UPLOAD_DOWNLOADS": "http://127.0.0.1:1"}, "cannot be downloaded"),
])
def test_the_action_does_not_run_a_program_it_cannot_check(action, tmp_path, change, reason):
    done = _run(["sh", str(ACTION / "run.sh")], {**action, **change}, tmp_path)
    assert done.returncode == 2 and reason in done.stdout
    assert not (tmp_path / "output").exists()
