import re
from pathlib import Path

import pytest

from mosa.code_evidence_services import MAX_ATTACHMENT_BYTES
from mosa.sbom_assembly import DEFAULT_LIMITS
from mosa.settings_routes import MAX_SETTINGS_BYTES
from mosa.team_assessment_restore_services import TEAM_RESTORE_MAX_UPLOAD_BYTES

ROOT = Path(__file__).resolve().parents[1]


def test_compose_nginx_uses_configured_mosa_context_path():
    compose = (ROOT / "compose.yml").read_text()
    template = (ROOT / "nginx.conf.template").read_text()

    assert "MOSA_CONTEXT_PATH: ${MOSA_CONTEXT_PATH:-/mosa}" in compose
    assert '"127.0.0.1:${MOSA_HTTP_PORT:-80}:80"' in compose
    assert "./nginx.conf:" not in compose
    assert "./nginx.conf.template:/etc/nginx/templates/default.conf.template:ro" in compose
    assert "location /mosa/" not in template


def test_compose_connects_to_external_dependency_track():
    compose = (ROOT / "compose.yml").read_text()
    template = (ROOT / "nginx.conf.template").read_text()
    assert "${MOSA_DT_API_URL:-${DEPENDENCY_TRACK_URL:-}}" in compose
    assert "dependencytrack/" not in compose
    assert "postgres-data" not in compose
    assert "dependency_track_" not in template


def test_nginx_reuses_upstreams_compresses_json_and_preserves_event_streaming():
    template = (ROOT / "nginx.conf.template").read_text()

    assert "upstream mosa_backend" in template
    assert "keepalive 64;" in template
    assert "proxy_http_version 1.1;" in template
    assert 'proxy_set_header Connection "";' in template
    assert "gzip_types application/json" in template
    assert "proxy_buffering off;" in template
    assert "add_header X-Accel-Buffering no always;" in template


def test_nginx_streams_every_event_endpoint_but_not_the_poll():
    template = (ROOT / "nginx.conf.template").read_text()
    match = re.search(r"location ~ (\S*events\S*) \{", template)
    assert match is not None
    pattern = re.compile(match.group(1))

    assert pattern.search("/mosa/api/events")
    assert pattern.search("/api/tasks/abc/events")
    assert pattern.search("/mosa/api/project-archives/tasks/abc/events")
    assert not pattern.search("/mosa/api/events/poll")
    assert not pattern.search("/mosa/api/tasks/abc/groups")


def _route(context_path, uri):
    """What the template's map answers: nginx takes the first matching regex."""
    template = (ROOT / "nginx.conf.template").read_text()
    body = re.search(r"map \"\$\{MOSA_CONTEXT_PATH\} \$uri\" \$mosa_route \{(.*?)\n\}", template, re.S)
    assert body is not None
    for pattern, value in re.findall(r'"~(.+?)"\s+(\w+);', body.group(1)):
        if re.search(pattern, f"{context_path} {uri}"):
            return value
    return "outside"


@pytest.mark.parametrize("context_path,uri,route", [
    ("/mosa", "/mosa/", "inside"),
    ("/mosa", "/mosa/project/a b", "inside"),
    ("/mosa", "/", "enter"),
    ("/mosa", "/mosa", "enter"),
    ("/mosa", "/mosaic", "outside"),
    ("/mosa", "/api/events", "outside"),
    ("/a/b", "/a/b/x", "inside"),
    ("/a/b", "/a", "outside"),
    ("/", "/", "inside"),
    ("/", "/api/events", "inside"),
])
def test_nginx_serves_only_the_context_path_which_may_be_the_root(context_path, uri, route):
    assert _route(context_path, uri) == route


def _bytes(value):
    return int(value[:-1]) * 1024 ** {"m": 2, "g": 3}[value[-1]]


def test_nginx_lets_every_upload_through_that_mosa_accepts():
    template = (ROOT / "nginx.conf.template").read_text()
    general, archives, exports = map(_bytes, re.findall(r"client_max_body_size (\w+);", template))
    assert general > max(DEFAULT_LIMITS["max_bytes"], MAX_ATTACHMENT_BYTES, MAX_SETTINGS_BYTES)
    assert exports > TEAM_RESTORE_MAX_UPLOAD_BYTES
    assert archives > exports
    assert "absolute_redirect off;" in template


def test_the_environment_template_sets_nothing_that_mosa_ignores():
    read = set()
    for source in [*(ROOT / "mosa").rglob("*.py"), ROOT / "start.sh", ROOT / "compose.yml",
                   *(ROOT / "scripts/archive-publisher").iterdir()]:
        read.update(re.findall(r"[A-Z][A-Z0-9]*_[A-Z0-9_]+", source.read_text()))
    template = (ROOT / ".env.dist").read_text()
    names = set(re.findall(r"^#? ?([A-Z][A-Z0-9_]+)=", template, re.M))
    assert names and names <= read
    # The image knows its own build.
    assert "MOSA_BUILD_COMMIT" not in names


def test_no_live_settings_are_tracked():
    ignored = (ROOT / ".gitignore").read_text().splitlines()
    assert "/data/user_roles.json" in ignored
    assert "/data/team_mapping.json" in ignored
