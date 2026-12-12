from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_compose_nginx_uses_configured_mosa_context_path():
    compose = (ROOT / "compose.yml").read_text()
    template = (ROOT / "nginx.conf.template").read_text()

    assert "MOSA_CONTEXT_PATH: ${MOSA_CONTEXT_PATH:-/mosa}" in compose
    assert '"127.0.0.1:${MOSA_HTTP_PORT:-80}:80"' in compose
    assert "./nginx.conf:" not in compose
    assert "./nginx.conf.template:/etc/nginx/templates/default.conf.template:ro" in compose
    assert "location ${MOSA_CONTEXT_PATH}/" in template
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
    assert (
        "location ~ ^${MOSA_CONTEXT_PATH}/api/"
        "(events|tasks/[^/]+/events|project-archives/tasks/[^/]+/events)$"
    ) in template
    assert "proxy_buffering off;" in template
    assert "add_header X-Accel-Buffering no always;" in template


def test_nginx_streams_every_event_endpoint_but_not_the_poll():
    import re

    template = (ROOT / "nginx.conf.template").read_text()
    match = re.search(r"location ~ (\^\$\{MOSA_CONTEXT_PATH\}\S+) \{", template)
    assert match is not None
    pattern = re.compile(match.group(1).replace("${MOSA_CONTEXT_PATH}", "/mosa"))

    assert pattern.match("/mosa/api/events")
    assert pattern.match("/mosa/api/tasks/abc/events")
    assert pattern.match("/mosa/api/project-archives/tasks/abc/events")
    assert not pattern.match("/mosa/api/events/poll")
    assert not pattern.match("/mosa/api/tasks/abc/groups")
