import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from mosa.frontend_routes import (
    FrontendRouteDeps,
    _inline_script_json,
    _render_index_html,
    register_frontend_routes,
)


def test_inline_script_json_escapes_script_terminators():
    value = "https://jira.example/create?next=</script>&project=SEC"

    assert _inline_script_json(value) == (
        '"https://jira.example/create?next=\\u003c/script\\u003e'
        '\\u0026project=SEC"'
    )


def test_render_index_html_replaces_frontend_runtime_config(tmp_path):
    index_path = tmp_path / "index.html"
    index_path.write_text(
        "|".join(
            [
                "${MOSA_CONTEXT_PATH}",
                "${MOSA_FRONTEND_URL}",
                "${MOSA_DEV_DISABLE_AUTH}",
                "${MOSA_DEFAULT_PROJECT_FILTER}",
                "${MOSA_CUTOFF_PRESET_DAYS}",
                "'${MOSA_JIRA_CREATE_URL}'",
            ]
        ),
        encoding="utf-8",
    )

    response = _render_index_html(
        str(index_path),
        FrontendRouteDeps(
            frontend_dist_dir=str(tmp_path),
            get_context_path=lambda: "/ctx",
            get_frontend_url=lambda: "https://frontend.example",
            get_dev_disable_auth=lambda: True,
            get_default_project_filter=lambda: "Platform",
            get_cutoff_preset_days=lambda: "5d,10d",
            get_jira_create_url=lambda: "https://jira.example/secure/CreateIssue!default.jspa",
            read_text=lambda path: index_path.read_text(encoding="utf-8"),
        ),
    )

    assert response.body.decode() == (
        '/ctx|https://frontend.example|true|Platform|5d,10d|'
        '"https://jira.example/secure/CreateIssue!default.jspa"'
    )


def test_context_path_frontend_routes_redirect_root_to_context(tmp_path):
    (tmp_path / "index.html").write_text("index", encoding="utf-8")
    app = FastAPI()

    register_frontend_routes(
        app,
        FrontendRouteDeps(
            frontend_dist_dir=str(tmp_path),
            get_context_path=lambda: "/mosa-stage",
            get_frontend_url=lambda: "https://frontend.example",
            get_dev_disable_auth=lambda: False,
            get_default_project_filter=lambda: "",
            get_cutoff_preset_days=lambda: "7d,14d,28d",
            get_jira_create_url=lambda: "",
            read_text=lambda path: (tmp_path / "index.html").read_text(
                encoding="utf-8"
            ),
        ),
    )

    with TestClient(app) as client:
        response = client.get("/", follow_redirects=False)

    assert response.status_code == 200
    assert "/mosa-stage/" in response.text


@pytest.mark.parametrize("context_path", ["", "/mosa"])
def test_only_files_of_the_frontend_folder_are_served(tmp_path, context_path):
    """The route needs no sign-in: no path may reach a file outside dist."""
    dist = tmp_path / "dist"
    (dist / "nested").mkdir(parents=True)
    (dist / "index.html").write_text("index", encoding="utf-8")
    (dist / "nested" / "logo.svg").write_text("logo", encoding="utf-8")
    secret = tmp_path / "secret.txt"
    secret.write_text("secret", encoding="utf-8")
    (tmp_path / "dist-old").mkdir()
    sibling = tmp_path / "dist-old" / "secret.txt"
    sibling.write_text("secret", encoding="utf-8")
    (dist / "link.txt").symlink_to(secret)
    app = FastAPI()
    register_frontend_routes(
        app,
        FrontendRouteDeps(
            frontend_dist_dir=str(dist),
            get_context_path=lambda: context_path,
            get_frontend_url=lambda: "https://frontend.example",
            get_dev_disable_auth=lambda: False,
            get_default_project_filter=lambda: "",
            get_cutoff_preset_days=lambda: "",
            get_jira_create_url=lambda: "",
            read_text=lambda path: (dist / "index.html").read_text(encoding="utf-8"),
        ),
    )

    with TestClient(app) as client:
        # A full URL: a path with two slashes alone would be read as a host.
        base = f"http://testserver{context_path}/"
        assert client.get(base + "nested/logo.svg").text == "logo"
        for path in (
            str(secret),
            "%2F" + str(secret)[1:],
            "/" + str(secret),
            str(sibling),
            "..%2Fsecret.txt",
            "nested%2F..%2F..%2Fsecret.txt",
            "..%2Fdist-old%2Fsecret.txt",
            "link.txt",
            "secret%00.txt",
            "%2Fproc%2Fself%2Fstatus",
        ):
            response = client.get(base + path)
            assert response.text == "index", path
