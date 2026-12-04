from mosa.startup_page_services import (
    build_startup_page_html,
    build_startup_status_payload,
    contextual_path,
)


def test_contextual_path_handles_root_and_context_paths():
    assert contextual_path("", "/api/startup") == "/api/startup"
    assert contextual_path("/mosa", "api/startup") == "/mosa/api/startup"


def test_startup_status_payload_reports_ready_state():
    payload = build_startup_status_payload(
        {"status": "ready", "message": "mosa is ready."}
    )

    assert payload == {
        "status": "ready",
        "ready": True,
        "message": "mosa is ready.",
    }


def test_startup_status_payload_hides_failure_details():
    payload = build_startup_status_payload(
        {"status": "failed", "message": "boom", "error": "secret path"}
    )

    assert payload["ready"] is False
    assert payload["status"] == "failed"
    assert payload["message"] == "mosa startup failed. Check the backend logs."
    assert "secret" not in str(payload)


def test_startup_page_uses_contextual_status_endpoint():
    html = build_startup_page_html(
        state={"status": "starting", "message": "Preparing cache."},
        context_path="/mosa",
    )

    assert "mosa is starting" in html
    assert "Preparing cache." in html
    assert '"/mosa/api/startup"' in html
    assert '"/mosa/"' in html


def test_backend_startup_has_its_theme_without_frontend_assets():
    from importlib.resources import files

    theme = files("mosa").joinpath("resources", "theme.css").read_text(encoding="utf-8")
    html = build_startup_page_html(
        state={"status": "starting", "message": "Loading <metadata>."},
        context_path="/mosa",
    )

    assert theme in html
    assert '<link rel="stylesheet"' not in html
    assert "localStorage.getItem('mosa_theme')" in html
    assert "prefers-color-scheme: light" in html
    assert "Loading &lt;metadata&gt;." in html


def test_startup_status_shows_the_migration_in_progress_only_while_starting():
    from mosa.startup_progress import clear_startup_progress, report_startup_progress

    report_startup_progress("Data migration: 2000 of 51000 assessments read into fields")
    try:
        starting = build_startup_status_payload(
            {"status": "starting", "message": "mosa application is loading."}
        )
        ready = build_startup_status_payload(
            {"status": "ready", "message": "mosa is ready."}
        )
        html = build_startup_page_html(
            state={"status": "starting", "message": "loading"}, context_path=""
        )
    finally:
        clear_startup_progress()

    assert starting["message"].startswith("Data migration: 2000 of 51000")
    assert ready["message"] == "mosa is ready."
    assert "Data migration: 2000 of 51000" in html
    assert build_startup_status_payload({"status": "starting"})["message"] == "mosa is starting."

