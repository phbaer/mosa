import json
import os
import re
from collections.abc import Callable
from dataclasses import dataclass
from html import escape

from fastapi import FastAPI
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles


@dataclass(frozen=True)
class FrontendRouteDeps:
    frontend_dist_dir: str
    get_context_path: Callable[[], str]
    get_frontend_url: Callable[[], str]
    get_dev_disable_auth: Callable[[], bool]
    get_default_project_filter: Callable[[], str]
    get_cutoff_preset_days: Callable[[], str]
    get_jira_create_url: Callable[[], str]
    read_text: Callable[[str], str]


def _inline_script_json(value: str) -> str:
    """Return a JSON string that cannot terminate the surrounding script tag."""
    return (
        json.dumps(value)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def _render_index_html(index_path: str, deps: FrontendRouteDeps) -> HTMLResponse:
    try:
        content = deps.read_text(index_path)

        frontend_url = deps.get_frontend_url() or ""
        current_context_path = deps.get_context_path()
        asset_base = f"{current_context_path.rstrip('/')}/" if current_context_path else "/"

        content = content.replace("${MOSA_CONTEXT_PATH}", current_context_path or "/")
        content = content.replace("${MOSA_FRONTEND_URL}", frontend_url)
        content = content.replace(
            "${MOSA_DEV_DISABLE_AUTH}",
            "true" if deps.get_dev_disable_auth() else "false",
        )
        content = content.replace(
            "${MOSA_DEFAULT_PROJECT_FILTER}",
            deps.get_default_project_filter(),
        )
        content = content.replace(
            "${MOSA_CUTOFF_PRESET_DAYS}",
            deps.get_cutoff_preset_days(),
        )
        content = content.replace(
            "'${MOSA_JIRA_CREATE_URL}'",
            _inline_script_json(deps.get_jira_create_url()),
        )

        if current_context_path:
            content = content.replace('src="/', f'src="{current_context_path}/')
            content = content.replace('href="/', f'href="{current_context_path}/')

        # Resolve Vite's relative asset and chunk URLs from the application
        # mount, including when this HTML is served for a deep SPA route.
        content = re.sub(
            r'<base href="[^"]*"\s*/?>',
            f'<base href="{escape(asset_base, quote=True)}" />',
            content,
            count=1,
        )

        return HTMLResponse(content)
    except Exception as exc:
        return HTMLResponse(
            f"Frontend not found or error loading: {str(exc)}",
            status_code=404,
        )


def _file_in_dist(frontend_dist_dir: str, path: str) -> str | None:
    """The file ``path`` names inside the frontend folder, or None.

    This route needs no sign-in and the path is the caller's. An absolute
    path (``//etc/passwd``) replaces the folder in ``os.path.join``, so the
    resolved file decides, not the text of the path.
    """
    try:
        root = os.path.realpath(frontend_dist_dir)
        file_path = os.path.realpath(os.path.join(root, path))
        if os.path.commonpath([root, file_path]) != root or not os.path.isfile(file_path):
            return None
    except ValueError:  # a null byte
        return None
    return file_path


def _serve_spa_path(
    frontend_dist_dir: str,
    index_path: str,
    deps: FrontendRouteDeps,
    path: str,
):
    file_path = _file_in_dist(frontend_dist_dir, path)
    if file_path is not None:
        return FileResponse(file_path)

    return _render_index_html(index_path, deps)


def register_frontend_routes(app: FastAPI, deps: FrontendRouteDeps) -> None:
    if not os.path.isdir(deps.frontend_dist_dir):
        return

    context_path = deps.get_context_path()
    assets_dir = os.path.join(deps.frontend_dist_dir, "assets")
    index_path = os.path.join(deps.frontend_dist_dir, "index.html")

    if context_path:

        @app.get("/", include_in_schema=False)
        async def redirect_root_to_context_path():
            target = f"{context_path}/"
            escaped_target = escape(target, quote=True)
            target_json = json.dumps(target)
            return HTMLResponse(
                f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta http-equiv="refresh" content="0; url={escaped_target}" />
  <title>mosa</title>
</head>
<body>
  <script>window.location.replace({target_json});</script>
  <a href="{escaped_target}">mosa</a>
</body>
</html>"""
            )

        @app.get(context_path)
        async def redirect_to_context_path():
            return RedirectResponse(url=f"{context_path}/")

    if os.path.isdir(assets_dir):
        app.mount(
            f"{context_path}/assets",
            StaticFiles(directory=assets_dir),
            name="assets",
        )

    if context_path:

        @app.get(context_path + "/{path:path}")
        async def serve_spa(path: str):
            return _serve_spa_path(deps.frontend_dist_dir, index_path, deps, path)

    else:

        @app.get("/{path:path}")
        async def serve_spa(path: str):
            return _serve_spa_path(deps.frontend_dist_dir, index_path, deps, path)
