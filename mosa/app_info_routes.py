from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from fastapi import APIRouter, Depends, FastAPI, HTTPException
from fastapi.responses import FileResponse, HTMLResponse

from .behaviour_settings import ticket_required_states
from .source_write_policy import get_export_mode


@dataclass(frozen=True)
class AppInfoRouteDeps:
    version: str
    build_commit: str
    load_pyproject_metadata: Callable[[], dict[str, Any] | None]
    get_cache_status: Callable[[], dict[str, Any]]
    load_changelog_content: Callable[[], str]
    get_sbom_path: Callable[[str], str | None]
    read_text: Callable[[str], str]
    build_sbom_html: Callable[[str], str]
    backend_sbom_filename: str
    frontend_sbom_filename: str
    html_sbom_filename: str
    media_type_json: str
    get_performance_status: Callable[[], dict[str, Any]] = lambda: {}
    get_runtime_status: Callable[[], dict[str, Any]] = lambda: {}
    load_release_notes: Callable[[], list[dict[str, Any]]] = lambda: []


def create_app_info_router(
    app: FastAPI,
    deps: AppInfoRouteDeps,
    *,
    not_found_response: dict[int | str, dict[str, Any]],
    current_user_dependency: Callable[..., Any],
) -> APIRouter:
    """What mosa says about itself: version, build, release notes, its own
    SBOM, the API description and the status counters.

    Every route needs a signed-in user. The exact version and the dependency
    list tell an attacker which known weaknesses to try, and the counters say
    how much an installation holds. The dependency is set on the router, so a
    route added here cannot be left without it.
    """
    router = APIRouter(dependencies=[Depends(current_user_dependency)])

    @router.get("/version")
    def get_version():
        return {
            "version": deps.version,
            "export_mode": get_export_mode(),
            "ticket_required_states": ticket_required_states.states(),
            "build": deps.build_commit,
            "runtime": deps.get_runtime_status(),
        }

    @router.get("/metadata", responses=not_found_response)
    def get_metadata():
        metadata = deps.load_pyproject_metadata()
        if not metadata:
            raise HTTPException(
                status_code=404, detail="pyproject.toml metadata not found"
            )
        return metadata

    @router.get("/cache-status")
    def get_cache_status():
        return deps.get_cache_status()

    @router.get("/performance-status")
    def get_performance_status():
        return deps.get_performance_status()

    @router.get("/changelog")
    def get_changelog():
        # ``releases``: user changes and optional highlights per version,
        # newest first (mosa/release_notes.py); ``content``: full changelog.
        return {
            "content": deps.load_changelog_content(),
            "releases": deps.load_release_notes(),
        }

    def build_sbom_response(filename: str) -> FileResponse:
        sbom_path = deps.get_sbom_path(filename)
        if sbom_path:
            return FileResponse(
                sbom_path,
                media_type=deps.media_type_json,
                filename=filename,
            )
        raise HTTPException(
            status_code=404,
            detail=f"{filename} not available.",
        )

    @router.get("/sbom", responses=not_found_response)
    def get_sbom():
        try:
            return build_sbom_response(deps.backend_sbom_filename)
        except HTTPException as exc:
            raise HTTPException(
                status_code=exc.status_code,
                detail="Backend SBOM not available. Generate in CI and include in container at /sbom/mosa-backend-cyclonedx.json.",
            ) from exc

    @router.get("/sbom/backend", responses=not_found_response)
    def get_sbom_backend():
        try:
            return build_sbom_response(deps.backend_sbom_filename)
        except HTTPException as exc:
            raise HTTPException(
                status_code=exc.status_code,
                detail="Backend SBOM not available. Generate in CI and include in container at /sbom/mosa-backend-cyclonedx.json.",
            ) from exc

    @router.get("/sbom/frontend", responses=not_found_response)
    def get_sbom_frontend():
        try:
            return build_sbom_response(deps.frontend_sbom_filename)
        except HTTPException as exc:
            raise HTTPException(
                status_code=exc.status_code,
                detail="Frontend SBOM not available. Generate in CI and include in container at /sbom/mosa-frontend-cyclonedx.json.",
            ) from exc

    @router.get("/sbom/html", responses=not_found_response)
    def get_sbom_html():
        sbom_path = deps.get_sbom_path(deps.html_sbom_filename)
        if not sbom_path:
            raise HTTPException(
                status_code=404,
                detail=f"SBOM not available. Generate in CI and include in container at /sbom/{deps.html_sbom_filename}.",
            )
        return HTMLResponse(
            deps.build_sbom_html(deps.read_text(sbom_path)),
            media_type="text/html",
        )

    @router.get("/openapi.json")
    def get_open_api_endpoint():
        return app.openapi()

    return router
