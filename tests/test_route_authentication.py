"""Every API route takes a signed-in user unless it is listed here.

A route that forgets the user dependency answers anyone who can reach the
backend. That happened to the SBOM tree and the dependency chains, so the
list of routes without a user is explicit: a new one fails this test until
somebody decides that it is meant to be open and adds it with the reason.
"""

import os

from fastapi.routing import APIRoute, iter_route_contexts

from mosa import main

# The dependencies that answer 401 without a signed-in user (``mosa/auth.py``).
# Named, not imported: a test that reloads the module gives the functions a
# new identity, and every route would then look open.
USER_DEPENDENCIES = {
    ("mosa.auth", "get_current_user"),
    ("mosa.auth", "get_session_user"),
    # Also admits a signed-in user without access (ADR 0042); see below.
    ("mosa.auth", "get_user_without_access"),
}
WITHOUT_ACCESS = ("mosa.auth", "get_user_without_access")

# (method, path) -> why no signed-in user is asked for.
OPEN_ROUTES = {
    # Sign-in itself.
    ("GET", "/auth/login"): "starts the sign-in",
    ("GET", "/auth/callback"): "the identity provider returns here",
    ("GET", "/auth/logout"): "ends the session",
    # The files of the single-page application, which shows the sign-in page.
    ("GET", "/{path:path}"): "serves the frontend files",
    # Startup progress. Nobody can sign in before startup has finished, and
    # afterwards the answer is the constant "ready".
    ("GET", "/startup"): "startup page, shown until mosa is ready",
    ("GET", "/api/startup"): "startup progress, read by the startup page",
    # Authenticates inside the handler with an sbom:upload access token.
    (
        "POST",
        "/api/direct/projects/{project}/versions/{version}/sboms",
    ): "takes an upload token, checked in the handler",
}


def _dependency_calls(dependant):
    call = dependant.call
    yield (getattr(call, "__module__", ""), getattr(call, "__name__", ""))
    for sub in dependant.dependencies:
        yield from _dependency_calls(sub)


def _routes():
    for context in iter_route_contexts(main.app.routes):
        route = context.original_route
        if not isinstance(route, APIRoute):
            continue
        for method in sorted(context.methods or ()):
            if method in {"HEAD", "OPTIONS"}:
                continue
            yield (method, context.path), route


def _open_routes():
    return {
        key
        for key, route in _routes()
        if not USER_DEPENDENCIES & set(_dependency_calls(route.dependant))
    }


def test_the_application_has_its_routes():
    # Guards the walk itself: an empty or partial list would pass the
    # comparison below without checking anything.
    keys = {key for key, _route in _routes()}
    assert len(keys) > 100
    assert ("GET", "/api/project/{project_uuid}/sbom-hierarchy") in keys
    assert ("GET", "/auth/login") in keys


def test_only_the_listed_routes_take_no_signed_in_user():
    found = _open_routes()
    listed = set(OPEN_ROUTES)
    # The frontend catch-all is registered only when the built frontend exists.
    if not os.path.isdir("frontend/dist"):
        listed.discard(("GET", "/{path:path}"))

    assert found - listed == set(), (
        "These routes take no signed-in user. Add the user dependency, or "
        "list the route in OPEN_ROUTES with the reason."
    )
    assert listed - found == set(), (
        "These routes are listed as open and now take a user, or no longer "
        "exist. Remove them from OPEN_ROUTES."
    )


def test_the_sbom_tree_and_dependency_chains_take_a_user():
    open_routes = _open_routes()
    assert ("GET", "/api/project/{project_uuid}/sbom-hierarchy") not in open_routes
    assert (
        "GET",
        "/api/project/{project_uuid}/component/{component_uuid}/dependency-chains",
    ) not in open_routes


def test_only_the_pending_page_admits_users_without_access():
    """A signed-in user without access (ADR 0042) reaches /auth/me and
    nothing else: every other route refuses them with 403."""
    admitting = {key for key, route in _routes() if WITHOUT_ACCESS in set(_dependency_calls(route.dependant))}
    assert admitting == {("GET", "/auth/me")}
