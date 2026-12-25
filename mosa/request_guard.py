"""Checks of every HTTP request and response, before and after its route."""

from __future__ import annotations

from collections.abc import Collection
from urllib.parse import urlsplit

from starlette.requests import Request
from starlette.responses import Response

_READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
# The largest body read for a request that is not signed in. The framework
# reads a JSON body before it runs the sign-in check of the route.
MAX_ANONYMOUS_BODY_BYTES = 64 * 1024

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    # mosa is never shown inside another page, where its buttons could be
    # covered by something else. For browsers without ``frame-ancestors``.
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": (
        "frame-ancestors 'none'; base-uri 'self'; object-src 'none'; form-action 'self'"
    ),
    "Referrer-Policy": "same-origin",
}


def is_write(request: Request) -> bool:
    return request.method.upper() not in _READ_METHODS


def from_another_site(request: Request, origins: Collection[str]) -> bool:
    """Whether a page of another origin sent this request with the user's
    cookies. The session cookie is ``SameSite=Lax``, which still lets pages of
    other hosts under the same domain send it. A client that is not a browser
    sends neither header and has no cookies of a user to misuse."""
    if request.headers.get("sec-fetch-site", "").lower() in ("same-origin", "none"):
        return False
    origin = request.headers.get("origin", "").rstrip("/")
    if not origin:
        return request.headers.get("sec-fetch-site") is not None
    if origin in origins:
        return False
    # The host names are compared without the port: a proxy may not pass it on.
    host = urlsplit(f"//{request.headers.get('host', '')}").hostname
    return not host or urlsplit(origin).hostname != host


def body_exceeds(request: Request, limit: int) -> bool:
    """Whether the body is larger than ``limit``, or does not say its size."""
    length = request.headers.get("content-length")
    if length is None:
        return "transfer-encoding" in request.headers
    return not length.isascii() or not length.isdigit() or int(length) > limit


def add_security_headers(response: Response) -> None:
    for name, value in SECURITY_HEADERS.items():
        response.headers.setdefault(name, value)
