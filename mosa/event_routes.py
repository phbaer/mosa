"""``GET /api/events`` and ``GET /api/events/poll`` (ADR 0004, decision 6).

The stream is Server-Sent Events read with ``fetch``. It starts with
``hello``, replays what the client missed when it sends a cursor, and then
follows the hub. Every heartbeat re-runs the authentication dependency on
the request that opened the stream, so a revoked or expired access token, or a
different user, ends the stream with an ``auth`` frame, and a role change
switches the reviewer filter in place.

For browser sessions the authentication dependency checks the original
cookie's expiry and the user's persisted session version at each heartbeat.
A renewed cookie takes effect on reconnect. An optional session_valid hook
can impose additional checks. Streams rotate at max_stream_seconds.

Heartbeats carry the cursor as ``id:``, so a client that cannot see some
events (an analyst and reviewer-only ``export.state``) still advances past
them and resumes without a needless gap resync.

This module does not import ``mosa.main``; tests build a small app around it.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import logging
import random as _random
import time
import weakref
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

from .event_hub import AUDIENCE_REVIEWER, EventHub, ServerEvent, format_frame
from .product_interest import ProductInterest
from .project_names import canonical_project_name

logger = logging.getLogger(__name__)

STREAM_HEADERS = {
    "Cache-Control": "no-cache, no-transform",
    "X-Accel-Buffering": "no",
}

RESYNC_RESTART = "restart"
RESYNC_GAP = "gap"
RESYNC_INVALID_CURSOR = "invalid_cursor"


@dataclass
class EventRouteDeps:
    hub: EventHub
    authenticate: Callable[[Request], Awaitable[str]]
    get_user_role: Callable[[str], str]
    build: str
    source_state: Callable[[], dict]
    heartbeat_seconds: float = 15.0
    max_stream_seconds: float = 1800.0
    poll_limit: int = 500
    # Retry-After of a refused connection, in seconds.
    retry_after_seconds: int = 30
    # Each stream ends after max_stream_seconds shortened by up to this
    # fraction, so streams opened together do not all rotate together.
    max_stream_jitter: float = 0.1
    random: Callable[[], float] = _random.random
    # Server-side session check at each heartbeat: ``(request, user)`` ->
    # bool, sync or async. None adds no checks beyond authentication.
    session_valid: Callable[[Request, str], Any] | None = None
    # Product interest leases (ADR 0004 step 4a); None turns the route off.
    interest: ProductInterest | None = None


class InterestRequest(BaseModel):
    """The union of the products the tabs of one browser show."""

    client_id: str = Field(min_length=1, max_length=64)
    products: list[str] = Field(default_factory=list, max_length=200)


def _is_reviewer(role: Any) -> bool:
    return str(role or "").upper() == "REVIEWER"


def _visible(event: ServerEvent, reviewer: bool) -> bool:
    return event.audience != AUDIENCE_REVIEWER or reviewer


def _resolve_start(
    hub: EventHub, since: str | None
) -> tuple[int, list[ServerEvent], str | None]:
    """Where a client resumes: ``(cursor seq, events to replay, resync reason)``.

    Without a cursor the client starts at the current seq. A cursor that
    cannot be served yields one resync reason and also starts at the current
    seq."""
    if not since:
        return hub.current_seq(), [], None
    parsed = hub.parse_cursor(since)
    if parsed is None:
        return hub.current_seq(), [], RESYNC_INVALID_CURSOR
    boot_id, seq = parsed
    if boot_id != hub.boot_id:
        return hub.current_seq(), [], RESYNC_RESTART
    replay = hub.events_after(seq)
    if replay is None:
        return hub.current_seq(), [], RESYNC_GAP
    return seq, replay, None


def _auth_frame(status_code: int) -> str:
    return f"event: auth\ndata: {json.dumps({'status': status_code})}\n\n"


def _heartbeat_frame(cursor: str) -> str:
    """A comment with the cursor as ``id:``; it dispatches no event."""
    return f"id: {cursor}\n: hb\n\n"


async def _session_still_valid(deps: EventRouteDeps, request: Request, user: str) -> bool:
    if deps.session_valid is None:
        return True
    result = deps.session_valid(request, user)
    if inspect.isawaitable(result):
        result = await result
    return bool(result)


def _bounded_stream(
    hub: EventHub, user: str, body: AsyncIterator[str], media_type: str, retry_after_seconds: int,
):
    """Use one connection budget across live updates and both progress feeds."""
    refusal = hub.acquire_connection(user)
    if refusal is not None:
        per_user = refusal == EventHub.REFUSED_USER
        return JSONResponse(
            {
                "detail": "Too many live update connections for this user"
                if per_user
                else "Too many live update connections"
            },
            status_code=429 if per_user else 503,
            headers={"Retry-After": str(retry_after_seconds)},
        )

    released = False

    def release() -> None:
        nonlocal released
        if not released:
            released = True
            hub.release_connection(user)

    async def stream():
        try:
            async for frame in body:
                yield frame
        finally:
            release()

    frames = stream()
    # Cancellation before the first iteration skips the generator's finally.
    weakref.finalize(frames, release)
    return StreamingResponse(frames, media_type=media_type, headers=STREAM_HEADERS)


def progress_stream(
    request: Request,
    user: str,
    authenticate: Callable[[Request], Awaitable[str]],
    body: AsyncIterator[str],
    *,
    reviewer_role: Callable[[str], str] | None = None,
):
    """NDJSON clients can resume with ordinary authenticated status reads."""
    hub = request.app.state.event_hub

    async def authorized():
        started = time.monotonic()
        next_check = started + 15
        async for frame in body:
            now = time.monotonic()
            if hub.closed or now >= started + 1800:
                return
            if now >= next_check:
                try:
                    if await authenticate(request) != user:
                        return
                    if reviewer_role and not _is_reviewer(await asyncio.to_thread(reviewer_role, user)):
                        return
                except HTTPException:
                    return
                next_check = now + 15
            yield frame

    return _bounded_stream(hub, user, authorized(), "application/x-ndjson", 30)


def create_event_router(deps: EventRouteDeps) -> APIRouter:
    router = APIRouter()
    hub = deps.hub

    async def _role_flag(user: str) -> bool:
        return _is_reviewer(await asyncio.to_thread(deps.get_user_role, user))

    @router.get("/events")
    async def stream_events(
        request: Request,
        user: str = Depends(deps.authenticate),
        since: str | None = Query(default=None),
        last_event_id: str | None = Header(default=None),
    ):
        reviewer = await _role_flag(user)
        cursor_text = since if since is not None else last_event_id

        async def event_stream() -> AsyncIterator[str]:
            nonlocal reviewer
            start_seq, replay, resync_reason = _resolve_start(hub, cursor_text)
            yield format_frame(
                hub.cursor(start_seq),
                "hello",
                {
                    "boot_id": hub.boot_id,
                    "seq": hub.current_seq(),
                    "build": deps.build,
                    "source": deps.source_state(),
                },
            )
            cursor = start_seq
            if resync_reason is not None:
                yield format_frame(
                    hub.cursor(cursor),
                    "resync",
                    {"seq": cursor, "reason": resync_reason},
                )
            for event in replay:
                if _visible(event, reviewer):
                    yield event.frame
                cursor = event.seq

            started = time.monotonic()
            jitter = min(1.0, max(0.0, deps.max_stream_jitter)) * deps.random()
            deadline = started + max(0.0, deps.max_stream_seconds) * (1.0 - jitter)
            next_heartbeat = started + deps.heartbeat_seconds
            while True:
                now = time.monotonic()
                await hub.wait(
                    cursor,
                    timeout_seconds=max(
                        0.0, min(next_heartbeat - now, deadline - now)
                    ),
                )
                if hub.closed:
                    return
                events = hub.events_after(cursor)
                if events is None:
                    cursor = hub.current_seq()
                    yield format_frame(
                        hub.cursor(cursor),
                        "resync",
                        {"seq": cursor, "reason": RESYNC_GAP},
                    )
                else:
                    for event in events:
                        if _visible(event, reviewer):
                            yield event.frame
                        cursor = event.seq

                now = time.monotonic()
                if now >= next_heartbeat:
                    next_heartbeat = now + deps.heartbeat_seconds
                    if await request.is_disconnected():
                        return
                    try:
                        current_user = await deps.authenticate(request)
                    except HTTPException as exc:
                        yield _auth_frame(exc.status_code)
                        return
                    if current_user != user or not await _session_still_valid(
                        deps, request, current_user
                    ):
                        yield _auth_frame(401)
                        return
                    reviewer = await _role_flag(current_user)
                    yield _heartbeat_frame(hub.cursor(cursor))
                if now >= deadline:
                    # Hand over the cursor past events this client could
                    # not see before the stream ends.
                    yield _heartbeat_frame(hub.cursor(cursor))
                    return

        return _bounded_stream(hub, user, event_stream(), "text/event-stream; charset=utf-8",
                               deps.retry_after_seconds)

    @router.get("/events/poll")
    async def poll_events(
        user: str = Depends(deps.authenticate),
        since: str | None = Query(default=None),
    ):
        reviewer = await _role_flag(user)
        if not since:
            return {
                "boot_id": hub.boot_id,
                "cursor": hub.cursor(),
                "events": [],
                "resync": None,
                "more": False,
            }
        start_seq, events, resync_reason = _resolve_start(hub, since)
        returned: list[dict] = []
        cursor = start_seq
        more = False
        for event in events:
            if len(returned) >= deps.poll_limit:
                more = True
                break
            if _visible(event, reviewer):
                returned.append(event.envelope)
            cursor = event.seq
        return {
            "boot_id": hub.boot_id,
            "cursor": hub.cursor(cursor),
            "events": returned,
            "resync": resync_reason,
            "more": more,
        }

    @router.put("/events/interest")
    async def put_interest(
        request: InterestRequest,
        user: str = Depends(deps.authenticate),
    ):
        """Renew this browser's lease on the products its tabs show, for the
        watch TTL; an empty list ends it."""
        if deps.interest is None:
            raise HTTPException(status_code=404, detail="Product interest is off")
        if any(len(str(product)) > 500 for product in request.products):
            raise HTTPException(status_code=422, detail="A product name is too long")
        # The scheduler compares these with the full names of the sync state.
        products = [canonical_project_name(str(product)) for product in request.products]
        lease = deps.interest.put(user, request.client_id, products)
        return {
            "products": list(lease.products) if lease else [],
            "ttl_seconds": deps.interest.ttl_seconds if lease else 0,
        }

    return router
