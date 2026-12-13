"""Optional phase timings installed only in the disposable benchmark server."""

from contextvars import ContextVar
from functools import wraps
from inspect import iscoroutinefunction
from time import perf_counter

_current = ContextVar("review_timings", default=None)


def _measure(owner, name, phase):
    original = getattr(owner, name)

    def record(start):
        timings = _current.get()
        if timings is not None:
            timings[phase] = timings.get(phase, 0) + (perf_counter() - start) * 1000

    @wraps(original)
    async def asynchronous(*args, **kwargs):
        start = perf_counter()
        result = await original(*args, **kwargs)
        record(start)
        return result

    @wraps(original)
    def synchronous(*args, **kwargs):
        start = perf_counter()
        result = original(*args, **kwargs)
        record(start)
        return result

    setattr(owner, name, asynchronous if iscoroutinefunction(original) else synchronous)


def install():
    from fastapi import routing
    from starlette.responses import JSONResponse

    from mosa import auth, main

    _measure(auth, "_session_user", "session")
    _measure(auth.access_token_store, "session_version", "session_db")
    _measure(routing, "run_endpoint_function", "endpoint")
    _measure(routing, "serialize_response", "serialize")
    _measure(JSONResponse, "render", "serialize")
    _measure(main.cache_manager, "persist_assessment_updates", "persist")
    original = main.trace_request

    async def trace(*args, **kwargs):
        timings = {}
        token = _current.set(timings)
        try:
            response = await original(*args, **kwargs)
            for phase, ms in timings.items():
                response.headers.append("Server-Timing", f"{phase};dur={ms:.3f}")
            return response
        finally:
            _current.reset(token)

    main.trace_request = trace
